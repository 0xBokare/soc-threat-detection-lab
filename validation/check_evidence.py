"""Read-only portfolio checks for Python 3.9+. No detection engine is invoked."""
import csv
import hashlib
import json
from datetime import datetime
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "validation/evidence-manifest.csv"
# Digest of the original published CSV after normalizing line endings to LF.
BASELINE = "83bf4f5d966a6e075f3423d7c2e08f452523c647868f777abcc07e796f62d660"
# The ID belongs to the saved document, independent of later ruleset versions.
CASES = {"01": "100005", "02": "5760", "03": "92027", "04": "554", "05": "100200"}
NOTES = {"configurations/sysmon/sysmon-config.xml",
         "configurations/wazuh/windows-agent-ossec.conf"}
SECTIONS = (
    "Executive Summary", "Incident Information", "Investigation Objective",
    "Lab Environment", "Relevant Log Sources", "Controlled Lab Test",
    "Initial Alert Detection", "Alert Triage", "Technical Investigation",
    "Incident Timeline", "Indicators and Observables", "Detection Rule Analysis",
    "MITRE ATT&CK Mapping", "False Positive Assessment", "Impact Assessment",
    "Recommended Incident Response", "Detection Limitations", "Lessons Learned",
    "Final Investigation Conclusion", "References",
)


def require(ok, reason):
    if not ok:
        raise ValueError(str(reason))


def read(path):
    return path.read_text(encoding="utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inventory():
    files = set()
    for p in ROOT.rglob("*"):
        if set(p.relative_to(ROOT).parts) & {".git", ".venv", "__pycache__", "node_modules"}:
            continue
        require(not p.is_symlink(), f"Unexpected symlink {p}")
        if p.is_file():
            files.add(p)
    return files


# High-confidence patterns only. Never log matched contents or upload raw evidence.
CREDENTIAL = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
    rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|"
    rb"(?:AKIA|ASIA)[A-Z0-9]{16})\b"
)


def publication_guard(files):
    for path in files:
        name = path.name.lower()
        require(name not in {"client.keys", "authd.pass", "id_rsa", "id_ed25519"}
                and not name.startswith((".env", "wazuh-install-files", "wazuh-passwords"))
                and path.suffix.lower() not in {".key", ".p12", ".pfx", ".evtx", ".pcap", ".pcapng"},
                f"Private material needs review in {path.name}")
        if path.suffix.lower() not in {".png", ".pdf"}:
            require(not CREDENTIAL.search(path.read_bytes()), f"Credential pattern in {path.name}")


def evidence(files):
    with MANIFEST.open(encoding="utf-8", newline="") as f:
        data = csv.DictReader(f)
        require(data.fieldnames == ["path", "origin", "sha256"], "Manifest header")
        rows = list(data)
    seen = set()
    for row in rows:
        name = row["path"]
        path = (ROOT / name).resolve()
        require(path in files and path.relative_to(ROOT).as_posix() == name, name)
        require(path not in seen, f"Duplicate evidence path {name}")
        require(None not in row and row["origin"].strip(), f"Missing provenance {name}")
        require(digest(path.read_bytes()) == row["sha256"], f"SHA-256 mismatch {name}")
        seen.add(path)
    expected = {p for p in files if p.is_relative_to(ROOT / "screenshots") and p.suffix == ".png"
                or p.is_relative_to(ROOT / "investigations") and
                p.relative_to(ROOT).parts[2:3] in (("logs",), ("evidence",))}
    require(expected == seen, ("Manifest mismatch", sorted(expected ^ seen)))
    require(digest(read(MANIFEST).encode()) == BASELINE, "Review changes to historical manifest")
    return len(rows)


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Repeated JSON key")
    return obj


def reject_constant(value):
    raise ValueError(f"Invalid JSON number {value}")


def parse_files(files):
    docs, xml = {}, {}
    for p in sorted(files):
        name = p.relative_to(ROOT).as_posix()
        try:
            if p.suffix == ".json":
                docs[p] = json.loads(read(p), object_pairs_hook=unique_object,
                                     parse_constant=reject_constant)
            elif name in NOTES:
                body = read(p)
                require(re.fullmatch(r"<!-- Evidence note only\.(?:(?!-->).)*-->\s*", body, re.S), name)
                ET.fromstring("<note>" + body + "</note>")
            elif p.suffix in {".xml", ".conf"}:
                xml[name] = ET.fromstring(read(p))
        except (ValueError, ET.ParseError) as error:
            raise ValueError(f"{name} / {error}") from error
    return docs, xml


def heading_ids(body):
    """GitHub fragments for the plain ATX headings used in these guides."""
    ids = set()
    for heading in re.findall(r"^#{1,6} +(.+)$", body, re.M):
        base = re.sub(r"[^\w -]", "", heading.strip().lower()).replace(" ", "-")
        slug = base
        suffix = 0
        while slug in ids:
            suffix += 1
            slug = f"{base}-{suffix}"
        ids.add(slug)
    return ids


def navigation(files):
    pages = {p: read(p) for p in files if p.suffix == ".md"}
    headings = {p: heading_ids(body) for p, body in pages.items()}
    links = {p: [] for p in pages}
    for md, body in pages.items():
        require(body.count("```") % 2 == 0, f"Unbalanced fence {md}")
        body = re.sub(r"^```[^\n]*\n.*?^```[ \t]*$", "", body, flags=re.M | re.S)
        targets = re.findall(r"\]\(([^)]+)\)", body)
        targets += re.findall(r'<img\b[^>]*\bsrc="([^"]+)"', body)
        for url in targets:
            parsed = urlsplit(url)
            if parsed.scheme in ("https", "http", "mailto"):
                continue
            rel = unquote(parsed.path)
            dest = (md.parent / rel).resolve() if rel else md
            require(not parsed.netloc and not rel.startswith("/") and
                    (dest in files or (ROOT in dest.parents and dest.is_dir())), (md, url))
            if parsed.fragment:
                require(unquote(parsed.fragment) in headings.get(dest, set()), (md, url))
            links[md].append(dest)
    # Follow section indexes instead of forcing every link into the main README.
    seen, todo = set(), [ROOT / "README.md"]
    while todo:
        path = todo.pop()
        if path not in seen:
            seen.add(path)
            todo.extend(links.get(path, []))
    require(pages.keys() <= seen, ("Unreachable pages", sorted(pages.keys() - seen)))
    for p in files:
        if p.suffix == ".png":
            require(p in seen, f"Unlinked screenshot or diagram {p}")
    return links


def field(obj, dotted, path):
    for part in dotted.split("."):
        require(isinstance(obj, dict) and part in obj, (path, dotted))
        obj = obj[part]
    require(obj is not None and obj != "", (path, dotted))
    return obj


def cases(docs, links):
    alerts = {}
    case_dirs = sorted((ROOT / "investigations").glob("[0-9][0-9]-*"))
    for case in case_dirs:
        key = case.name[:2]
        page = case / "README.md"
        path = case / "logs/alert.json"
        require(path in docs and path in links[page] and key not in alerts, path)
        doc = docs[path]
        src = doc["_source"]
        for name in ("_index", "_id", "fields.timestamp", "sort"):
            field(doc, name, path)
        for name in ("id", "rule.id", "rule.level", "rule.description", "timestamp",
                     "agent.id", "agent.name", "manager.name", "decoder.name", "location"):
            field(src, name, path)
        stamp = datetime.fromisoformat(src["timestamp"])
        indexed = datetime.fromisoformat(doc["fields"]["timestamp"][0].replace("Z", "+00:00"))
        require(stamp == indexed and round(stamp.timestamp() * 1000) == doc["sort"][0], path)
        if key in CASES:
            require(src["rule"]["id"] == CASES[key], path)
        alerts[key] = src
        if key in CASES:
            ticket = ROOT / f"incident-tickets/SOC-0{key}.md"
            require(ticket in links[page] and path in links[ticket], ticket)
            triage = read(ticket)
            for token in (doc["_id"], doc["fields"]["timestamp"][0],
                          f'Wazuh {src["rule"]["id"]} · level {src["rule"]["level"]}',
                          "Analyst priority", "Escalation criteria", "Outstanding questions"):
                require(token in triage, (ticket, token))
        body = read(page)
        parts = re.split(r"^## (\d+\. .+)$", body, flags=re.M)
        require(parts[1::2] == [f"{i}. {s}" for i, s in enumerate(SECTIONS, 1)], page)
        require(all(part.strip() for part in parts[2::2]), f"Empty section {page}")
        for png in (case / "evidence").glob("*.png"):
            require(links[page].count(png) == 1, png)
        for token in (src["rule"]["id"], doc["_id"], doc["_index"], doc["fields"]["timestamp"][0]):
            require(token in body, (page, token))
    require(CASES.keys() <= alerts.keys(), "Missing historical case")
    return alerts


def baseline(alerts, xml):
    originals = {
        "rules/wazuh/local_rules.xml": "b20e89278b15e6c1fd609e9b5f416122b77c75da76e8c9f3aff535c468f4f6ca",
        "rules/suricata/local.rules": "1901aaa07b6cd976c38bdb6b5033d26889a8cde875cf7a890bd98f3a76c65fad",
    }
    for name, expected in originals.items():
        require(digest(read(ROOT / name).encode()) == expected, f"Historical rule changed {name}")
    net, ssh, ps, fim, custom = (alerts[k] for k in CASES)
    require(net["data"]["alert"]["signature_id"] == "1000001", "Sensor SID")
    require(net["data"]["icmp_type"] == "8" and net["data"]["icmp_code"] == "0", "ICMP")
    sensor = read(ROOT / "rules/suricata/local.rules")
    require("sid:1000001;" in sensor and "itype:8;" in sensor, "Original signature")
    require(ssh["location"] == "journald" and ssh["data"]["dstuser"] == "ubantu", "SSH")
    for event in (ssh, custom):
        for name in ("full_log", "data.srcip", "data.srcport", "data.dstuser"):
            field(event, name, "SSH")
    win = ps["data"]["win"]
    require(win["system"]["eventID"] == "1" and ps["agent"]["id"] == "004", "Sysmon")
    for name in ("processGuid", "parentProcessGuid", "image", "parentImage", "processId", "parentProcessId"):
        field(win["eventdata"], name, "Sysmon")
    require("SOC_SCENARIO_2_TEST_001" in win["eventdata"]["commandLine"], "Marker")
    marker = b"SOC_FIM_NEW_FILE_001 - New file detection test\n"
    sc = fim["syscheck"]
    require(sc["event"] == "added" and sc["path"] == "/etc/soc-fim-new-test.txt", "FIM")
    require(digest(marker) == sc["sha256_after"] and len(marker) == int(sc["size_after"]), "FIM bytes")
    rule = xml["rules/wazuh/local_rules.xml"].find("rule")
    require(rule.get("id") == custom["rule"]["id"] and rule.findtext("if_sid") == "5716", "Parent")
    require(int(rule.get("level")) == custom["rule"]["level"] == 10, "SSH level")
    require(rule.findtext("srcip") == custom["data"]["srcip"], "SSH source")
    require("frequency" not in rule.attrib and "timeframe" not in rule.attrib, "Historical rule")


def proposals(alerts, xml):
    """Guard against field name drift and unintended changes to the test contract."""
    hunts = read(ROOT / "threat-hunting/wazuh-dashboard-queries.md")
    chunks = re.split(r"^## \d+\. ", hunts, flags=re.M)[1:]
    require(len(chunks) == len(CASES), "Expected one hunt per baseline case")
    for key, chunk in zip(CASES, chunks):
        queries = re.findall(r"```text\n(.*?)\n```", chunk, re.S)
        names = re.findall(r"\| Expected fields \| (.*?) \|", chunk)
        require(queries and names, f"Missing hunt details {key}")
        for name in re.findall(r"`([^`]+)`", names[0]) + re.findall(r"\b([\w.]+):", " ".join(queries)):
            field(alerts[key], name, f"Hunt {key}")
    channel = xml["configurations/examples/windows-agent.xml"].find("localfile")
    require(channel.findtext("location") == "Microsoft-Windows-Sysmon/Operational" and
            channel.findtext("log_format") == "eventchannel", "Sysmon channel")
    expected = {"1": "ProcessCreate", "3": "NetworkConnect", "11": "FileCreate"}
    ids = re.findall(r"EventID\s*=\s*(\d+)", channel.findtext("query", ""))
    require(sorted(ids) == sorted(expected), "Expected Windows channel event IDs")
    policy = xml["configurations/examples/sysmon.xml"].find("EventFiltering")
    for tag in expected.values():
        element = policy.find(tag)
        require(element is not None and element.get("onmatch") == "include" and len(element),
                f"Missing example Sysmon filter {tag}")

    rules = xml["rules/experimental/wazuh.xml"].findall("rule")
    parents = {rule.get("id"): rule.findtext("if_sid") for rule in rules}
    require(len(rules) == len(parents) and parents == {
        "100210": "5760", "100211": "5715", "100212": "61603",
        "100213": "554", "100214": "550", "100215": "553",
    }, "Experimental parent or duplicate ID")
    for rid, previous, threshold, period in (("100210", "5760", "5", "120"),
                                              ("100211", "100210", "2", "300")):
        rule = next(r for r in rules if r.get("id") == rid)
        require(rule.findtext("if_matched_sid") == previous and
                rule.get("frequency") == threshold and rule.get("timeframe") == period and
                rule.find("same_srcip") is not None, f"SSH correlation {rid}")
    sensor = read(ROOT / "rules/experimental/icmp.rules")
    for token in ("alert icmp any any -> $HOME_NET any", "itype:8;", "icode:0;",
                  "threshold:type both, track by_src, count 10, seconds 60;", "sid:1000002;"):
        require(token in sensor, f"Experimental signature / {token}")


def native_templates(docs, xml):
    """Do not confuse a source-file digest or blank template with a native result."""
    rows = docs[ROOT / "validation/native-tests.json"]["records"]
    expected = {int(r.get("id")) for r in xml["rules/experimental/wazuh.xml"].findall("rule")}
    expected.add(1000002)
    require(len(rows) == len(expected) and {r["rule_id"] for r in rows} == expected,
            "Native templates must cover each candidate once")
    for row in rows:
        rid = row["rule_id"]
        engine, version, name = (("Suricata", "8.0.6", "icmp.rules") if rid == 1000002 else
                                 ("Wazuh", "4.14.11", "wazuh.xml"))
        require((row["engine"], row["target_version"]) == (engine, version), rid)
        path = "rules/experimental/" + name
        require(row["rule_source"] == path and
                row["rule_source_sha256"] == digest(read(ROOT / path).encode()), (rid, path))
        for key in ("required_telemetry", "positive_input", "negative_control", "expected_result"):
            require(row[key].strip(), (rid, key))
        require(row["status"] == "NOT RUN" and row["evidence_references"] == [] and
                all(row[key] is None for key in ("configuration_sha256", "actual_result",
                    "winning_rule_id", "execution_utc", "engine_version")), (rid, "blank template"))


def main():
    files = inventory()
    publication_guard(files)
    hashes = evidence(files)
    docs, xml = parse_files(files)
    links = navigation(files)
    alerts = cases(docs, links)
    baseline(alerts, xml)
    proposals(alerts, xml)
    native_templates(docs, xml)
    print(f"PASS | {hashes} evidence hashes | {len(alerts)} cases | "
          f"{len(docs)} JSON | {len(xml)} XML documents | {len(links)} pages | "
          f"{sum(map(len, links.values()))} relative links")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        raise SystemExit(f"FAIL | {exc}") from exc
