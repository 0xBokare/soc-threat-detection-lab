"""Compare small, scoped SSH exports locally. Read-only, no raw payloads in output."""
import argparse
from datetime import datetime, timezone
from ipaddress import ip_address
from itertools import combinations
import json
from pathlib import Path
import re

LINE = re.compile(
    r"(?P<stamp>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) "
    r"(?P<host>\S+) (?P<program>sshd(?:-session)?)\[(?P<pid>\d+)\]: "
    r"(?P<body>(?P<outcome>Failed|Accepted) \S+ for (?:invalid user )?"
    r"(?P<account>\S+) from (?P<ip>\S+) port (?P<port>\d+)(?: .*)?)"
)
KEYS = ("time", "host", "pid", "ip", "port", "account", "outcome")


def source_time(value, year, offset):
    """Use the message clock. Never substitute the Wazuh alert timestamp."""
    if value[0].isalpha():
        if not year or not offset:
            return None
        stamp = datetime.strptime(f"{year} {value} {offset}", "%Y %b %d %H:%M:%S %z")
    else:
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:?\d\d)", value):
            return None
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return stamp.astimezone(timezone.utc)


def normalize(doc, year=None, offset=None):
    src = doc.get("_source", doc)
    if not isinstance(src, dict):
        return {"issues": ["invalid source"]}
    raw = src.get("full_log")
    match = LINE.fullmatch(raw.rstrip("\r\n")) if isinstance(raw, str) else None
    if not match:
        return {"issues": ["missing or unsupported SSH message"]}
    m = match.groupdict()
    issues = []
    try:
        time = source_time(m["stamp"], year, offset)
        if time is None:
            issues.append("unresolved source time")
        m["ip"] = str(ip_address(m["ip"]))
        m["port"] = int(m["port"])
        m["pid"] = int(m["pid"])
        if not 0 < m["port"] <= 65535 or not m["pid"]:
            issues.append("invalid PID or port")
        data = src.get("data", {})
        for name, key, convert in (("srcip", "ip", lambda v: str(ip_address(v))),
                                   ("srcport", "port", int), ("dstuser", "account", str)):
            if name in data and convert(data[name]) != m[key]:
                issues.append(f"decoded {name} conflicts with message")
    except (TypeError, ValueError, OverflowError):
        return {"issues": ["invalid source metadata"]}
    loc = src.get("location")
    agent = src.get("agent", {})
    if not isinstance(loc, str) or not loc.strip():
        issues.append("missing location")
    if not isinstance(agent, dict) or not agent.get("name"):
        issues.append("missing reporting agent")
    if issues:
        return {"issues": issues}
    # Compare the reporter and original host separately from the input route.
    m.update(time=time, host=(agent["name"], m["host"]), location=loc,
             agent_id=agent.get("id"), issues=[],
             document=(doc.get("_index"), doc.get("_id")), raw=raw)
    return m


def compare(a, b):
    issues = sorted(set(a["issues"] + b["issues"]))
    if issues:
        return {"classification": "incomplete", "issues": issues}
    changes = [key for key in KEYS if a[key] != b[key]]
    if a["agent_id"] and b["agent_id"] and a["agent_id"] != b["agent_id"]:
        changes.append("agent_id")
    same_document = all(a["document"]) and a["document"] == b["document"]
    same_body = (a["program"], a["body"]) == (b["program"], b["body"])
    result = {"different_fields": changes, "same_location": a["location"] == b["location"],
              "same_full_log": a["raw"] == b["raw"], "same_message_body": same_body}
    if same_document:
        result.update(classification="incomplete", issues=["same indexed document supplied twice"])
    elif changes == ["time"] and a["time"].replace(microsecond=0) == b["time"].replace(microsecond=0):
        result.update(classification="incomplete", issues=["subsecond discrepancy"])
    elif changes:
        result.update(classification="distinct")
    elif not same_body:
        result.update(classification="incomplete", issues=["message content differs"])
    else:
        result.update(classification="candidate")
    return result


def records(text):
    try:
        items = json.loads(text)
    except json.JSONDecodeError:
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(items, dict) and "hits" in items:
        items = items["hits"]["hits"]
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list) or not items or not all(isinstance(d, dict) for d in items):
        raise ValueError("Expected SSH records, JSON lines or search hits")
    return items


def analyze(docs, year=None, offset=None):
    if len(docs) > 200:
        raise ValueError("Scope the export to at most 200 records per comparison")
    normalized = [normalize(doc, year, offset) for doc in docs]
    pairs = [{"rows": [i + 1, j + 1], **compare(normalized[i], normalized[j])}
             for i, j in combinations(range(len(docs)), 2)]
    return {"records": len(docs), "pairs": pairs,
            "assessment": "unresolved" if not pairs else "pairwise review only"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--syslog-year", type=int)
    parser.add_argument("--syslog-offset", help="Known source offset such as +0000")
    args = parser.parse_args()
    if (args.syslog_year is None) != (args.syslog_offset is None):
        parser.error("Supply both source clock arguments or neither")
    try:
        docs = [d for p in args.files for d in records(p.read_text(encoding="utf-8-sig"))]
        print(json.dumps(analyze(docs, args.syslog_year, args.syslog_offset), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
