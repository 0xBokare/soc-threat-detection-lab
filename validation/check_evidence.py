"""Read-only checks. Requires Python 3.9+. Does not start or emulate detection engines."""
import csv
import hashlib
import json
import re
from pathlib import Path
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
if not __debug__:
    raise SystemExit("Run without -O")
with (root / "validation/evidence-manifest.csv").open(encoding="utf-8") as f:
    entries = list(csv.DictReader(f))
assert len(entries) == len({row["path"] for row in entries}) == 57
for row in entries:
    path = root / row["path"]
    assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"], path
cases = sorted((root / "investigations").glob("*/logs/alert.json"))
alerts = [json.loads(p.read_text(encoding="utf-8"))["_source"] for p in cases]
assert [a["rule"]["id"] for a in alerts] == ["100005","5760","92027","554","100200"]
net, ssh, ps, fim, custom = alerts
assert net["data"]["alert"]["signature_id"] == "1000001"
assert "sid:1000001;" in (root / "rules/suricata/local.rules").read_text()
assert ssh["location"] == "journald" and ssh["data"]["dstuser"] == "ubantu"
assert "SOC_SCENARIO_2_TEST_001" in ps["data"]["win"]["eventdata"]["commandLine"]
assert fim["syscheck"]["event"] == "added"
assert hashlib.sha256(b"SOC_FIM_NEW_FILE_001 - New file detection test\n").hexdigest() == fim["syscheck"]["sha256_after"]
rule = ET.parse(root / "rules/wazuh/local_rules.xml").find("rule")
assert rule.get("id") == custom["rule"]["id"] and rule.findtext("if_sid") == "5716"
assert int(rule.get("level")) == custom["rule"]["level"] == 10
assert rule.findtext("srcip") == custom["data"]["srcip"]
ET.parse(root / "configurations/wazuh/manager-ossec.conf")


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


pages = {p: p.read_text(encoding="utf-8") for p in root.rglob("*.md")}
headings = {p: heading_ids(body) for p, body in pages.items()}
index = root / "README.md"
indexed = set()
count = 0
for md, body in pages.items():
    assert body.count("```") % 2 == 0, md
    for url in re.findall(r"\]\(([^)]+)\)",body):
        if url.startswith(("https://","http://")):
            continue
        path, _, fragment = url.partition("#")
        target = (md.parent / path).resolve() if path else md
        assert root in target.parents and target.exists(), (md, url)
        if fragment:
            assert fragment in headings.get(target, set()), (md, url)
        if md == index:
            indexed.add(target)
        count += 1
missing = pages.keys() - indexed - {index}
assert not missing, ("Missing from the project index", sorted(missing))
for path in cases:
    case = path.parents[1]
    body = (case / "README.md").read_text(encoding="utf-8")
    assert re.findall(r"^## (\d+)\.",body,re.M) == list(map(str,range(1,21)))
    for png in (case / "evidence").glob("*.png"):
        assert "](evidence/"+png.name+")" in body, png
print(f"PASS | {len(entries)} evidence hashes | 5 cases | {count} relative links")
