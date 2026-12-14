"""Write a self-contained, printable HTML report to stdout after offline checks."""
from html import escape
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=False,
                          stdout=subprocess.PIPE, encoding="utf-8").stdout.strip()


def cases():
    """Join retained alerts to the reviewed decisions, in investigation order."""
    decisions = re.findall(r"^### (.+?)\n.*?^\*\*Decision\*\* — ([^\n]+)",
                           read("reports/technical-report.md"), re.M | re.S)
    sections = dict(decisions)
    titles = dict(re.findall(r"^\| \[(\d{3}) · ([^]]+)\]", read("reports/technical-report.md"), re.M))
    alerts = sorted((ROOT / "investigations").glob("*/logs/alert.json"))
    if len(sections) != len(decisions) or len(titles) != len(decisions) or len(decisions) != len(alerts):
        raise ValueError("Each saved alert needs one technical report decision")
    rows = []
    for path in alerts:
        doc = json.loads(read(path))
        number = path.parents[1].name.split("-")[0].zfill(3)
        title = titles[number]
        decision = sections[title]
        rule = doc["_source"]["rule"]
        time = doc["fields"]["timestamp"][0].replace("T", " ").removesuffix("Z")
        ticket = read(f"incident-tickets/SOC-{number}.md")
        if doc["_id"] not in ticket:
            raise ValueError(f"Ticket mismatch for SOC-{number}")
        rows.append(f"""<article><div class="tag">SOC-{number}</div>
        <div><h3>{escape(title)}</h3>
        <small>{escape(time)} UTC · Rule {escape(rule['id'])} · Level {rule['level']}</small>
        <p>{escape(decision)}</p></div></article>""")
    return "\n".join(rows)


STYLE = """
@page { size:A4; margin:15mm 17mm }
* { box-sizing:border-box }
body { margin:0; font:11pt/1.4 Arial,sans-serif; color:#162e42; background:#e8eef2 }
section { max-width:210mm; padding:16mm; margin:20px auto; background:white }
header { display:flex; justify-content:space-between; padding-bottom:8pt;
         border-bottom:2pt solid #08796e; font-size:9pt; letter-spacing:1pt }
h1 { letter-spacing:-1pt; font-size:25pt; margin:13pt 0 2pt }
h2 { font-size:14pt; margin:15pt 0 5pt }
h3 { font-size:12pt; margin:0 }
p { margin:4pt 0 7pt }
small { color:#435e72; font-size:9pt }
article { display:grid; grid-template-columns:62pt 1fr; border-top:1px solid #cedbe4;
          padding:9pt 0 3pt; break-inside:avoid }
.tag,header,th { color:#06665e; font-weight:bold }
.tag { font: bold 10pt/1.7 monospace }
table { width:100%; border-collapse:collapse; font-size:10pt }
th,td { padding:5pt 4pt; text-align:left; border-bottom:1px solid #cedbe4 }
td:last-child { white-space:nowrap }
aside { padding:8pt 11pt; border-left:3pt solid #08796e; background:#f1f6f8; margin:10pt 0 }
ul { padding-left:15pt; margin:5pt 0; font-size:10pt }
li { margin-bottom:3pt }
@media print {
  body { background:white }
  section { padding:0; margin:0; break-after:page }
  section:last-child { break-after:auto }
}
"""


def render():
    # Do not publish stale PASS text from a previous run.
    integrity = run(sys.executable, "-IB", "validation/check_evidence.py")
    synthetic = run("node", "validation/run-fixtures.mjs").splitlines()
    results = [integrity, *synthetic]
    if not synthetic or not all(line.startswith("PASS | ") for line in results):
        raise ValueError("Missing or unexpected offline result")
    checks = "".join(f"<li>{escape(line)}</li>" for line in results)
    templates = json.loads(read("validation/native-tests.json"))["records"]
    native = "".join(
        f"<tr><td>{row['rule_id']}</td><td>{escape(row['engine'])} {escape(row['target_version'])}"
        f"</td><td>{escape(row['required_telemetry'])}</td><td>{escape(row['status'])}</td></tr>"
        for row in templates
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>SOC Threat Detection Lab | Balaji Subhash Bokare</title><style>{STYLE}</style></head>
<body><section>
<header><span>SECURITY OPERATIONS</span><span>01 / 02</span></header>
<h1>SOC Threat Detection Lab</h1>
<small>Balaji Subhash Bokare · Historical exercises · 6–14 December 2026</small>
<p>Kali hosted two VirtualBox guests. Ubuntu handled local monitoring, Suricata and the
Wazuh stack. One Windows endpoint supplied Sysmon process events.</p>
<aside>Five authorized exercises produced indexed evidence. The selected records support
closure as lab activity. They establish no compromise or completed containment.</aside>
<h2>Historical investigations</h2>
{cases()}
</section><section>
<header><span>VALIDATION &amp; LIMITS</span><span>02 / 02</span></header>
<h1>Detection validation</h1>
<p>The preserved rules cover a single SSH source match (100200) and ICMP type 8 toward
HOME_NET (1000001). Neither measures repetition.</p>
<h2>Offline results from this build</h2>
<ul>{checks}</ul>
<p>These checks cover repository integrity and a limited synthetic model.
Native rule selection and fresh end-to-end delivery require separate lab evidence.</p>
<h2>Experimental rules · native tests</h2>
<table><thead><tr><th>ID</th><th>Target</th><th>Input</th><th>Status</th></tr></thead>
<tbody>{native}</tbody></table>
<h2>Evidence unavailable</h2>
<p>Only one export survives from the six SSH results and one from the later pair.
The 80 ms separation cannot confirm duplicate ingestion. The original 100005 and
100503 XML and historical Sysmon policy remain unavailable.</p>
<h2>Operational limits</h2>
<p>New live delivery and recovery tests are NOT RUN. The sensor saw traffic reaching
Ubuntu. Subnet-wide visibility, detection accuracy and response times are unmeasured.</p>
<aside>Next validation priority · Preserve the full SSH messages and compare original
timestamps, reporting hosts, session identifiers and input locations before relying on counts.</aside>
<small>Source · 0xBokare/soc-threat-detection-lab · technical report and validation records</small>
</section></body></html>"""


if __name__ == "__main__":
    sys.stdout.buffer.write((render() + "\n").encode("utf-8"))
