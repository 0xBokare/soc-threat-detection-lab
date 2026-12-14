"""Synthetic SSH comparisons plus a guard for each unresolved historical export."""
import json
from pathlib import Path
import unittest

from reconcile_ssh import analyze, records

# Synthetic records for parsing only. No authentication attempts are made.
LINE = "2026-12-10T10:00:00Z lab sshd[17]: Failed password for demo from 192.0.2.4 port 41001 ssh2"


def record(line=LINE, location="journald", host="lab", **fields):
    return {"full_log": line, "location": location, "agent": {"name": host}, **fields}


def pair(a, b, *clock):
    return analyze([a, b], *clock)["pairs"][0]


class ReconciliationTests(unittest.TestCase):
    def test_candidate_preserves_both_inputs(self):
        first, second = record(), record(location="/var/log/auth.log")
        before = json.dumps([first, second])
        outcome = pair(first, second)
        self.assertEqual(outcome["classification"], "candidate")
        self.assertFalse(outcome["same_location"])
        self.assertTrue(outcome["same_full_log"])
        self.assertEqual(json.dumps([first, second]), before)
        self.assertNotIn("demo", json.dumps(outcome))

    def test_distinct_fields(self):
        for old, new, key in (("10:00:00", "10:00:01", "time"), ("lab", "other", "host"),
                              ("[17]", "[18]", "pid"), (".4 ", ".5 ", "ip"),
                              ("41001", "41002", "port"), ("demo", "other", "account"),
                              ("Failed", "Accepted", "outcome")):
            with self.subTest(key=key):
                result = pair(record(), record(LINE.replace(old, new)))
                self.assertEqual(result["classification"], "distinct")
                self.assertEqual(result["different_fields"], [key])
        self.assertEqual(pair(record(), record(host="other"))["classification"], "distinct")

    def test_missing_or_conflicting_metadata(self):
        for other in (record(location=None), record(line=None), record(data={"srcport": "44"}),
                      record(LINE.replace("password", "publickey")), record(LINE.replace("Z", ".125Z"))):
            with self.subTest():
                self.assertEqual(pair(record(), other)["classification"], "incomplete")

    def test_source_clock_and_envelopes(self):
        local = record(LINE.replace("2026-12-10T10:00:00Z", "Dec 10 10:00:00"))
        local["timestamp"] = "2026-12-10T11:00:00Z"
        self.assertEqual(pair(local, record())["classification"], "incomplete")
        self.assertEqual(pair(local, record(), 2026, "+0000")["classification"], "candidate")
        shifted = record(LINE.replace("10:00:00Z", "15:30:00+05:30"))
        self.assertEqual(pair(record(), shifted)["classification"], "candidate")
        wrapper = {"_index": "synthetic", "_id": "one", "_source": record()}
        self.assertEqual(pair(wrapper, wrapper)["classification"], "incomplete")
        for text in (json.dumps([wrapper, shifted]), json.dumps({"hits": {"hits": [wrapper, shifted]}}),
                     json.dumps(wrapper) + "\n" + json.dumps(shifted)):
            self.assertEqual(analyze(records(text))["pairs"][0]["classification"], "candidate")

    def test_unresolved_exports(self):
        root = Path(__file__).resolve().parents[1] / "investigations"
        for case in ("02", "05"):
            path = next(root.glob(case + "-*/logs/alert.json"))
            result = analyze(records(path.read_text(encoding="utf-8")), 2026, "+0000")
            self.assertEqual(result, {"records": 1, "pairs": [], "assessment": "unresolved"})
