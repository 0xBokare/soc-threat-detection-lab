"""Failure-path tests using memory only. No change to historical files."""
import io
import unittest
from unittest.mock import patch
from pathlib import Path

import check_evidence as check


class CheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = check.inventory()
        cls.docs, _ = check.parse_files(cls.files)
        cls.links = check.navigation(cls.files)
        cls.alert = next(p for p in cls.docs if p.name == "alert.json")

    def test_duplicate_manifest_path(self):
        csv = check.read(check.MANIFEST).splitlines()
        source = io.StringIO("\n".join(csv[:2] + [csv[1]]))
        with patch.object(Path, "open", return_value=source), \
                patch.object(Path, "read_bytes", return_value=b"test"), \
                patch.object(check, "digest", return_value=csv[1].split(",")[-1]), \
                self.assertRaisesRegex(ValueError, "Duplicate evidence path"):
            check.evidence(self.files)

    def test_corrupt_bytes(self):
        csv = check.read(check.MANIFEST)
        with patch.object(Path, "read_bytes", return_value=b"changed"), \
                patch.object(Path, "open", return_value=io.StringIO(csv)), \
                self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            check.evidence(self.files)

    def test_missing_alert_field(self):
        docs = self.docs.copy()
        doc = docs[self.alert].copy()
        doc["_source"] = doc["_source"].copy()
        del doc["_source"]["location"]
        docs[self.alert] = doc
        with self.assertRaisesRegex(ValueError, "location"):
            check.cases(docs, self.links)

    def test_missing_section(self):
        page = self.alert.parents[1] / "README.md"
        read = check.read
        with patch.object(check, "read", side_effect=lambda p: read(p).replace(
                "## 8. Alert Triage", "") if p == page else read(p)), self.assertRaises(ValueError):
            check.cases(self.docs, self.links)

    def test_links_and_images(self):
        for target in ("../outside", "missing.png", "#missing-fragment"):
            with self.subTest(target=target), patch.object(
                    check, "read", return_value=f"# Guide\n[Link]({target})"), \
                    self.assertRaises(ValueError):
                check.navigation({check.ROOT / "README.md"})

    def test_publication_guard(self):
        for name in ("client.keys", "wazuh-passwords.txt", "test.pcap"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check.publication_guard({check.ROOT / name})
        secret = b"ghp_" + b"x" * 36
        with patch.object(Path, "read_bytes", return_value=secret), self.assertRaises(ValueError) as exc:
            check.publication_guard({check.ROOT / "test.txt"})
        self.assertNotIn(secret.decode(), str(exc.exception))

    def test_native_templates_cannot_promote_an_unexecuted_test(self):
        docs, xml = check.parse_files(self.files)
        row = docs[check.ROOT / "validation/native-tests.json"]["records"][0]
        row["status"] = "PASS"
        with self.assertRaisesRegex(ValueError, "blank template"):
            check.native_templates(docs, xml)

    def test_malformed_inputs(self):
        for name, contents in (("invalid.xml", "<a>"), ("invalid.json", "{"),
                               ("duplicate.json", '{"id":1,"id":2}')):
            with self.subTest(name=name), patch.object(check, "read", return_value=contents), \
                    self.assertRaises(ValueError):
                check.parse_files({check.ROOT / name})


if __name__ == "__main__":
    unittest.main()
