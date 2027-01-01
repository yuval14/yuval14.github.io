"""Regression tests for exact-content historical false-positive classification."""
import hashlib
import unittest
from pathlib import Path
import security_deep_audit as audit

class HistoryAuditTests(unittest.TestCase):
    def setUp(self):
        audit.counts.clear()
        audit.findings.clear()
        source = (Path(__file__).parent / "test_portfolio_quality.py").read_bytes()
        current = b'"https://" + "test-user" + ":" + "test-placeholder" + "@" + "foo.org"'
        old = b'"https://' + b'user' + b':' + b'pass' + b'@foo.org"'
        self.assertEqual(source.count(current), 1)
        self.fixture = source.replace(current, old)
        self.assertEqual(hashlib.sha256(self.fixture).hexdigest(), audit.LEGACY_SYNTHETIC_FIXTURE_SHA256)

    def test_exact_historical_fixture_is_counted_not_failed(self):
        audit.scan(self.fixture, "history")
        self.assertEqual(audit.findings, {})
        self.assertEqual(audit.counts["reviewed_historical_synthetic_fixture_matches"], 1)

    def test_modified_blob_is_not_exempt(self):
        audit.scan(self.fixture + b"\n", "history")
        self.assertEqual(audit.findings["history:credential-url"], 1)
        self.assertEqual(audit.counts["reviewed_historical_synthetic_fixture_matches"], 0)

    def test_scope_is_not_exempt(self):
        audit.scan(self.fixture, "metadata")
        self.assertEqual(audit.findings["metadata:credential-url"], 1)

    def test_unrelated_url_and_token_remain_findings(self):
        content = b"https://" + b"another" + b":" + b"example" + b"@foo.org"
        content += b" " + b"ghp_" + b"x" * 36
        audit.scan(content, "history")
        self.assertEqual(audit.findings["history:credential-url"], 1)
        self.assertEqual(audit.findings["history:github-token"], 1)

if __name__ == "__main__":
    unittest.main()
