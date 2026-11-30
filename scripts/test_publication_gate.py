import unittest
from publication_gate import blob_sha, findings, load_policy, validate_sources
class GateTests(unittest.TestCase):
    def test_current_sources(self): self.assertEqual(validate_sources(load_policy()),[])
    def test_blob(self): self.assertEqual(blob_sha(b""),"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")
    def test_secret(self):
        self.assertIn("provider-token",findings("ghp_"+"A"*30))
        self.assertIn("private-key",findings("-----BEGIN "+"PRIVATE KEY-----"))
    def test_private(self):
        self.assertIn("email-address",findings("user"+"@example.com"))
        self.assertIn("internal-ip",findings("192.168."+"1.2"))
        self.assertIn("classification-marker",findings("NOT FOR "+"PUBLIC RELEASE"))
    def test_public(self): self.assertEqual(findings("ORCID 0000-0002-0781-1338; CVE-2026-1234; https://github.com/yuval14"),[])
if __name__=="__main__": unittest.main()
