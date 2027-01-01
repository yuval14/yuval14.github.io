import tempfile, unittest, json
from pathlib import Path
from datetime import date
from research_intelligence import allowed, blob_sha, record, tag_document, citation_signals, checked_file, REPOS
from research_catalog import Catalog

ROOT=Path(__file__).resolve().parents[1]
class IntelligenceTest(unittest.TestCase):
    def test_scope(self):
        self.assertFalse(allowed("AI-Security-Tooling","supporting_materials/proof.md"))
        self.assertFalse(allowed("Cyber-Attribution","LICENSE.md"))
        self.assertTrue(allowed("Cyber-Attribution","Frameworks/evidence.md"))
    def test_aliases(self):
        self.assertIn("agent-security",tag_document("Agentic AI Security","topic.md","Agent containment and MCP server"))
    def test_reference_metadata_no_full_url(self):
        count,doi,hosts=citation_signals("https://nist.gov/one https://nist.gov/one#two 10.1234/abc")
        self.assertEqual((count,doi,hosts),(1,1,["nist.gov"]))
    def test_fingerprint_mismatch(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"repo";p.mkdir();(p/"a.md").write_text("# A")
            self.assertEqual(checked_file(Path(t),"repo","a.md",blob_sha(b"# A")),"# A")
            with self.assertRaises(ValueError): checked_file(Path(t),"repo","a.md","0"*40)
    def test_date_is_not_inferred(self):
        r=record("Cyber-Attribution","main","a"*40,"Frameworks/test.md","b"*40,"# Attribution\n2026 is mentioned.",date(2027,1,1))
        self.assertIsNone(r["review_date"])
    def test_published_integrity(self):
        c=Catalog(ROOT/"research-intelligence")
        self.assertEqual(len(c.docs),c.metrics["documents"])
        nodes={x["id"] for x in c.graph["nodes"]}
        self.assertTrue(all(e["source"] in nodes and e["target"] in nodes for e in c.graph["edges"]))
        self.assertEqual(len(nodes),c.metrics["graph"]["nodes"])
        result=c.search("agent containment",limit=5)
        self.assertGreater(result["total"],0)
        self.assertLessEqual(len(result["results"]),5)
        self.assertTrue(c.crosswalk("NIST"))
if __name__=="__main__": unittest.main()
