import unittest
from unittest.mock import patch
import socket
import portfolio_quality as q

class QualityTests(unittest.TestCase):
    def test_extract_balanced_markdown_and_fences(self):
        body = "# hi\n[doc](a-(b).md)\n[web](https://example.org/a)\n```\n[ignore](no.md)\n```\n<https://example.org/b>\n"
        links = q.extract("r", "README.md", body)
        self.assertEqual([x.target for x in links], ["a-(b).md", "https://example.org/a", "https://example.org/b"])
    def test_md_anchors(self):
        self.assertEqual(q.anchors("# Hello, world!\n## Hello, world!\n# AI & Cyber", ".md"),
                         {"hello-world", "hello-world-1", "ai--cyber"})
    def test_cross_repo_and_pages(self):
        self.assertEqual(q.locate(q.SITE, "index.html", "https://github.com/yuval14/"+q.SHIELD+"/blob/master/README.md"),
                         ("internal", q.SHIELD, "README.md", "", False))
        self.assertEqual(q.locate(q.SITE, "index.html", "https://github.com/yuval14/"+q.SHIELD+"/blob/main/README.md")[0], "external")
        self.assertEqual(q.locate(q.SITE, "index.html", "https://yuval14.github.io/"+q.SHIELD+"/explorer.html"),
                         ("internal", q.SHIELD, "explorer.html", "", True))
    def test_relative_escape_and_dirs(self):
        self.assertEqual(q.locate("r", "sub/README.md", "../file.md")[2], "file.md")
        self.assertIsNone(q.locate("r", "README.md", "../file.md")[2])
        self.assertEqual(q.resolve_path({"sub/README.md"}, "sub", True), "sub/README.md")
        self.assertIsNone(q.resolve_path({"sub/example.md"}, "sub", True))
    def test_remote_policy(self):
        for x in ["https://" + "test-user" + ":" + "test-placeholder" + "@" + "foo.org", "http://localhost", "https://foo.org/?token=x", "https://foo.org:8080", "https://example.com"]:
            self.assertIsNone(q.safe_url(x))
        with patch.object(socket, "getaddrinfo", return_value=[(0,0,0,"",("127.0.0.1",0))]):
            with self.assertRaises(ValueError):
                q.public_host("https://news.example.edu")
    def test_json_paths(self):
        self.assertEqual([x.target for x in q.extract("a","index.json",'[{"path":"abc.md","title":"not a URL","url":"https://foo.org"}]')],
                         ["abc.md","https://foo.org"])
    def test_duplicate_candidates(self):
        lines = "# Research methodology\n" + " ".join("word"+str(i) for i in range(105))
        self.assertEqual(len(q.duplicate_candidates({("a","topic.md"):lines,("b","topic.md"):lines})),1)
        self.assertEqual(len(q.duplicate_candidates({("a","README.md"):lines,("b","README.md"):lines})),0)
if __name__ == "__main__":
    unittest.main()
