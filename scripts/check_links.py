from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, unquote
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from concurrent.futures import ThreadPoolExecutor
import xml.etree.ElementTree as ET
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://yuval14.github.io/"
class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        for key in ("href", "src"):
            if a.get(key):
                self.links.append(a[key])

pages = {}
for p in ROOT.rglob("*.html"):
    if any(part.startswith(".") for part in p.relative_to(ROOT).parts):
        continue
    parser = Parser()
    parser.feed(p.read_text(encoding="utf-8"))
    pages[p.resolve()] = parser

failures = []
warnings = []
external = set()
def check(source, raw):
    if raw.startswith(("mailto:", "tel:", "data:", "javascript:")):
        return
    u = urlsplit(urljoin(source, raw))
    if u.scheme not in ("http", "https"):
        return
    if u.netloc != "yuval14.github.io":
        external.add(u._replace(fragment="").geturl())
        return
    # GitHub project Pages are separate deployments, not files in this checkout.
    if u.path.strip("/").split("/")[0] in ["Artificial-Intelligence-Cyber-Shield","Cyber-Attribution","Cybersecurity-Detection-Engineering","AI-Security-Tooling","Managing-the-Cyber-Frontline","Military-Strategy-Books"]:
        external.add(u._replace(fragment="").geturl())
        return
    target = (ROOT / unquote(u.path).lstrip("/")).resolve()
    if not target.is_relative_to(ROOT):
        failures.append(f"Outside site: {source} -> {raw}")
        return
    if target.is_dir():
        target = target / "index.html"
    if not target.is_file():
        failures.append(f"Missing local target: {source} -> {raw}")
    elif u.fragment and target in pages and unquote(u.fragment) not in pages[target].ids:
        failures.append(f"Missing anchor: {source} -> {raw}")

for path, parser in pages.items():
    rel = path.relative_to(ROOT).as_posix()
    source = urljoin(BASE, rel)
    for raw in parser.links:
        check(source, raw)
for name in ("sitemap.xml", "rss.xml"):
    root = ET.parse(ROOT / name).getroot()
    for node in root.iter():
        if node.tag.split("}")[-1] in ("loc", "link"):
            raw = node.text or node.attrib.get("href", "")
            if raw.strip():
                check(BASE, raw.strip())

def remote(url):
    try:
        with urlopen(Request(url, headers={"User-Agent":"ResearchPortfolioLinkCheck/1.0"}), timeout=15) as res:
            return None
    except HTTPError as e:
        return ("fail" if e.code in (404, 410) else "warn", f"HTTP {e.code}: {url}")
    except (URLError, TimeoutError, OSError) as e:
        return ("warn", f"External check inconclusive: {url}: {e}")

if "--external" in sys.argv:
    with ThreadPoolExecutor(max_workers=4) as pool:
        for result in pool.map(remote, sorted(external)):
            if result:
                (failures if result[0] == "fail" else warnings).append(result[1])
for w in warnings:
    print("WARNING:", w)
for f in failures:
    print("ERROR:", f)
print(f"Checked {len(pages)} HTML files; {len(external)} unique external URLs; {len(failures)} errors; {len(warnings)} warnings.")
sys.exit(bool(failures))
