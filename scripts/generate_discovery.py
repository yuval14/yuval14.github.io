"""Generate discovery files from canonical local pages and project catalog."""
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urlsplit
import json, re, xml.etree.ElementTree as ET
from publication_gate import load_policy, validate_sources, validate_outputs, fail
ROOT=Path(__file__).resolve().parents[1]
policy=load_policy()
fail(validate_sources(policy))
BASE="https://yuval14.github.io/"
class Page(HTMLParser):
    def __init__(self):
        super().__init__(); self.title=[]; self.body=[]; self.in_title=False; self.in_body=False; self.skip=0; self.description=""
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="title": self.in_title=True
        if tag=="body": self.in_body=True
        if tag in ("script","style"): self.skip+=1
        if tag=="meta" and a.get("name")=="description": self.description=a.get("content","")
    def handle_endtag(self,tag):
        if tag=="title": self.in_title=False
        if tag=="body": self.in_body=False
        if tag in ("script","style"): self.skip=max(0,self.skip-1)
    def handle_data(self,data):
        if self.in_title: self.title.append(data)
        if self.in_body and not self.skip: self.body.append(data)
def clean(s): return re.sub(r"\s+"," ",s).strip()
catalog=json.loads((ROOT/"catalog.json").read_text())
projects=catalog["projects"]
records=[]
for path in sorted(policy["sources"]):
    if path == "catalog.json": continue
    p=ROOT/path
    parser=Page(); parser.feed(p.read_text(encoding="utf-8"))
    url=BASE+p.parent.relative_to(ROOT).as_posix().removeprefix("./").strip(".")
    if not url.endswith("/"): url+="/"
    records.append({"title":clean(" ".join(parser.title)),"url":url,"description":parser.description,"text":clean(" ".join(parser.body))})
portals=[]
for p in projects:
    for u in [p["interactivePortal"],*p.get("additionalPortals",[])]:
        if u not in policy["portals"]: raise ValueError("Portal not approved")
        portals.append((p["name"],u))
urls=sorted(set([r["url"] for r in records if not r["url"].endswith("/search/")]+[u for _,u in portals]))
ns="http://www.sitemaps.org/schemas/sitemap/0.9"; ET.register_namespace("",ns)
root=ET.Element("{"+ns+"}urlset")
for u in urls: ET.SubElement(ET.SubElement(root,"{"+ns+"}url"),"{"+ns+"}loc").text=u
ET.indent(root,space="  ")
(ROOT/"sitemap.xml").write_bytes(ET.tostring(root,encoding="utf-8",xml_declaration=True)+b"\n")
header="# Yuval Sinay - Research Portfolio\n\n> Public research on cybersecurity, emerging technologies and national security.\n\n"
short=header+"## Navigation\n\n"+"".join(f"- [{r['title']}]({r['url']})\n" for r in records)+"\n## Projects\n\n"
for p in projects:
    short+=f"- [{p['name']}]({p['landingPage']}): {p['description']}. {p.get('status','')} [Repository]({p['url']}) · [Interactive portal]({p['interactivePortal']}) · [Citation]({p['citation']})\n"
short+="\n## Additional portals\n\n"+"".join(f"- [{name}]({u})\n" for name,u in portals)+"\n## Discovery\n\n- [Full portfolio text]("+BASE+"llms-full.txt)\n- [Machine-readable catalog]("+BASE+"catalog.json)\n- [RSS]("+BASE+"rss.xml)\n\nSource repositories govern licensing, status and limitations. This index does not grant rights to third-party content.\n"
(ROOT/"llms.txt").write_text(short,encoding="utf-8")
full=short+"\n## Portfolio page text\n\n"+"\n\n".join(f"### {r['title']}\n\nSource: {r['url']}\n\n{r['text']}" for r in records)+"\n"
(ROOT/"llms-full.txt").write_text(full,encoding="utf-8")
(ROOT/"search-index.json").write_text(json.dumps(records,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
fail(validate_outputs(policy))
print(f"Generated {len(urls)} sitemap URLs, {len(records)} local search records and AI discovery files.")
