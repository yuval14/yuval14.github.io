"""Check public pages and notify IndexNow only about new or changed content."""
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.parse import urlsplit
import hashlib,json,sys,xml.etree.ElementTree as ET
from publication_gate import load_policy, validate_sources, validate_outputs, fail, findings
ROOT=Path(__file__).resolve().parents[1]
policy=load_policy()
fail(validate_sources(policy))
fail(validate_outputs(policy))
BASE="https://yuval14.github.io/"
KEY="9a762b44c11e4d01a6f5b8f0e44c02be"
state=ROOT/".discovery-state"/"hashes.json"; state.parent.mkdir(exist_ok=True)
old=json.loads(state.read_text()) if state.exists() else {}
def get(url):
    with urlopen(Request(url,headers={"User-Agent":"ResearchPortfolioDiscovery/1.0"}),timeout=20) as r:
        if r.status!=200 or urlsplit(r.geturl()).netloc!="yuval14.github.io": raise ValueError("Unexpected response")
        return r.read(8_000_001)
keyurl=BASE+KEY+".txt"
if get(keyurl).decode().strip()!=KEY: raise SystemExit("IndexNow key is not publicly verified; retry after Pages deployment.")
# Use published sitemap, not unpublished checkout.
xml=get(BASE+"sitemap.xml")
urls=[x.text for x in ET.fromstring(xml).iter() if x.tag.endswith("}loc")]
approved_urls={BASE+(p[:-len("index.html")] if p.endswith("index.html") else p) for p in policy["sources"] if p.endswith("index.html")} | set(policy["portals"])
if any(u not in approved_urls for u in urls): raise SystemExit("Published sitemap contains unapproved URLs")
deps={
"Artificial-Intelligence-Cyber-Shield":["knowledge-index.json","Knowledge-Map.md"],
"Cyber-Attribution":["Research-Data/README.md"],
"Cybersecurity-Detection-Engineering":["Research-Lab/baseline.json","Books-and-References/README.md","Research-Lab/DATASETS.md"],
"AI-Security-Tooling":["README.md"],
"Managing-the-Cyber-Frontline":["README.md"],
"Military-Strategy-Books":["CATALOG.md"]}
new=dict(old); changed=[]; errors=[]
for url in sorted(set(urls)):
    if not url.startswith(BASE) or urlsplit(url).netloc!="yuval14.github.io": continue
    try:
        body=get(url)
        if len(body)>8_000_000: raise ValueError("Page exceeds limit")
        if findings(body.decode("utf-8",errors="replace")): raise ValueError("Public page requires sensitivity review")
        h=hashlib.sha256(body)
        project=urlsplit(url).path.strip("/").split("/")[0]
        # Dynamic catalogs can change without changing the HTML shell.
        for path in deps.get(project,[]):
            dependency=get(BASE+project+"/"+path)
            if len(dependency)>8_000_000 or findings(dependency.decode("utf-8",errors="replace")): raise ValueError("Portal dependency requires sensitivity review")
            h.update(dependency)
        digest=h.hexdigest()
        if old.get(url)!=digest: changed.append(url); new[url]=digest
        print("OK",url)
    except Exception as exc:
        errors.append(url); print("CHECK FAILED",url,str(exc))
if errors:
    raise SystemExit("Notification blocked: one or more approved URLs could not be validated.")
if changed:
    payload=json.dumps({"host":"yuval14.github.io","key":KEY,"keyLocation":keyurl,"urlList":changed}).encode()
    with urlopen(Request("https://api.indexnow.org/indexnow",data=payload,headers={"Content-Type":"application/json; charset=utf-8"},method="POST"),timeout=30) as r:
        print("IndexNow response",r.status,"URLs",len(changed))
        if r.status not in (200,202): raise SystemExit("Unexpected response")
else: print("No changed URLs; no notification sent.")
state.write_text(json.dumps(new,indent=2)+"\n")
if errors: print("WARNING: unavailable URLs excluded:",len(errors))
