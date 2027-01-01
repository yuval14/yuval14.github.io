"""Metadata-only research index builder; source repositories remain authoritative."""
from __future__ import annotations
import argparse, collections, hashlib, json, re, subprocess
from datetime import date, datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urlsplit
from publication_gate import findings

OWNER = "yuval14"
REPOS = {
    "Artificial-Intelligence-Cyber-Shield": ("master", "AI security and assurance"),
    "Cyber-Attribution": ("main", "Cyber attribution, intelligence and evidence"),
    "Cybersecurity-Detection-Engineering": ("main", "Detection engineering and hunting"),
    "AI-Security-Tooling": ("main", "Security assessment tools"),
    "Managing-the-Cyber-Frontline": ("main", "Cyber leadership and management"),
    "Military-Strategy-Books": ("main", "Military strategy bibliography"),
}
GOV = {"LICENSE.md","LICENSE-POLICY.md","CONTRIBUTING.md","CODE_OF_CONDUCT.md","ROADMAP.md","RESPONSIBLE-USE.md","SECURITY.md","SECURITY-HYGIENE.md","CHANGELOG.md","TERMS_OF_USE.md","SOURCES_AND_METHOD.md","CREATIVE-COMMONS-NOTICE.md","Knowledge-Map.md","CONTENT-OWNERSHIP.md"}
EXCLUDED = {".github", "Research-Portfolio-Deployment", "supporting_materials", "scripts"}
TOPICS = {
    "agent-security": ("Agentic AI security", ["agentic ai","autonomous agent","ai agent","agent containment","mcp server","agent security","סוכני בינה מלאכותית"]),
    "ai-governance": ("AI governance and assurance", ["ai governance","ai assurance","ai risk management","responsible ai","human oversight","ai safety","ממשל בינה מלאכותית"]),
    "model-integrity": ("Model integrity and robustness", ["model integrity","model poisoning","adversarial machine learning","prompt injection","jailbreak","model backdoor","rag security"]),
    "detection": ("Detection engineering", ["detection engineering","sigma rule","security monitoring","detection quality","detection assurance","telemetry","גילוי"]),
    "threat-hunting": ("Threat hunting and CTI", ["threat hunting","cyber threat intelligence","threat intelligence","indicator of compromise","threat landscape"]),
    "attribution": ("Cyber attribution and evidence", ["cyber attribution","attribution framework","evidential","source evaluation","forensic evidence","counter-attribution","ייחוס"]),
    "incident-response": ("Incident response and recovery", ["incident response","incident management","forensics","dfir","containment","recovery","תגובה לאירוע"]),
    "supply-chain": ("Supply chain and integrity", ["supply chain","sbom","aibom","provenance","dependency","software integrity","שרשרת אספקה"]),
    "ai-red-team": ("Security testing and red teaming", ["red team","red teaming","security evaluation","adversarial testing","penetration testing","test case"]),
    "strategic-foresight": ("Strategic foresight and emerging technology", ["strategic foresight","horizon scanning","emerging technolog","future scenario","anticipatory governance","טכנולוגיות מפציעות"]),
    "national-resilience": ("National resilience and systemic risk", ["national resilience","systemic risk","national cyber","critical infrastructure","concentration risk","חוסן לאומי"]),
    "military-strategy": ("Military strategy and manoeuvre", ["military strategy","military doctrine","cyber manoeuvre","cyber maneuver","grand strategy","offense-defense","deterrence","אסטרטגיה"]),
    "cognitive-warfare": ("Influence and cognitive warfare", ["influence operations","cognitive warfare","information warfare","disinformation","psychological operations","synthetic media","השפעה"]),
    "cryptographic-resilience": ("Cryptographic resilience", ["post-quantum","pqc","cryptographic resilience","crypto agility","cryptanalysis","quantum computing","קריפטוגרפיה"]),
    "ot-security": ("OT and cyber-physical security", ["operational technology","ot/ics","ics security","industrial control","cyber-physical"]),
    "cloud-security": ("Cloud security and SOC", ["cloud security","cloud soc","google cloud","aws cloud","cloud security posture"]),
    "leadership": ("Cyber leadership and workforce", ["cyber leadership","workforce","cyber management","leadership","risk ownership","מנהיגות","ניהול"]),
    "virtual-patching": ("Virtual patching and vulnerability management", ["virtual patching","vulnerability management","exploit mitigation","patch prioritization"]),
    "research-methods": ("Research methods and datasets", ["research methodology","dataset","bibliography","systematic review","evidence assessment","research gap","data source"]),
}
STANDARDS = {
    "NIST CSF 2.0": r"\bNIST\s+(?:CSF|Cybersecurity Framework)\s*2\.0\b",
    "NIST AI RMF": r"\bNIST\s+(?:AI\s+RMF|AI\s+Risk Management Framework)\b",
    "NIST SP 800-53": r"\b(?:NIST\s+)?SP\s*800[-–]53\b",
    "MITRE ATT&CK": r"\b(?:MITRE\s+)?ATT&CK\b",
    "MITRE ATLAS": r"\bMITRE\s+ATLAS\b",
    "MITRE D3FEND": r"\b(?:MITRE\s+)?D3FEND\b",
    "OWASP AI": r"\bOWASP\b",
    "ISO/IEC 42001": r"\bISO(?:\s*/\s*IEC)?\s*42001\b",
    "ISO/IEC 27001": r"\bISO(?:\s*/\s*IEC)?\s*27001\b",
    "ISO/IEC 23894": r"\bISO(?:\s*/\s*IEC)?\s*23894\b",
    "ETSI AI": r"\bETSI\b",
    "CSA AI Controls Matrix": r"\b(?:CSA\s+(?:AI Controls Matrix|AICM)|Cloud Security Alliance\s+AI Controls Matrix)\b",
    "Sigma": r"\bSigma\s+(?:rules?|correlation|specification)\b",
    "EU AI Act": r"\b(?:EU|European Union)\s+AI Act\b",
}
URL = re.compile(r"https?://[^\s<>\"\x60\]]+")
DOI = re.compile(r"\b10\.\d{4,9}/[^\s<>\"\x60\]\)]+", re.I)
DATE = re.compile(r"(?i)\b(?:last reviewed|reviewed on|review date|last updated)\s*[:* ]*\s*(\d{4}-\d{2}-\d{2})\b")
FENCE = re.compile(r"(?ms)^ {0,3}(```+|~~~+)[^\n]*\n.*?^ {0,3}\1[^\n]*$")
MAX_BYTES=700_000
SCHEMA=1

def dump(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    text=json.dumps(obj,ensure_ascii=False,separators=(",",":"))+"\n"
    kinds=findings(text)
    if kinds:
        raise ValueError(f"Candidate output failed sensitivity checks: {path.name}: {', '.join(kinds)}")
    path.write_text(text,encoding="utf-8")

def blob_sha(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def git_manifest(root):
    result=[]
    for repo,(branch,_) in REPOS.items():
        p=root/repo
        rev=subprocess.check_output(["git","-C",str(p),"rev-parse","HEAD"],text=True).strip()
        raw=subprocess.check_output(["git","-C",str(p),"ls-tree","-r","-z","HEAD"])
        files={}
        for entry in raw.split(b"\0"):
            if not entry: continue
            meta,path=entry.split(b"\t",1)
            mode,kind,sha=meta.decode().split()
            if kind=="blob" and mode!="120000":
                files[path.decode("utf-8")]=sha
        result.append({"repository":repo,"branch":branch,"revision":rev,"files":files})
    return result

def allowed(repo,path):
    p=PurePosixPath(path)
    return (p.suffix.lower()==".md" and not EXCLUDED.intersection(p.parts) and
            p.name not in GOV and
            (path!="README.md" or repo=="Managing-the-Cyber-Frontline"))

def canonical(repo,ref,path):
    return f"https://github.com/{OWNER}/{repo}/blob/{ref}/"+quote(path,safe="/")

def checked_file(root, repo, path, sha):
    base=(root/repo).resolve()
    file=base/path
    if not file.resolve().is_relative_to(base) or file.is_symlink() or not file.is_file():
        raise ValueError(f"Unsafe or missing source: {repo}/{path}")
    data=file.read_bytes()
    if len(data)>MAX_BYTES: raise ValueError(f"Source exceeds configured limit: {repo}/{path}")
    if blob_sha(data)!=sha: raise ValueError(f"Source fingerprint mismatch: {repo}/{path}")
    return data.decode("utf-8")

def title_from(body,path):
    match=re.search(r"^#\s+(.+?)\s*$",body,re.M)
    raw=match.group(1) if match else PurePosixPath(path).stem.replace("-"," ").replace("_"," ")
    if raw.lower()=="readme":
        raw=PurePosixPath(path).parent.name.replace("-"," ").replace("_"," ")
    return re.sub(r"[*`#]","",raw).strip()[:200]

def tag_document(title,path,body):
    prose=FENCE.sub("",body).lower()
    prominent=(title+" "+path.replace("-"," ").replace("_"," ")+" "+ " ".join(re.findall(r"^#{1,6}\s+(.+)$",prose,re.M))).lower()
    scores={}
    for key,(_,aliases) in TOPICS.items():
        a=sum(3 for x in aliases if x.lower() in prominent)
        b=sum(1 for x in aliases if x.lower() in prose)
        if a or b>=2:
            scores[key]=a+b
    return sorted(scores,key=lambda x:(-scores[x],x))[:8]

def citation_signals(body):
    urls=set()
    domains=collections.Counter()
    for m in URL.finditer(FENCE.sub("",body)):
        try:
            u=urlsplit(m.group().rstrip(".,;:)"))
            h=(u.hostname or "").lower()
            if not h or u.username or u.password or h in {"github.com","yuval14.github.io"} and "/yuval14/" in u.path:
                continue
            if "." not in h or h.endswith((".local",".internal",".test",".invalid")): continue
            # Store only normalized host counts, never copied query strings, paths or contact details.
            key=(h,u.path)
            if key not in urls:
                urls.add(key)
                domains[h]+=1
        except ValueError: continue
    # DOI count only; individual identifiers remain in the authoritative sources.
    doi={m.group().rstrip(".,;") for m in DOI.finditer(body)}
    return len(urls), len(doi), [k for k,v in domains.most_common(5)]

def review_date(body):
    for m in DATE.finditer(body):
        try: return date.fromisoformat(m[1]).isoformat()
        except ValueError: pass
    return None

def classify(repo,path,title):
    p=path.lower()
    if repo=="AI-Security-Tooling": return "workbook-documentation"
    if repo=="Military-Strategy-Books" or "/books/" in "/"+p: return "bibliography"
    if repo=="Managing-the-Cyber-Frontline": return "forthcoming-book-metadata"
    if "research-data" in p or "datasets" in p: return "dataset-directory"
    if "case-stud" in p or "incident-repositor" in p: return "case-study-directory"
    if "framework" in p: return "framework-reference"
    return "research-note"

def record(repo,branch,revision,path,sha,body,today):
    title=title_from(body,path)
    count,dois,domains=citation_signals(body)
    reviewed=review_date(body)
    age=(today-date.fromisoformat(reviewed)).days if reviewed else None
    state="review-date-not-recorded" if age is None else "review-date-future" if age<0 else "review-due" if age>180 else "review-date-within-180-days"
    # Check any extracted free-text metadata using the existing publication gate.
    if findings(title) or findings(path):
        raise ValueError(f"Source metadata needs sensitivity review: {repo}/{path}")
    return {"id":hashlib.sha256((repo+"/"+path).encode()).hexdigest()[:20],
        "repository":repo,"path":path,"title":title,"kind":classify(repo,path,title),
        "url":canonical(repo,branch,path),"permalink":canonical(repo,revision,path),
        "source_revision":revision,"blob_sha":sha,"topics":tag_document(title,path,body),
        "standards":[k for k,p in STANDARDS.items() if re.search(p,body,re.I)],
        "reference_urls":count,"doi_mentions":dois,"source_domains":domains,
        "review_date":reviewed,"review_state":state}

def build(root,manifest,output,baseline=None,published=False):
    now=datetime.now(timezone.utc); today=now.date()
    if set(x["repository"] for x in manifest)!=set(REPOS): raise ValueError("Manifest repository scope mismatch")
    all_docs=[]; shards=[]; seen_ids=set()
    for m in manifest:
        repo=m["repository"]; branch=m["branch"]; rev=m["revision"]; files=m["files"]
        if branch!=REPOS[repo][0] or not re.fullmatch(r"[a-f0-9]{40}",rev): raise ValueError("Invalid manifest revision or branch")
        docs=[]
        for path,sha in sorted(files.items()):
            if not allowed(repo,path): continue
            body=checked_file(root,repo,path,sha)
            r=record(repo,branch,rev,path,sha,body,today)
            if r["id"] in seen_ids: raise ValueError("Duplicate document identifier")
            seen_ids.add(r["id"]); docs.append(r)
        all_docs.extend(docs)
        filename="documents/"+repo+".json"
        dump(output/filename,docs)
        shards.append({"repository":repo,"branch":branch,"revision":rev,"scope":REPOS[repo][1],"path":filename,"documents":len(docs)})
    topic_counts=collections.Counter(t for d in all_docs for t in d["topics"])
    std_counts=collections.Counter(s for d in all_docs for s in d["standards"])
    topics=[{"id":k,"title":v[0],"aliases":v[1],"documents":topic_counts[k]} for k,v in TOPICS.items()]
    standards=[]
    for name in STANDARDS:
        matches=[d for d in all_docs if name in d["standards"]]
        coverage={t:[d["id"] for d in matches if t in d["topics"]] for t in TOPICS}
        standards.append({"name":name,"documents":len(matches),"document_ids":[d["id"] for d in matches],
                          "topic_coverage":[{"topic":t,"count":len(ids),"document_ids":ids} for t,ids in coverage.items() if ids]})
    graph={"nodes":[{"id":"repo:"+r,"kind":"repository","label":r} for r in REPOS]+
        [{"id":"topic:"+t["id"],"kind":"topic","label":t["title"]} for t in topics]+
        [{"id":"standard:"+s,"kind":"standard","label":s} for s in STANDARDS]+
        [{"id":d["id"],"kind":"document","label":d["title"]} for d in all_docs],
        "edges":[{"source":d["id"],"target":"repo:"+d["repository"],"relation":"belongs-to"} for d in all_docs]+
        [{"source":d["id"],"target":"topic:"+t,"relation":"classified-under"} for d in all_docs for t in d["topics"]]+
        [{"source":d["id"],"target":"standard:"+s,"relation":"mentions"} for d in all_docs for s in d["standards"]]}
    metrics_graph={"nodes":len(graph["nodes"]),"edges":len(graph["edges"])}
    # Coverage gaps reflect this catalog, not the absence of external literature.
    gaps=[{"topic":x["id"],"title":x["title"],"documents":x["documents"],"signal":"no-indexed-coverage" if not x["documents"] else "limited-indexed-coverage"} for x in topics if x["documents"]<=2]
    no_refs=sum(d["reference_urls"]==0 and d["doi_mentions"]==0 for d in all_docs)
    states=collections.Counter(d["review_state"] for d in all_docs)
    metrics={"documents":len(all_docs),"topic_count":len(topics),"standards_count":len(standards),"graph":metrics_graph,
             "reference_url_mentions":sum(d["reference_urls"] for d in all_docs),
             "documents_without_external_reference_signal":no_refs,"review_states":dict(states),"topic_coverage_gaps":gaps}
    changes={"status":"no-prior-baseline","added":[],"changed":[],"removed":[]}
    if baseline and (baseline/"index.json").is_file():
        old_index=json.loads((baseline/"index.json").read_text(encoding="utf-8"))
        old_docs={}
        for s in old_index["shards"]:
            p=baseline/s["path"]
            if not p.resolve().is_relative_to(baseline.resolve()): raise ValueError("Unsafe baseline shard")
            for d in json.loads(p.read_text(encoding="utf-8")): old_docs[d["id"]]=d
        new={d["id"]:d for d in all_docs}
        def brief(d): return {k:d[k] for k in ("id","title","repository","url","blob_sha")}
        changes={"status":"compared-to-published-baseline","baseline_generated_at":old_index.get("generated_at"),
            "added":[brief(new[k]) for k in sorted(set(new)-set(old_docs))],
            "changed":[brief(new[k]) for k in sorted(set(new)&set(old_docs)) if new[k]["blob_sha"]!=old_docs[k]["blob_sha"]],
            "removed":[brief(old_docs[k]) for k in sorted(set(old_docs)-set(new))]}
    dump(output/"index.json",{"schema":SCHEMA,"generated_at":now.isoformat(),"status":"published-metadata-baseline" if published else "review-required-candidate",
        "shards":shards,"graph":"graph.json","topics":"topics.json","standards":"standards.json","metrics":"metrics.json","changes":"changes.json",
        "method":"Metadata and deterministic multilingual alias matching; not neural embeddings, semantic equivalence, evidence grading or literature-gap validation."})
    dump(output/"graph.json", graph)
    dump(output/"topics.json",topics)
    dump(output/"standards.json",standards)
    dump(output/"metrics.json",metrics)
    dump(output/"changes.json",changes)
    return metrics

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root",required=True,type=Path)
    ap.add_argument("--out",required=True,type=Path)
    ap.add_argument("--manifest",type=Path)
    ap.add_argument("--baseline",type=Path)
    ap.add_argument("--published-baseline",action="store_true",help="Use only after explicit metadata publication approval")
    args=ap.parse_args()
    manifest=json.loads(args.manifest.read_text()) if args.manifest else git_manifest(args.root)
    metrics=build(args.root,manifest,args.out,args.baseline,args.published_baseline)
    print(json.dumps(metrics,ensure_ascii=False,indent=2))
if __name__=="__main__": main()
