"""Read-only queries over a published Research Intelligence metadata baseline."""
import json, re, unicodedata
from pathlib import Path

def norm(s):
    return " ".join(re.findall(r"\w+",unicodedata.normalize("NFKC",s).lower()))

class Catalog:
    def __init__(self,root):
        self.root=Path(root).resolve()
        self.index=self.read("index.json")
        if self.index["schema"]!=1: raise ValueError("Unsupported catalog schema")
        self.topics=self.read(self.index["topics"])
        self.standards=self.read(self.index["standards"])
        self.metrics=self.read(self.index["metrics"])
        self.graph=self.read(self.index["graph"])
        self.changes=self.read(self.index["changes"])
        self.docs=[d for shard in self.index["shards"] for d in self.read(shard["path"])]
        self.by_id={d["id"]:d for d in self.docs}
        if len(self.docs)!=self.metrics["documents"] or len(self.by_id)!=len(self.docs):
            raise ValueError("Catalog count or unique-ID mismatch")
        self.labels={t["id"]:t["title"] for t in self.topics}
    def read(self,name):
        p=self.root/name
        if not p.resolve().is_relative_to(self.root) or p.is_symlink() or p.stat().st_size>2_000_000:
            raise ValueError("Unsafe or excessive catalog path")
        return json.loads(p.read_text(encoding="utf-8"))
    def search(self,query="",topic="",repository="",limit=15):
        q=norm(query[:300]); tokens=[t for t in q.split() if len(t)>1]
        aliases={t["id"] for t in self.topics if q and any(norm(a) in q or (len(q)>3 and q in norm(a)) for a in [t["title"],*t["aliases"]])}
        results=[]
        for d in self.docs:
            if topic and topic not in d["topics"] or repository and d["repository"]!=repository: continue
            hay=norm(" ".join([d["title"],d["path"],d["repository"],d["kind"],*d["standards"],*[self.labels[x] for x in d["topics"]]]))
            title=norm(d["title"])
            score=1 if not q else sum(4 if t in title else int(t in hay) for t in tokens)+5*len(aliases.intersection(d["topics"]))
            if score>0: results.append((score,d))
        results.sort(key=lambda x:(-x[0],x[1]["title"].casefold()))
        return {"total":len(results),"results":[d for _,d in results[:max(1,min(int(limit),50))]],
                "snapshot":self.index["generated_at"],"method":"Metadata and curated concept aliases; not neural semantic similarity."}
    def related(self,doc_id,limit=15):
        d=self.by_id.get(doc_id)
        if not d: return {"error":"Unknown document id"}
        candidates=[]
        for other in self.docs:
            if other["id"]==doc_id: continue
            topics=sorted(set(d["topics"])&set(other["topics"]))
            standards=sorted(set(d["standards"])&set(other["standards"]))
            if topics or standards: candidates.append((2*len(topics)+len(standards),other,topics,standards))
        candidates.sort(key=lambda x:(-x[0],x[1]["title"].casefold()))
        return {"document":d,"related":[{"document":o,"shared_topics":t,"shared_standard_mentions":s} for _,o,t,s in candidates[:max(1,min(int(limit),50))]],
                "limitation":"Shared metadata signals do not establish substantive equivalence."}
    def crosswalk(self,standard=""):
        return [s for s in self.standards if not standard or norm(standard) in norm(s["name"])]
