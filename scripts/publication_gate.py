"""Fail-closed discovery gate. Reports category and filename, never secret values."""
import hashlib, ipaddress, json, re, sys
from pathlib import Path
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parents[1]
POLICY=ROOT/"publication-policy.json"
OUTPUTS={"sitemap.xml","llms.txt","llms-full.txt","search-index.json"}
PATTERNS={
 "private-key":r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
 "provider-token":r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b",
 "credential-assignment":r"""(?i)\b(?:password|passwd|api[_ -]?key|client[_ -]?secret|access[_ -]?token|authorization)\b["']?\s*[:=]\s*["']?[A-Za-z0-9_./+@=-]{8,}""",
 "credential-url":r"https?://[^/\s:@]+:[^/\s@]+@",
 "bearer-token":r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}",
 "email-address":r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
 "classification-marker":r"(?i)\b(?:TOP SECRET|SECRET//|CONFIDENTIAL//|INTERNAL USE ONLY|NOT FOR PUBLIC RELEASE|DO NOT DISTRIBUTE|CUI//)\b|מסווג ביותר|סודי ביותר|לשימוש פנימי בלבד|לא להפצה",
 "internal-host":r"(?i)https?://(?:localhost\b|[^/\s]+\.(?:local|internal|corp)(?:[/:]|$))",
 "jwt":r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
}
def blob_sha(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def findings(text):
    result=[k for k,p in PATTERNS.items() if re.search(p,text)]
    for token in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",text):
        try:
            ip=ipaddress.ip_address(token)
            if any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16")): result.append("internal-ip")
        except ValueError: pass
    return sorted(set(result))
def load_policy():
    p=json.loads(POLICY.read_text(encoding="utf-8"))
    if p.get("schema")!=1 or p.get("classification")!="PUBLIC" or set(p.get("outputs",[]))!=OUTPUTS:
        raise ValueError("Invalid publication policy")
    if "catalog.json" not in p["sources"] or "index.html" not in p["sources"]: raise ValueError("Missing mandatory source")
    for path,entry in p["sources"].items():
        f=ROOT/path
        if not f.resolve().is_relative_to(ROOT) or f.is_symlink() or entry.get("classification")!="PUBLIC": raise ValueError("Invalid source classification or path")
        if path!="catalog.json" and not (path=="index.html" or path.endswith("/index.html")): raise ValueError("Unexpected source type")
        if not re.fullmatch("[a-f0-9]{40}",entry.get("gitBlobSha","")): raise ValueError("Missing reviewed fingerprint")
    for u in p["portals"]:
        q=urlsplit(u)
        if q.scheme!="https" or q.netloc!="yuval14.github.io" or q.query or q.fragment: raise ValueError("Unexpected portal")
    return p
def validate_sources(p):
    errors=[]
    for path,entry in p["sources"].items():
        f=ROOT/path
        if not f.is_file(): errors.append((path,"missing-source")); continue
        data=f.read_bytes()
        if blob_sha(data)!=entry["gitBlobSha"]: errors.append((path,"fingerprint-changed"))
        errors.extend((path,k) for k in findings(data.decode("utf-8")))
    return errors
def validate_outputs(p):
    errors=[]
    for path in sorted(OUTPUTS):
        f=ROOT/path
        if not f.is_file(): errors.append((path,"missing-output")); continue
        errors.extend((path,k) for k in findings(f.read_text(encoding="utf-8")))
    return errors
def fail(errors):
    if errors:
        for path,kind in errors: print(f"BLOCKED: {path}: {kind}",file=sys.stderr)
        raise SystemExit(1)
if __name__=="__main__":
    policy=load_policy()
    fail(validate_sources(policy))
    if "--outputs" in sys.argv: fail(validate_outputs(policy))
    print("PASS: publication checks; no guarantee of absence of sensitive data.")
