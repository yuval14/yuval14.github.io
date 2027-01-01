"""Read-only portfolio audit. Reports are CI artifacts, never automatically published."""
from __future__ import annotations
import argparse
import collections
import concurrent.futures as futures
import dataclasses
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import html
import http.client
import ssl
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import subprocess
import threading
import time
import unicodedata
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
import xml.etree.ElementTree as ET

OWNER = "yuval14"
REPOS = {
    "Artificial-Intelligence-Cyber-Shield": "master",
    "Cybersecurity-Detection-Engineering": "main",
    "Cyber-Attribution": "main",
    "AI-Security-Tooling": "main",
    "Managing-the-Cyber-Frontline": "main",
    "Military-Strategy-Books": "main",
    "yuval14": "main",
    "yuval14.github.io": "main",
}
SITE = "yuval14.github.io"
SHIELD = "Artificial-Intelligence-Cyber-Shield"
GOV = {"README.md", "LICENSE.md", "LICENSE-POLICY.md", "CONTRIBUTING.md",
       "CODE_OF_CONDUCT.md", "ROADMAP.md", "RESPONSIBLE-USE.md", "SECURITY.md",
       "SECURITY-HYGIENE.md", "CHANGELOG.md", "TERMS_OF_USE.md", "DISCOVERY.md"}
EXT = {".md", ".markdown", ".html", ".htm", ".json", ".xml", ".txt", ".cff"}
MAX_TEXT = 2_000_000
MAX_EXTERNAL = 5000
PLACEHOLDERS = {"example.com", "example.org", "example.net", "localhost", "invalid",
                "test", "example", "local", "internal", "corp"}
SENSITIVE_QUERY = re.compile(r"(?i)(?:token|secret|password|passwd|api[_-]?key|signature|credential|auth|key)=")
URL = re.compile(r'https?://[^\s<>"`\[\]]+')
FENCE = re.compile(r"(?ms)^ {0,3}(```+|~~~+)[^\n]*\n.*?^ {0,3}\1[^\n]*$")
INLINE = re.compile(r"`+[^`\n]+`+")
MD_LINK = re.compile(r"\]\(\s*(<[^>]+>|(?:[^\s()]|\([^()]*\))+)(?:\s+[\"'][^\n]*?[\"'])?\s*\)")
MD_REF = re.compile(r"^\s*\[[^\]]+\]:\s*(<[^>]+>|[^\s]+)", re.M)
REF_SECTION = re.compile(r"(?i)^#{1,6}\s+.*\b(references|bibliography|sources|citations)\b")
JSON_PATH = {"path", "file", "href", "url", "landingpage", "interactiveportal", "image", "citation"}
MAX_REDIRECTS = 5
MAX_REMOTE_ATTEMPTS = 3
MAX_RETRY_DELAY = 10
RETRYABLE_HTTP = {408, 425, 429, 500, 502, 503, 504}

@dataclasses.dataclass(frozen=True)
class Link:
    repo: str
    path: str
    line: int
    target: str

class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.ids = set()
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        for key in ("id", "name"):
            if attrs.get(key):
                self.ids.add(attrs[key])
        for key in ("href", "src"):
            if attrs.get(key):
                self.links.append((self.getpos()[0], attrs[key]))

def slug(s):
    s = re.sub(r"<[^>]+>", "", re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s))
    s = html.unescape(s).lower()
    return "".join(c for c in s if c in "-_ " or unicodedata.category(c)[0] in "LMN").replace(" ", "-")

def anchors(text, suffix):
    p = Page()
    p.feed(text)
    if suffix not in {".md", ".markdown"}:
        return p.ids
    seen = collections.Counter()
    result = set(p.ids)
    for m in re.finditer(r"^#{1,6}\s+(.+?)\s*#*\s*$", FENCE.sub("", text), re.M):
        a = slug(m[1])
        n = seen[a]
        seen[a] += 1
        result.add(f"{a}-{n}" if n else a)
    return result

def mask(m):
    return "".join("\n" if c == "\n" else " " for c in m.group())

def extract(repo, path, text):
    suffix = PurePosixPath(path).suffix.lower()
    out = []
    def add(line, raw):
        raw = html.unescape(raw).strip().removeprefix("<").removesuffix(">")
        if raw and not raw.startswith(("mailto:", "tel:", "data:", "javascript:", "//")) and not any(x in raw for x in ("${", "{{", "<", ">")):
            out.append(Link(repo, path, line, raw))
    if suffix in {".md", ".markdown", ".txt", ".cff"}:
        prose = INLINE.sub(mask, FENCE.sub(mask, text))
        inline = list(MD_LINK.finditer(prose)) + list(MD_REF.finditer(prose)) if suffix in {".md", ".markdown", ".txt"} else []
        for m in inline:
            add(prose.count("\n", 0, m.start()) + 1, m[1])
        # Avoid recounting URLs already extracted from Markdown syntax.
        for m in URL.finditer(prose):
            if any(x.start() <= m.start() < x.end() for x in inline):
                continue
            value = m.group().rstrip(".,;:")
            while value.endswith(")") and value.count(")") > value.count("("):
                value = value[:-1]
            add(prose.count("\n", 0, m.start())+1, value)
    if suffix in {".md", ".markdown", ".html", ".htm"}:
        p = Page()
        p.feed(FENCE.sub(mask, text) if suffix in {".md", ".markdown"} else text)
        for line, raw in p.links:
            add(line, raw)
    if suffix == ".json":
        def walk(v, key=""):
            if isinstance(v, dict):
                for k, x in v.items():
                    walk(x, k.lower())
            elif isinstance(v, list):
                for x in v:
                    walk(x, key)
            elif isinstance(v, str):
                if v.startswith(("http://", "https://")) and len(v) < 2048 and not re.search(r"\s", v):
                    add(0, v)
                elif key == "citation":
                    for m in URL.finditer(v):
                        add(0, m.group().rstrip(".,;:"))
                elif (not (path.startswith("research-intelligence/documents/") and key == "path")) and key in JSON_PATH and not re.search(r"https?://", v) and len(v) < 512 and re.search(r"\.(?:md|html?|xlsx|pdf|svg|png|json)$", v, re.I):
                    add(0, v)
        walk(json.loads(text))
    if suffix == ".xml":
        for node in ET.fromstring(text).iter():
            if node.tag.split("}")[-1] in {"loc", "link"}:
                value = (node.text or node.attrib.get("href", "")).strip()
                if value:
                    add(0, value)
    return list(dict.fromkeys(out))

def inventory(root):
    files = {}
    for repo, branch in REPOS.items():
        base = root / repo
        if not base.is_dir():
            raise RuntimeError(f"Missing checkout: {repo}")
        if base.is_symlink():
            raise RuntimeError(f"Unexpected symbolic checkout: {repo}")
        # Read only tracked files, excluding git internals and symlinks.
        result = subprocess.run(["git", "-C", str(base), "ls-files", "-z"], capture_output=True, check=True)
        files[repo] = set(os.fsdecode(x) for x in result.stdout.split(b"\0") if x)
    return files

def norm_path(base, path):
    stack = [] if path.startswith("/") else list(base.parts)
    for part in unquote(path).split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return None
            stack.pop()
        else:
            stack.append(part)
    return "/".join(stack)

def locate(repo, path, target):
    """Return internal (repo, path, fragment, pages), external URL, or ignored."""
    try:
        u = urlsplit(target)
    except ValueError:
        return ("invalid",)
    if not u.scheme and not u.netloc:
        return ("internal", repo, norm_path(PurePosixPath(path).parent, u.path) if u.path else path, unquote(u.fragment), repo == SITE)
    if u.scheme not in {"http", "https"}:
        return ("ignored",)
    host = (u.hostname or "").lower()
    parts = [unquote(x) for x in u.path.strip("/").split("/") if x]
    if host == "github.com" and len(parts) >= 2 and parts[0].lower() == OWNER and parts[1] in REPOS:
        dest = parts[1]
        if len(parts) == 2:
            return ("internal", dest, "", "", False)
        if len(parts) >= 5 and parts[2] in {"blob", "tree", "raw"} and parts[3] == REPOS[dest]:
            return ("internal", dest, "/".join(parts[4:]), unquote(u.fragment), False)
        if len(parts) == 5 and parts[2:4] == ["actions", "workflows"]:
            return ("internal", dest, ".github/workflows/" + parts[4], "", False)
        # Unknown ref or service endpoint: investigate over HTTP rather than assuming missing.
    if host == SITE:
        dest = parts.pop(0) if parts and parts[0] in REPOS and parts[0] != SITE else SITE
        return ("internal", dest, "/".join(parts), unquote(u.fragment), True)
    return ("external", urlunsplit((u.scheme, u.netloc, u.path, u.query, "")))

def is_dir(paths, p):
    return not p or any(x.startswith(p + "/") for x in paths)

def resolve_path(paths, p, pages=False):
    if p is None:
        return None
    if p in paths:
        return p
    if is_dir(paths, p):
        for name in (("index.html", "README.md") if pages else ("README.md", "index.html")):
            found = (p + "/" if p else "") + name
            if found in paths:
                return found
        return None if pages else p
    if pages and p.endswith(".html") and p[:-5] + ".md" in paths:
        return p[:-5] + ".md"
    # Pretty routes used by static site generators.
    if pages and p + ".md" in paths:
        return p + ".md"
    return None

def safe_url(raw):
    try:
        u = urlsplit(raw)
        if u.username or u.password or "@" in u.netloc:
            return None
        if u.scheme not in {"http", "https"} or u.port not in (None, 80, 443) or not u.hostname:
            return None
        host = u.hostname.lower().rstrip(".")
        if host in PLACEHOLDERS or host.split(".")[-1] in PLACEHOLDERS or host.endswith((".example.com", ".example.org", ".example.net")):
            return None
        if SENSITIVE_QUERY.search(u.query):
            return None
        return host
    except ValueError:
        return None

def public_addresses(raw):
    host = safe_url(raw)
    if not host:
        raise ValueError("policy-excluded URL")
    u = urlsplit(raw)
    port = u.port or (443 if u.scheme == "https" else 80)
    if port != (443 if u.scheme == "https" else 80):
        raise ValueError("scheme/port mismatch")
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0].split("%")[0]).is_global for a in addresses):
        raise ValueError("non-public network destination")
    return host, port, addresses

def public_host(raw):
    return public_addresses(raw)[0]

class PinnedConnection(http.client.HTTPConnection):
    """Connect to a validated IP, retaining hostname-based TLS verification."""
    def __init__(self, host, port, addresses, secure):
        super().__init__(host, port, timeout=10)
        self.addresses = addresses
        self.secure = secure
    def connect(self):
        last = None
        for family, kind, proto, _, address in self.addresses[:4]:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(self.timeout)
            try:
                sock.connect(address)
                if self.secure:
                    sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
                self.sock = sock
                return
            except OSError as exc:
                last = exc
                sock.close()
        raise OSError("connection failed") from last

def display_url(raw):
    """Strip query and fragment from artifacts; avoid exposing URL credentials."""
    try:
        u = urlsplit(raw)
        if u.username or u.password:
            return "redacted URL containing credentials"
        return urlunsplit((u.scheme, u.netloc, u.path, "", ""))
    except ValueError:
        return "invalid URL"

_SEMS = {}
_LOCK = threading.Lock()
def remote(raw):
    if not safe_url(raw):
        return "excluded", "policy or placeholder"
    def one():
        current = raw
        for _ in range(MAX_REDIRECTS + 1):
            u = urlsplit(current)
            host, port, addresses = public_addresses(current)
            with _LOCK:
                sem = _SEMS.setdefault(host, threading.BoundedSemaphore(2))
            with sem:
                connection = PinnedConnection(host, port, addresses, u.scheme == "https")
                try:
                    target = (u.path or "/") + ("?" + u.query if u.query else "")
                    connection.request("GET", target, headers={"User-Agent": "ResearchPortfolioQualityCheck/1.0", "Accept": "*/*"})
                    response = connection.getresponse()
                    code = response.status
                    redirect = response.getheader("Location")
                    retry_after = response.getheader("Retry-After")
                    response.close()
                finally:
                    connection.close()
            if code in (301, 302, 303, 307, 308) and redirect:
                current = urljoin(current, redirect)
                continue
            return code, retry_after
        raise ValueError("redirect limit")
    history = []
    previous_missing = False
    for attempt in range(MAX_REMOTE_ATTEMPTS):
        retry_after = None
        try:
            code, retry_after = one()
        except ValueError:
            history.append("URL/destination policy or redirect failure")
            return "inconclusive", "; ".join(history)
        except (OSError, http.client.HTTPException, TimeoutError):
            history.append("connection or DNS failure")
            previous_missing = False
            delay = min(2 ** attempt, MAX_RETRY_DELAY)
        else:
            history.append(f"HTTP {code}")
            if 200 <= code < 300:
                return "success", "; ".join(history)
            if code in (404, 410):
                # A missing resource is an error only after two consecutive missing responses.
                if previous_missing:
                    return "broken", "; ".join(history)
                previous_missing = True
                delay = 2
            elif code in RETRYABLE_HTTP:
                previous_missing = False
                delay = min(2 ** (attempt + 1), MAX_RETRY_DELAY)
                if retry_after:
                    try:
                        if retry_after.isdecimal():
                            seconds = int(retry_after)
                        else:
                            stamp = parsedate_to_datetime(retry_after)
                            seconds = max(0, (stamp - datetime.now(timezone.utc)).total_seconds())
                        # Do not hammer an endpoint that requests a long cooldown.
                        if seconds > MAX_RETRY_DELAY:
                            history.append("Retry-After exceeds retry budget")
                            return "inconclusive", "; ".join(history)
                        delay = max(delay, seconds)
                    except (TypeError, ValueError, OverflowError):
                        pass
            else:
                # Access restrictions and other non-success results are not bypassed.
                return "inconclusive", "; ".join(history)
        if attempt + 1 < MAX_REMOTE_ATTEMPTS:
            time.sleep(delay)
    return "inconclusive", "; ".join(history)


def duplicate_candidates(documents):
    # Exact normalized substantial sections only, excluding common governance and references.
    seen = collections.defaultdict(list)
    for (repo, path), body in documents.items():
        if not path.endswith(".md") or PurePosixPath(path).name in GOV:
            continue
        if path.startswith("Research-Portfolio-Deployment/"):
            continue
        for section in re.split(r"\n(?=#{1,6} )", FENCE.sub("", body)):
            lines = section.splitlines()
            if not lines or REF_SECTION.match(lines[0]):
                continue
            tokens = re.findall(r"\w+", re.sub(r"https?://\S+", "", " ".join(lines[1:])).lower())
            if len(tokens) >= 100:
                seen[" ".join(tokens)].append((repo, path, lines[0][:100]))
    return [v[:20] for v in seen.values() if len({x[0] for x in v}) >= 2]

def audit(root, check_external=False):
    inv = inventory(root)
    docs, errors, warnings, external = {}, [], [], collections.defaultdict(list)
    stats = {r: collections.Counter(tracked_files=len(paths)) for r, paths in inv.items()}
    for repo, paths in inv.items():
        for path in sorted(paths):
            p = root / repo / path
            if PurePosixPath(path).suffix.lower() not in EXT or path.startswith((".github/", "Research-Portfolio-Deployment/")):
                continue
            if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_TEXT:
                warnings.append({"repo": repo, "path": path, "kind": "not-scanned", "detail": "symlink, missing, or size limit"})
                continue
            try:
                docs[repo, path] = p.read_text(encoding="utf-8")
                stats[repo]["documents"] += 1
            except UnicodeError:
                warnings.append({"repo": repo, "path": path, "kind": "not-scanned", "detail": "non-UTF8"})
    def issue(buf, link, kind, detail):
        buf.append({"repo": link.repo, "path": link.path, "line": link.line, "kind": kind, "detail": detail})
    anchor_cache = {}
    for (repo, path), body in docs.items():
        try:
            links = extract(repo, path, body)
        except (ValueError, ET.ParseError):
            errors.append({"repo": repo, "path": path, "kind": "parse-error", "detail": "Invalid JSON or XML"})
            continue
        for link in links:
            stats[repo]["links"] += 1
            where = locate(repo, path, link.target)
            if where[0] == "external":
                external[where[1]].append(link)
                stats[repo]["external_occurrences"] += 1
            elif where[0] == "internal":
                stats[repo]["internal_links"] += 1
                _, dest, p, fragment, pages = where
                # Include actual Pages URLs in the optional HTTP audit as well as checking their source paths.
                if pages:
                    if link.target.startswith(("https://", "http://")):
                        u = urlsplit(link.target)
                        external[urlunsplit((u.scheme, u.netloc, u.path, u.query, ""))].append(link)
                    elif repo == SITE and PurePosixPath(path).suffix.lower() in {".html", ".htm"}:
                        u = urlsplit(urljoin("https://" + SITE + "/" + path, link.target))
                        external[urlunsplit((u.scheme, u.netloc, u.path, u.query, ""))].append(link)
                resolved = resolve_path(inv[dest], p, pages)
                if resolved is None:
                    issue(errors, link, "missing-path", f"{dest}/{p}")
                elif fragment and not re.fullmatch(r"L\d+(?:-L\d+)?", fragment) and (dest, resolved) in docs and PurePosixPath(resolved).suffix.lower() in {".md", ".markdown", ".html", ".htm"}:
                    key = (dest, resolved)
                    if key not in anchor_cache:
                        anchor_cache[key] = anchors(docs[key], PurePosixPath(resolved).suffix.lower())
                    if fragment not in anchor_cache[key]:
                        if "location.hash" in docs[key] or fragment.startswith(":~:text="):
                            issue(warnings, link, "dynamic-anchor-review", f"{dest}/{resolved}")
                        else:
                            issue(errors, link, "missing-anchor", f"{dest}/{resolved}#{fragment}")
            elif where[0] == "invalid":
                issue(warnings, link, "invalid-url-review", "Malformed URL")
    # Index integrity and coverage for the explicitly curated AI Shield knowledge base.
    try:
        index = json.loads(docs[SHIELD, "knowledge-index.json"])
        paths = [x["path"] for x in index]
        groups = {x["group"] for x in index}
        map_body = docs[SHIELD, "Knowledge-Map.md"]
        readme = docs[SHIELD, "README.md"]
        expected = {p for p in inv[SHIELD] if p.endswith(".md") and
                    not p.startswith((".github/", "Research-Portfolio-Deployment/")) and
                    not ("/" not in p and (p in GOV or p == "Knowledge-Map.md"))}
        for p in sorted(expected - set(paths)):
            warnings.append({"repo": SHIELD, "path": p, "kind": "index-coverage", "detail": "Research document absent from knowledge index"})
        for p in sorted(set(paths)):
            if p not in inv[SHIELD] or f"]({p})" not in map_body:
                errors.append({"repo": SHIELD, "path": "knowledge-index.json", "kind": "index-integrity", "detail": p})
        if len(paths) != len(set(paths)) or f"| {len(paths)} | {len(groups)} |" not in readme:
            errors.append({"repo": SHIELD, "path": "README.md", "kind": "index-count", "detail": "Duplicate paths or inconsistent document/area counts"})
        stats[SHIELD].update(indexed_documents=len(paths), knowledge_areas=len(groups))
    except (KeyError, TypeError, ValueError):
        errors.append({"repo": SHIELD, "path": "knowledge-index.json", "kind": "index-integrity", "detail": "Index not readable"})
    status = collections.Counter()
    if check_external:
        # Bounded concurrency and cap. No credentials and no automatic publication.
        urls = sorted(external)
        chosen = urls[:MAX_EXTERNAL]
        with futures.ThreadPoolExecutor(max_workers=12) as pool:
            for raw, (state, reason) in zip(chosen, pool.map(remote, chosen)):
                status[state] += 1
                by_repo = {}
                for link in external[raw]:
                    by_repo.setdefault(link.repo, link)
                for repo, first in by_repo.items():
                    stats[repo]["http_" + state] += 1
                    if state != "success":
                        issue(errors if state == "broken" else warnings, first, "external-" + state,
                              f"{display_url(raw)} ({reason}; {len(external[raw])} occurrence(s) portfolio-wide)")
        status["not_checked"] += len(urls) - len(chosen)
    else:
        status["not_checked"] = len(external)
    for issue_ in errors:
        stats[issue_["repo"]]["errors"] += 1
    for issue_ in warnings:
        stats[issue_["repo"]]["warnings"] += 1
    return {
        "schema": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
        "revisions": {repo: subprocess.check_output(["git", "-C", str(root / repo), "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip() for repo in REPOS},
        "scope": list(REPOS), "external_unique": len(external),
        "external_status": dict(status), "stats": {k: dict(v) for k, v in stats.items()},
        "errors": errors, "warnings": warnings, "duplicate_candidates": duplicate_candidates(docs),
        "limitations": ["Tracked UTF-8 documentation and selected index formats; not binary contents or full Markdown/JS rendering.",
                        "GitHub Pages paths checked against source; deployed availability and dynamic anchors are not guaranteed.",
                        "Exact normalized section matches are review candidates, not semantic duplication.",
                        "External HTTP success is not evidence of source authenticity; two consecutive 404/410 results are errors, while access restrictions and unresolved transient failures are inconclusive.",
                        "Public IP validation, pinned connections and redirect checks reduce network risk; run only on isolated hosted runners without secrets.",
                        "No automatic source edits or publication."]
    }

def md_report(result):
    lines = ["# Research Portfolio Quality Observatory", "", f"Generated: {result['generated_at']}", f"Repositories: {len(result['scope'])}",
             f"Unique external URLs: {result['external_unique']}",
             f"External outcomes: {json.dumps(result['external_status'], sort_keys=True)}",
             f"Errors: {len(result['errors'])}; warnings: {len(result['warnings'])}; duplication candidates: {len(result['duplicate_candidates'])}", "",
             "| Repository | Documents | Internal links | External occurrences | Errors | Warnings |",
             "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for repo, v in result["stats"].items():
        lines.append("| " + repo + " | " + " | ".join(str(v.get(k, 0)) for k in ("documents", "internal_links", "external_occurrences", "errors", "warnings")) + " |")
    lines.extend(["", "## Limitations", *["- " + x for x in result["limitations"]], "",
                  "Detailed records are in quality-report.json. Reports are evidence, not certification."])
    return "\n".join(lines) + "\n"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--external", action="store_true")
    args = parser.parse_args()
    result = audit(args.root, args.external)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "quality-report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = md_report(result)
    (args.output / "quality-report.md").write_text(summary, encoding="utf-8")
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary)
    return int(bool(result["errors"]))
if __name__ == "__main__":
    raise SystemExit(main())
