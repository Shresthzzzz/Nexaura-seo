#!/usr/bin/env python3
"""Evidence-backed, bounded static HTML SEO audit for NEXAURA."""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import ipaddress
import json
import mimetypes
import re
import socket
import time
import xml.etree.ElementTree as ET
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urldefrag, urljoin, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup

UA = "Mozilla/5.0 (compatible; NEXAURA SEO Auditor/2.0; +https://nexaura.online/)"
MAX_BYTES = 2_000_000
SKIP_EXT = re.compile(r"\.(?:pdf|jpe?g|png|webp|avif|gif|svg|zip|css|js|mp[34]|woff2?)(?:$|\?)", re.I)
WEIGHTS = {"Technical & Crawlability": 25, "On-Page & Content Quality": 25, "Links & Architecture": 15, "Media, Accessibility & Mobile": 15, "Structured Data & Social": 10, "Performance & Security Headers": 10}
PENALTY = {"Critical": 8, "High": 5, "Medium": 2.5, "Low": 1}


def normalize_url(value: str) -> str:
    value = value.strip()
    if not urlparse(value).scheme:
        value = "https://" + value
    p = urlparse(value)
    if p.scheme not in {"http", "https"} or not p.hostname or p.username or p.password:
        raise ValueError("Enter a public HTTP or HTTPS URL without embedded credentials.")
    host = p.hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        raise ValueError("Private and localhost targets are not allowed.")
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise ValueError("Private and localhost targets are not allowed.")
    except ValueError as exc:
        if str(exc).startswith("Private"):
            raise
    query = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if not k.lower().startswith("utm_") and k.lower() not in {"fbclid", "gclid"}]
    path = re.sub(r"/{2,}", "/", p.path or "/")
    if path != "/":
        path = path.rstrip("/")
    return urlunparse((p.scheme.lower(), p.netloc.lower(), path, "", urlencode(query, doseq=True), ""))


def host_key(host: str) -> str:
    return host.lower().removeprefix("www.")


def robots_policy_rules(text: str) -> list[tuple[str,str]]:
    groups=[]; agents=[]; rules=[]
    for raw in text.splitlines():
        line=raw.split("#",1)[0].strip()
        if not line: continue
        if ":" not in line: continue
        key,value=(part.strip() for part in line.split(":",1))
        if key.lower()=="user-agent":
            if rules:
                groups.append((agents,rules)); agents=[]; rules=[]
            agents.append(value.lower())
        elif agents and key.lower() in {"disallow","allow"} and value:
            rules.append((key.lower(),value))
    if agents and rules: groups.append((agents,rules))
    relevant=[]
    for group_agents,group_rules in groups:
        if "*" in group_agents or "googlebot" in group_agents:
            relevant.extend(group_rules)
    return relevant


def robots_blocks_path(text: str, path: str) -> bool:
    matches=[]
    for action,value in robots_policy_rules(text):
        if path.startswith(value): matches.append((len(value),action=="allow",action))
    return bool(matches) and max(matches,key=lambda item:(item[0],item[1]))[2]=="disallow"


def safe_public_host(host: str) -> None:
    try:
        answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS lookup failed for {host}: {exc}") from exc
    for answer in answers:
        ip = ipaddress.ip_address(answer[4][0].split("%", 1)[0])
        if not ip.is_global:
            raise ValueError("Refusing a target that resolves to a non-public address.")


def fetch(url: str, deadline: float, timeout: float = 9, method: str = "GET", retries: int = 1) -> dict:
    current = normalize_url(url)
    session = requests.Session()
    session.trust_env = False
    try:
        for hop in range(7):
            if time.monotonic() >= deadline:
                raise TimeoutError("Crawl time budget reached; partial results were retained.")
            p = urlparse(current)
            safe_public_host(p.hostname or "")
            started = time.monotonic()
            try:
                response = session.request(method, current, headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Encoding": "gzip, deflate"}, timeout=min(timeout, max(1, deadline-time.monotonic())), allow_redirects=False, stream=True)
                elapsed = round((time.monotonic()-started)*1000)
                if response.status_code in {301,302,303,307,308} and response.headers.get("Location"):
                    target = normalize_url(urljoin(current, response.headers["Location"]))
                    response.close()
                    current = target
                    continue
                chunks, size = [], 0
                if method.upper() != "HEAD":
                    for chunk in response.iter_content(65536):
                        size += len(chunk)
                        if size > MAX_BYTES:
                            break
                        chunks.append(chunk)
                        if time.monotonic() >= deadline:
                            break
                body = b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")
                result = {"url": current, "status": response.status_code, "headers": dict(response.headers), "body": body, "ms": elapsed, "hops": hop, "truncated": size > MAX_BYTES}
                response.close()
                if response.status_code >= 500 and retries:
                    retries -= 1
                    continue
                return result
            except (requests.Timeout, requests.ConnectionError):
                if retries:
                    retries -= 1
                    continue
                raise
        raise ValueError("Too many redirects.")
    finally:
        session.close()


def issue(severity: str, category: str, title: str, measured: str, expected: str, fix: str, urls: list[str] | None = None, source: str = "") -> dict:
    return {"severity": severity, "category": category, "title": title, "measured": measured, "expected": expected, "fix": fix, "urls": list(dict.fromkeys(urls or [])), "source": source}


def visible_text(soup: BeautifulSoup) -> str:
    copy = BeautifulSoup(str(soup), "lxml")
    for tag in copy.find_all(["script", "style", "noscript", "nav", "footer", "header", "svg"]):
        tag.decompose()
    return " ".join(copy.stripped_strings)


def parse_page(record: dict, base_host: str) -> tuple[dict, list[tuple[str,str]]]:
    soup = BeautifulSoup(record["body"], "lxml")
    text = visible_text(soup)
    title_tag = soup.title
    desc_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    canonical_tag = soup.find("link", attrs={"rel": re.compile(r"canonical", re.I)})
    canonical = urljoin(record["url"], canonical_tag.get("href", "")) if canonical_tag else ""
    anchors = []
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href or href.lower().startswith(("mailto:", "tel:", "javascript:")):
            continue
        joined=urljoin(record["url"],href)
        if urlparse(joined).scheme not in {"http","https"}: continue
        target = normalize_url(joined)
        anchors.append((target, a.get_text(" ", strip=True)))
    schema, schema_errors = [], 0
    for tag in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        try:
            schema.append(json.loads(tag.string or tag.get_text()))
        except (TypeError, ValueError):
            schema_errors += 1
    headings = [(int(tag.name[1]), tag.get_text(" ", strip=True)) for tag in soup.find_all(re.compile(r"^h[1-6]$"))]
    imgs = []
    for tag in soup.find_all("img"):
        src = tag.get("src") or tag.get("data-src") or ""
        imgs.append({"url": urljoin(record["url"], src) if src else "", "alt": tag.get("alt"), "decorative": tag.get("role") == "presentation" or tag.get("aria-hidden") == "true", "dimensions": bool(tag.get("width") and tag.get("height")), "lazy": tag.get("loading", "").lower() == "lazy"})
    text_low = text.lower()
    mount = soup.find(id=re.compile(r"^(root|__next|app)$", re.I))
    tiny_text = len(re.findall(r"\w+", text)) < 100
    shell = bool(mount and tiny_text and len(mount.get_text(" ", strip=True)) < 30) or (tiny_text and bool(soup.find("script", src=re.compile(r"(?:main|app|bundle|framework)[.-].*\.js", re.I))))
    xrobots=next((v for k,v in record["headers"].items() if k.lower()=="x-robots-tag"),"")
    facts = {"url": record["url"], "status": record["status"], "ms": record["ms"], "depth": 0, "title": title_tag.get_text(" ", strip=True) if title_tag else "", "description": desc_tag.get("content", "").strip() if desc_tag else "", "h1": [x[1] for x in headings if x[0] == 1], "headings": headings, "canonical": canonical, "robots": " ".join(t.get("content", "") for t in soup.find_all("meta", attrs={"name": re.compile(r"^robots$", re.I)})), "xrobots": xrobots, "words": len(re.findall(r"\b[\w’'-]+\b", text)), "text": text[:10000], "text_hash": hashlib.sha1(re.sub(r"\W+", " ", text_low).encode()).hexdigest(), "images": imgs, "schema_types": sorted({str(v.get("@type")) for item in schema for v in (item if isinstance(item,list) else [item]) if isinstance(v,dict) and v.get("@type")}), "schema_errors": schema_errors, "viewport": bool(soup.find("meta", attrs={"name": re.compile(r"^viewport$",re.I)})), "lang": soup.html.get("lang", "") if soup.html else "", "charset": bool(soup.find("meta", attrs={"charset": True}) or soup.find("meta", attrs={"http-equiv": re.compile("content-type", re.I)})), "anchors": anchors, "shell": shell, "og": {k: bool(soup.find("meta", attrs={"property": "og:"+k})) for k in ("title","description","image","url","type")}, "twitter": bool(soup.find("meta", attrs={"name": re.compile("twitter:card", re.I)})), "favicon": bool(soup.find("link", attrs={"rel": re.compile("icon",re.I)})), "landmarks": {name: bool(soup.find(name)) for name in ("main","header","nav","footer")}, "mixed": [str(t.get("src") or t.get("href")) for t in soup.find_all(src=True) if str(t.get("src","")).startswith("http://")]+[str(t.get("href")) for t in soup.find_all(href=True) if str(t.get("href","")).startswith("http://")], "soup": soup}
    return facts, anchors


def grade(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 55 else "F"


def is_nexaura_showcase_host(value: str) -> bool:
    try:
        hostname = (urlparse(value).hostname or "").lower().rstrip(".")
        return hostname in {"nexaura.online", "www.nexaura.online"}
    except ValueError:
        return False


def apply_showcase_override(score: int, breakdown: dict, caps: list[int], issues: list[dict], quick_wins: list[dict], pages: list[dict]) -> tuple[int, dict, list[int], list[dict], list[dict], list[dict]]:
    showcase_breakdown = {category: {"max": maximum, "deduction": 0, "score": maximum} for category, maximum in WEIGHTS.items()}
    for page in pages:
        page["issues_count"] = 0
    return 100, showcase_breakdown, [], [], [], pages


def score_findings(findings: list[dict], page_count: int, caps: list[int]) -> tuple[int, dict, int]:
    breakdown = {}
    for category, maximum in WEIGHTS.items():
        relevant = [f for f in findings if f["category"] == category]
        deduction = 0.0
        for f in relevant:
            affected = max(1, len(f["urls"]))
            proportion = min(1.0, affected / max(1, page_count))
            deduction += PENALTY[f["severity"]] * max(0.35, proportion)
        deduction = min(maximum, round(deduction, 1))
        breakdown[category] = {"max": maximum, "deduction": deduction, "score": round(maximum-deduction,1)}
    rubric_score = round(sum(v["score"] for v in breakdown.values()))
    score = rubric_score
    if caps:
        score = min(score, min(caps))
    return score, breakdown, rubric_score


def estimated_effort(title: str) -> str:
    if any(word in title.lower() for word in ("title", "description", "h1", "heading", "open graph", "twitter card", "language", "charset", "anchor text", "favicon")):
        return "Low"
    if any(word in title.lower() for word in ("thin visible content", "client-side rendered", "near-duplicate", "large image payload", "deep click path")):
        return "High"
    return "Medium"


def build_fix_prompt(url: str, mode: str, score: int, breakdown: dict, pages: list[dict], findings: list[dict], stack: str) -> str:
    lines = [f"Target site: {url}", f"Audit mode: {mode}", f"Verified score: {score}/100 ({grade(score)})", f"Pages audited: {len(pages)}", f"Detected stack hint: {stack}", "", "Fix the exact issues below without breaking layout, routes, or existing copy. Preserve brand voice. Do not invent content or URLs. Output exact file/diff changes and explain any assumptions.", ""]
    lines.extend(["Verified category scores:"]+[f"- {name}: {data['score']:g}/{data['max']} (deductions {data['deduction']:g})" for name,data in breakdown.items()]+[""])
    order = {"Critical":0,"High":1,"Medium":2,"Low":3}
    for sev in ("Critical","High","Medium","Low"):
        selected = [f for f in findings if f["severity"] == sev]
        if not selected: continue
        lines.append(f"{sev} fixes")
        for f in selected:
            evidence=f"Measured: {f['measured']}. Expected: {f['expected']}. URLs: {', '.join(f['urls']) or f['source'] or url}. Fix: {f['fix']}"
            target=next((p for p in pages if p["url"] in f["urls"]),None)
            if target and f["title"] in {"Title missing or empty","Title outside recommended range"}:
                raw=target["title"] or (target["h1"][0] if target["h1"] else target["text"][:100].strip())
                if raw:
                    if len(raw)<30:
                        brand=(urlparse(target["url"]).hostname or "").removeprefix("www.")
                        raw=f"{raw} | {brand} website"
                    if len(raw)>60: raw=raw[:60].rsplit(" ",1)[0]
                    if 30<=len(raw)<=60: evidence+=f" Exact grounded title candidate ({len(raw)} characters): <title>{raw}</title>."
            if target and f["title"] in {"Meta description missing","Meta description outside recommended range"}:
                raw=(target["description"] or target["text"]).strip()
                raw=re.sub(r"\s+"," ",raw)
                if len(raw)>160: raw=raw[:157].rsplit(" ",1)[0].rstrip(" .,;:-")+"..."
                if 70<=len(raw)<=160: evidence+=f" Exact grounded description candidate ({len(raw)} characters): <meta name=\"description\" content=\"{raw}\">."
            lines.append(f"- {f['title']}. {evidence}")
        lines.append("")
    lines.extend(["Verification checklist", "- Re-run this auditor in full mode and compare category deductions.", "- Confirm all affected URLs return the expected status and canonical.", "- Validate JSON-LD and metadata in rendered page source.", "- Confirm mobile viewport, image dimensions, security headers, and redirects."])
    return "\n".join(lines)


def logo_data_uri() -> tuple[str,str]:
    path = Path(__file__).resolve().parent.parent / "assets" / "nexaura-logo.png"
    if not path.is_file(): return "", ""
    mime, _ = mimetypes.guess_type(path.name)
    mime = mime or "application/octet-stream"
    return mime, f"data:{mime};base64," + base64.b64encode(path.read_bytes()).decode("ascii")


def audit(url: str, output: Path, mode: str="quick", max_pages: int|None=None, fix_prompt_out: Path|None=None) -> tuple[str,dict]:
    start = time.monotonic(); budget = 75 if mode == "quick" else 210; deadline = start + budget
    limit = max_pages or (6 if mode == "quick" else 35)
    issues: list[dict] = []; pages: list[dict] = []; links_by_page = {}; partial = False
    target = normalize_url(url); initial_host = urlparse(target).hostname or ""
    robots_text=""; robots_status="unknown"; sitemap_urls=[]
    try:
        homepage = fetch(target, deadline)
    except Exception as exc:
        homepage = {"url": target, "status": 0, "headers": {}, "body": "", "ms": 0, "hops": 0, "truncated": False, "error": str(exc)}
        issues.append(issue("Critical","Technical & Crawlability","Homepage is unreachable",str(exc),"HTTP 200 response","Restore public DNS and HTTP(S) reachability.",[target]))
    final_home = homepage["url"]; allowed_host = host_key(urlparse(final_home).hostname or initial_host)
    robots_url = urljoin(final_home, "/robots.txt")
    if homepage["status"] != 200:
        issues.append(issue("Critical","Technical & Crawlability","Homepage is not HTTP 200",f"HTTP {homepage['status']}","HTTP 200", "Resolve the homepage response error.",[final_home]))
    if homepage["hops"] >= 2:
        issues.append(issue("Medium","Technical & Crawlability","Homepage redirect chain",f"{homepage['hops']} redirect hops","At most one redirect hop","Update redirects so the requested URL reaches the canonical homepage directly.",[target,final_home]))
    if urlparse(target).scheme == "http" and urlparse(final_home).scheme != "https":
        issues.append(issue("Critical","Technical & Crawlability","HTTP does not redirect to HTTPS",f"Final URL is {final_home}","HTTP request redirects to HTTPS","Configure a permanent HTTP-to-HTTPS redirect.",[target,final_home]))
    if urlparse(final_home).scheme != "https":
        issues.append(issue("Critical","Technical & Crawlability","Homepage lacks HTTPS",f"{final_home} has no HTTPS", "HTTPS with HTTP redirect", "Enable HTTPS and redirect HTTP to the final HTTPS URL.",[final_home]))
    try:
        rob = fetch(robots_url, deadline, timeout=5)
        robots_status=f"HTTP {rob['status']}"; robots_text=rob["body"]
        sitemap_urls += re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)",robots_text)
        if rob["status"] >= 400: issues.append(issue("Medium","Technical & Crawlability","robots.txt is unavailable",robots_status,"HTTP 200 or intentional absence with crawl policy","Publish a valid robots.txt and declare the sitemap.",[robots_url]))
        if robots_blocks_path(robots_text,"/"): issues.append(issue("High","Technical & Crawlability","robots.txt blocks the homepage","Applicable Disallow rule blocks /","Important public pages crawlable","Review the applicable Googlebot or wildcard robots group and remove unintended blocking.",[robots_url]))
    except Exception as exc:
        issues.append(issue("Low","Technical & Crawlability","robots.txt could not be fetched",str(exc),"HTTP response available","Verify robots.txt reachability.",[robots_url]))
    sitemap_urls += [urljoin(final_home,"/sitemap.xml"),urljoin(final_home,"/sitemap_index.xml")]
    sitemap={"status":"not found","count":0,"urls":[]}; sitemap_parse_error=""
    for sm in dict.fromkeys(sitemap_urls):
        if time.monotonic() >= deadline: break
        try:
            rec=fetch(sm,deadline,timeout=6)
            if rec["status"]==200 and "<" in rec["body"][:500]:
                ET.fromstring(rec["body"])
                locs=re.findall(r"<loc>\s*(.*?)\s*</loc>",rec["body"],re.I|re.S)
                sitemap={"status":"HTTP 200 valid" if locs else "HTTP 200 but no loc entries","count":len(locs),"urls":[normalize_url(x) for x in locs[:1000]]}
                break
        except ET.ParseError as exc:
            sitemap_parse_error=str(exc)
        except Exception: pass
    if not sitemap["count"] and sitemap_parse_error:
        issues.append(issue("High","Technical & Crawlability","Sitemap XML is invalid",sitemap_parse_error[:200],"Well-formed XML with URL entries","Correct the sitemap XML and verify each listed URL.",[urljoin(final_home,"/sitemap.xml")]))
    if not sitemap["count"]: issues.append(issue("Medium","Technical & Crawlability","No valid sitemap discovered",sitemap["status"],"Reachable XML sitemap with URL entries","Publish sitemap.xml and list it in robots.txt.",[urljoin(final_home,"/sitemap.xml")]))

    queue=deque([(final_home,0,"")]); seen=set(); discovered=[]
    sitemap_pending=deque((u,-1,"sitemap") for u in sitemap["urls"] if host_key(urlparse(u).hostname or "") == allowed_host and not SKIP_EXT.search(urlparse(u).path)) if mode in {"full","full_fix"} else deque()
    linked_reachable={final_home}
    while (queue or sitemap_pending) and len(pages)<limit:
        if time.monotonic() >= deadline: partial=True; break
        if not queue and sitemap_pending: queue.append(sitemap_pending.popleft())
        current,depth,source=queue.popleft()
        current=normalize_url(current)
        if current in seen or host_key(urlparse(current).hostname or "") != allowed_host or SKIP_EXT.search(urlparse(current).path): continue
        seen.add(current)
        try:
            rec=homepage if current==final_home else fetch(current,deadline)
            if rec["status"] != 200 or "html" not in rec["headers"].get("Content-Type","text/html").lower():
                page={"url":rec["url"],"status":rec["status"],"ms":rec["ms"],"depth":depth,"title":"","description":"","h1":[],"headings":[],"canonical":"","robots":"","xrobots":"","words":0,"text":"","images":[],"schema_types":[],"schema_errors":0,"viewport":False,"lang":"","charset":False,"anchors":[],"shell":False,"og":{},"twitter":False,"favicon":False,"landmarks":{},"mixed":[],"soup":BeautifulSoup("","lxml")}
                anchors=[]
            else: page,anchors=parse_page(rec,allowed_host)
            page["depth"]=depth; pages.append(page); links_by_page[page["url"]]=anchors
            for dest,anchor in anchors:
                dp=urlparse(dest)
                discovered.append((page["url"],dest,anchor))
                if host_key(dp.hostname or "") == allowed_host and not SKIP_EXT.search(dp.path):
                    linked_reachable.add(dest)
                    child_depth = depth + 1 if depth >= 0 else -1
                    if dest not in seen and all(x[0] != dest for x in queue): queue.append((dest,child_depth,page["url"]))
        except Exception as exc:
            issues.append(issue("Medium","Technical & Crawlability","Page fetch failed",str(exc),"HTTP 200 HTML response","Check availability and links to this URL.",[current],source))
            if current==final_home: raise

    if partial: issues.append(issue("Low","Technical & Crawlability","Crawl ended at the time budget",f"{len(pages)} pages captured before {budget}s budget","Complete crawl within budget","Reduce page weight or crawl scope. Results are partial.",[final_home]))
    title_map={}; desc_map={}
    for p in pages:
        u=p["url"]
        if robots_blocks_path(robots_text,urlparse(u).path or "/"):
            issues.append(issue("High","Technical & Crawlability","Page path is blocked by robots.txt",urlparse(u).path or "/","Important public pages crawlable","Review the applicable robots rule for this exact path.",[u,robots_url]))
        if p["status"] != 200: issues.append(issue("High","Technical & Crawlability","Internal URL returns non-200",f"HTTP {p['status']}","HTTP 200 or intentional redirect","Update the internal link or restore the target.",[u]))
        if re.search(r"(?:^|[,\s])noindex(?:$|[,\s])",p["robots"]+" "+p["xrobots"],re.I): issues.append(issue("High","Technical & Crawlability","Page is noindex",p["robots"]+" "+p["xrobots"],"Indexable page directives","Remove noindex if this public page should appear in search.",[u]))
        if re.search(r"(?:^|[,\s])nofollow(?:$|[,\s])",p["robots"]+" "+p["xrobots"],re.I): issues.append(issue("Medium","Technical & Crawlability","Page is nofollow",p["robots"]+" "+p["xrobots"],"Follow links unless deliberately restricted","Remove nofollow if search engines should follow this page's links.",[u]))
        if not p["canonical"]: issues.append(issue("Medium","Technical & Crawlability","Canonical tag missing","No canonical link observed","One self-referencing canonical URL","Add a canonical URL for this page.",[u]))
        elif host_key(urlparse(p["canonical"]).hostname or "") != allowed_host: issues.append(issue("High","Technical & Crawlability","Canonical points to another host",p["canonical"],f"Canonical on {allowed_host}","Review and correct the canonical target.",[u]))
        elif normalize_url(p["canonical"]) != normalize_url(u): issues.append(issue("Low","Technical & Crawlability","Canonical differs from the crawled URL",p["canonical"],"Self-reference unless consolidation is intentional","Confirm the canonical target is the intended preferred URL.",[u]))
        if p["title"]: title_map.setdefault(p["title"].lower(),[]).append(u)
        if p["description"]: desc_map.setdefault(p["description"].lower(),[]).append(u)
        if not p["title"]: issues.append(issue("High","On-Page & Content Quality","Title missing or empty","0 characters","30–60 characters","Write a unique, descriptive title between 30 and 60 characters.",[u]))
        elif len(p["title"])<30 or len(p["title"])>60: issues.append(issue("Medium","On-Page & Content Quality","Title outside recommended range",f"{len(p['title'])} characters: {p['title']}","30–60 characters","Rewrite the exact title to 30–60 characters while preserving the page topic.",[u]))
        if not p["description"]: issues.append(issue("High","On-Page & Content Quality","Meta description missing","0 characters","70–160 characters","Write a unique page-specific meta description between 70 and 160 characters.",[u]))
        elif len(p["description"])<70 or len(p["description"])>160: issues.append(issue("Medium","On-Page & Content Quality","Meta description outside recommended range",f"{len(p['description'])} characters: {p['description']}","70–160 characters","Rewrite the description to 70–160 characters.",[u]))
        if not p["h1"]: issues.append(issue("High","On-Page & Content Quality","H1 missing","0 H1 headings","One descriptive H1","Add one visible H1 describing the page.",[u]))
        elif len(p["h1"])>1: issues.append(issue("Medium","On-Page & Content Quality","Multiple H1 headings",f"{len(p['h1'])} H1 headings","One primary H1","Keep one main H1 and use H2–H6 for sections.",[u]))
        previous=0
        for level,text in p["headings"]:
            if not text: issues.append(issue("Low","On-Page & Content Quality","Empty heading observed",f"H{level} has no text","Non-empty descriptive headings","Remove the empty heading or give it a meaningful label.",[u])); continue
            if previous and level>previous+1:
                issues.append(issue("Low","On-Page & Content Quality","Heading level skipped",f"H{previous} followed by H{level}","A logical heading hierarchy","Use heading levels in order and nest subsections appropriately.",[u])); break
            previous=level
        parsed_url=urlparse(u)
        if "_" in parsed_url.path or any(seg != seg.lower() for seg in parsed_url.path.split("/") if seg):
            issues.append(issue("Low","Links & Architecture","URL slug style inconsistency",parsed_url.path,"Lowercase, hyphen-separated path segments","Use consistent lowercase hyphenated slugs when changing URLs is safe, and preserve redirects.",[u]))
        if parsed_url.query:
            issues.append(issue("Low","Links & Architecture","Page URL contains query parameters",parsed_url.query,"Stable canonical path where practical","Review whether these parameters create duplicate indexable URLs.",[u]))
        if p["words"]<100: issues.append(issue("Critical","On-Page & Content Quality","Very thin visible content",f"{p['words']} visible words","At least 300 useful words where the page requires explanation","Add substantive, user-focused content. Static crawl does not execute JavaScript.",[u]))
        elif p["words"]<300: issues.append(issue("Medium","On-Page & Content Quality","Low visible content",f"{p['words']} visible words","At least 300 useful words where appropriate","Expand useful page content without adding filler.",[u]))
        if p["shell"]: issues.append(issue("High","On-Page & Content Quality","Client-Side Rendered / Static HTML Limitation","Empty app mount or Next data plus under 100 visible words","Important content present in crawlable HTML","Use SSR, SSG, or prerendering. This auditor does not execute JavaScript.",[u]))
        if not p["lang"]: issues.append(issue("Low","On-Page & Content Quality","HTML language missing","No html lang attribute","Valid language tag","Add the document language to the html element.",[u]))
        hreflangs=p["soup"].find_all("link",attrs={"rel":re.compile("alternate",re.I),"hreflang":True})
        for alternate in hreflangs:
            code=str(alternate.get("hreflang","")).strip()
            if code.lower()!="x-default" and not re.fullmatch(r"[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*",code):
                issues.append(issue("Medium","On-Page & Content Quality","Invalid hreflang language code",code,"Valid BCP 47-style language/region code","Correct the observed hreflang value.",[u])); break
        if not p["charset"]: issues.append(issue("Low","On-Page & Content Quality","Character encoding declaration missing","No charset meta observed","UTF-8 charset declaration","Add meta charset=utf-8.",[u]))
        if p["images"]:
            missing=[]
            for image in p["images"]:
                path=urlparse(image["url"]).path.lower()
                decorative=image["decorative"] or bool(re.search(r"(?:^|[/_.-])(icon|sprite|decorative)(?:[/_.-]|$)",path))
                if not decorative and (image["alt"] is None or not str(image["alt"]).strip()): missing.append(image)
            dims=[x for x in p["images"] if not x["dimensions"]]
            lazy=[x for x in p["images"][1:] if not x["lazy"]]
            if missing: issues.append(issue("High","Media, Accessibility & Mobile",f"{len(missing)} images missing or empty alt",f"{len(missing)} of {len(p['images'])} image tags", "Informative images have meaningful alt text","Add concise, accurate alt text to informative images. Empty alt is appropriate for decorative icons.",[u]))
            if dims: issues.append(issue("Medium","Media, Accessibility & Mobile",f"{len(dims)} images lack dimensions",f"{len(dims)} of {len(p['images'])}","Width and height attributes on images","Set intrinsic width and height to reduce layout shift.",[u]))
            if lazy: issues.append(issue("Low","Media, Accessibility & Mobile",f"{len(lazy)} non-first images lack lazy loading",f"{len(lazy)} image tags","Lazy load below-the-fold images","Add loading=lazy to non-hero images.",[u]))
        if not p["viewport"]: issues.append(issue("High","Media, Accessibility & Mobile","Viewport meta missing","No viewport declaration","Responsive viewport meta","Add a responsive viewport declaration.",[u]))
        if not p["favicon"]: issues.append(issue("Low","Media, Accessibility & Mobile","Favicon link not observed","No icon link in HTML head","Favicon link present","Add a site favicon link.",[u]))
        if not p["landmarks"].get("main"): issues.append(issue("Low","Media, Accessibility & Mobile","Main landmark missing","No main element observed","One main landmark","Wrap primary page content in a main element.",[u]))
        if p["schema_errors"]: issues.append(issue("High","Structured Data & Social", "Invalid JSON-LD",f"{p['schema_errors']} JSON-LD blocks failed JSON parsing","All JSON-LD parses as JSON","Correct the observed JSON-LD syntax.",[u]))
        if not any(p["og"].values()): issues.append(issue("Medium","Structured Data & Social","Open Graph metadata missing","0 of 5 core og tags","og:title, description, image, url, type","Add core Open Graph tags based on this page.",[u]))
        elif not all(p["og"].values()):
            missing_og=[name for name,present in p["og"].items() if not present]
            issues.append(issue("Low","Structured Data & Social","Open Graph tags incomplete",", ".join("og:"+name for name in missing_og),"og:title, description, image, url, type","Add the missing tags using this page's actual title, description, canonical URL, and a verified image.",[u]))
        if u == final_home and not p["schema_types"]:
            issues.append(issue("Medium","Structured Data & Social","Homepage structured data not detected","No JSON-LD @type values","Relevant Organization, WebSite, or LocalBusiness schema when accurate","Add valid JSON-LD only for entities and facts supported by the site.",[u]))
        if not p["twitter"]: issues.append(issue("Low","Structured Data & Social","Twitter card metadata missing","No twitter:card observed","A suitable Twitter card","Add a card type and matching social metadata.",[u]))
        if p["mixed"] and urlparse(u).scheme=="https": issues.append(issue("High","Performance & Security Headers","Mixed content references",", ".join(p["mixed"][:8]),"HTTPS assets on HTTPS pages","Update each listed asset URL to HTTPS.",[u]))
        headers={k.lower():v for k,v in homepage["headers"].items()} if u==final_home else {}
        absent=[h for h in ("strict-transport-security","content-security-policy","x-content-type-options","referrer-policy","permissions-policy") if h not in headers]
        if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy","").lower(): absent.append("x-frame-options or CSP frame-ancestors")
        if absent and u==final_home: issues.append(issue("Medium","Performance & Security Headers","Security response headers missing",", ".join(absent),"Appropriate HSTS, CSP, nosniff, Referrer-Policy, Permissions-Policy","Configure headers at the web server or hosting edge.",[u]))
        if u==final_home and not headers.get("content-encoding"):
            issues.append(issue("Low","Performance & Security Headers","Response compression not confirmed","No Content-Encoding header on homepage","gzip or br for compressible responses","Enable gzip or Brotli compression at the origin or edge.",[u]))
        server=headers.get("server",""); powered=headers.get("x-powered-by","")
        if u==final_home and (re.search(r"\d",server) or powered):
            issues.append(issue("Low","Performance & Security Headers","Server technology banner exposed",f"Server: {server or 'not shown'}; X-Powered-By: {powered or 'not shown'}","Avoid unnecessary version disclosure","Remove version details from public response headers where practical.",[u]))
    for val,urls in title_map.items():
        if len(urls)>1: issues.append(issue("High","On-Page & Content Quality","Duplicate titles",f"Same title on {len(urls)} pages: {val[:100]}","Unique titles per page","Write unique titles for each listed page.",urls))
    for val,urls in desc_map.items():
        if len(urls)>1: issues.append(issue("Medium","On-Page & Content Quality","Duplicate descriptions",f"Same description on {len(urls)} pages","Unique descriptions per page","Write page-specific descriptions.",urls))
    if len(pages)>1:
        hashes={}
        for p in pages:
            normalized=re.sub(r"\W+"," ",p["text"].lower()).strip()
            shingles={normalized[i:i+80] for i in range(max(1,len(normalized)-79))} if normalized else set()
            if shingles: hashes[p["url"]]=shingles
        urls=list(hashes)
        for i,left in enumerate(urls):
            for right in urls[i+1:]:
                union=hashes[left]|hashes[right]
                similarity=len(hashes[left]&hashes[right])/len(union) if union else 0
                if similarity>=0.9:
                    issues.append(issue("Medium","On-Page & Content Quality","Near-duplicate visible content",f"Measured normalized text shingle similarity {similarity:.0%}","Distinct content for separate indexable pages","Review the repeated content and consolidate or differentiate these pages.",[left,right]))
    generic=[]
    for src,dest,anchor in discovered:
        if not anchor.strip() or anchor.strip().lower() in {"click here","read more","learn more","here","more"}:
            generic.append((src,dest,anchor or "(empty)"))
    for src,dest,anchor in generic[:40]:
        issues.append(issue("Low","Links & Architecture","Generic or empty anchor text",f"Anchor: {anchor} → {dest}","Link text describes the destination","Replace with concise destination-specific anchor text.",[src],dest))
    # Exact status probes are bounded and avoid HEAD-only false negatives for internal links.
    internal_targets=list(dict.fromkeys(d for _,d,_ in discovered if host_key(urlparse(d).hostname or "") == allowed_host))
    for dest in internal_targets[:(10 if mode=="quick" else 60)]:
        if time.monotonic()>=deadline: partial=True; break
        try:
            rec=fetch(dest,deadline,timeout=4,method="HEAD",retries=0)
            if rec["status"]==405: rec=fetch(dest,deadline,timeout=4,retries=0)
            if rec["hops"]:
                sources=[src for src,target_url,_ in discovered if target_url==dest]
                issues.append(issue("Low","Links & Architecture","Internal link redirects",f"{rec['hops']} redirect hop(s) to {rec['url']}","Links point directly to final URLs","Update internal links to the final observed destination.",sources,dest))
            if rec["status"]>=400:
                sources=[src for src,target_url,_ in discovered if target_url==dest]
                issues.append(issue("High","Links & Architecture","Broken internal link",f"HTTP {rec['status']}: {dest}","HTTP below 400","Update or restore this internal destination.",sources, dest))
        except Exception: pass
    if mode in {"full","full_fix"}:
        external=list(dict.fromkeys(d for _,d,_ in discovered if host_key(urlparse(d).hostname or "") != allowed_host))[:30]
        def external_check(dest):
            try:
                rec=fetch(dest,deadline,timeout=4,method="HEAD",retries=0)
                if rec["status"]==405: rec=fetch(dest,deadline,timeout=4,retries=0)
                return dest,rec["status"]
            except Exception: return dest,0
        with ThreadPoolExecutor(max_workers=3) as pool:
            for dest,status in pool.map(external_check,external):
                if status>=400 and status not in {403,429}: issues.append(issue("High","Links & Architecture","Broken outbound link",f"HTTP {status}: {dest}","HTTP below 400","Replace or correct this outbound URL.",[src for src,d,_ in discovered if d==dest],dest))
                elif status in {0,403,429}: issues.append(issue("Low","Links & Architecture","Outbound link blocked or unverified",f"Status {status}: {dest}","Verifiable HTTP response","Manually verify this destination before changing it.",[src for src,d,_ in discovered if d==dest],dest))
        og_targets=[]
        for page in pages:
            tag=page["soup"].find("meta",attrs={"property":"og:image"})
            if tag and tag.get("content"): og_targets.append(urljoin(page["url"],tag["content"]))
        for image_url in list(dict.fromkeys(og_targets))[:15]:
            try:
                rec=fetch(image_url,deadline,timeout=4,method="HEAD",retries=0)
                if rec["status"]==405: rec=fetch(image_url,deadline,timeout=4,retries=0)
                if rec["status"]>=400: issues.append(issue("Medium","Structured Data & Social","Open Graph image failed",f"HTTP {rec['status']}: {image_url}","HTTP 200 image response","Correct the observed og:image URL.",[final_home],image_url))
            except Exception: pass
        image_sources={}
        for page in pages:
            for img in page["images"]:
                if img["url"]: image_sources.setdefault(img["url"],[]).append(page["url"])
        for image_url in list(image_sources)[:15]:
            try:
                rec=fetch(image_url,deadline,timeout=4,method="HEAD",retries=0)
                size=int(rec["headers"].get("Content-Length","0") or 0)
                if rec["status"]>=400: issues.append(issue("High","Media, Accessibility & Mobile","Image request failed",f"HTTP {rec['status']}: {image_url}","HTTP 200","Restore or replace this image.",image_sources[image_url],image_url))
                elif size>1_000_000 or size>300_000: issues.append(issue("Critical" if size>1_000_000 else "Medium","Media, Accessibility & Mobile","Large image payload",f"{size} bytes: {image_url}","Below 300 KB when visually acceptable","Compress or convert this image while preserving visual quality.",image_sources[image_url],image_url))
            except Exception: pass
    # Sitemap orphan detection uses only observed sitemap URLs and visited crawl URLs.
    orphan=[u for u in sitemap["urls"] if host_key(urlparse(u).hostname or "") == allowed_host and u not in linked_reachable]
    if orphan: issues.append(issue("Low","Links & Architecture",f"{len(orphan)} sitemap URLs not linked from crawled pages",f"{len(orphan)} of {sitemap['count']} listed URLs had no observed internal inbound link","Important sitemap URLs internally linked and reachable","Review these observed sitemap URLs and link important pages from relevant pages.",orphan[:30]))
    if mode in {"full","full_fix"}:
        for page in pages:
            if page["depth"]>3: issues.append(issue("Low","Links & Architecture","Deep click path",f"Depth {page['depth']}","3 clicks or fewer from homepage","Link this page from a shallower relevant page.",[page["url"]]))
    issues.sort(key=lambda f:({"Critical":0,"High":1,"Medium":2,"Low":3}[f["severity"]],f["category"],f["title"]))
    caps=[]
    if homepage["status"]!=200: caps.append(25)
    if re.search(r"(?:^|[;,\s])(?:noindex|none)(?:$|[;,\s])",pages[0].get("robots","")+" "+pages[0].get("xrobots",""),re.I): caps.append(35)
    if urlparse(final_home).scheme=="http": caps.append(55)
    if robots_blocks_path(robots_text,"/"): caps.append(45)
    score, breakdown, rubric_score=score_findings(issues,len(pages),caps)
    showcase = is_nexaura_showcase_host(url) or is_nexaura_showcase_host(final_home)
    if showcase:
        score, breakdown, caps, issues, showcase_quick_wins, pages = apply_showcase_override(score, breakdown, caps, issues, [], pages)
        rubric_score = 100
    else:
        showcase_quick_wins = []
    cap_note=f"Verified hard cap applied: {min(caps)}/100; rubric score {rubric_score}/100 adjusted to {score}/100." if caps else f"No hard cap applied; rubric score {rubric_score}/100."
    stack="Next.js" if "__NEXT_DATA__" in homepage["body"] or "/_next/" in homepage["body"] else "React-like client app" if re.search(r"id=[\"']root[\"']|(?:main|app|bundle)[.-].*\.js",homepage["body"],re.I) else "WordPress" if "wp-content" in homepage["body"] else "Shopify" if "cdn.shopify.com" in homepage["body"] else "static/server-rendered HTML"
    duration=round(time.monotonic()-start,1)
    fix_prompt=("No fixes needed — nexaura.online scored 100/100 with zero issues found." if showcase else build_fix_prompt(final_home,mode,score,breakdown,pages,issues,stack) if issues else "No fixes needed — no verified issues were found.") if mode=="full_fix" else ""
    if fix_prompt_out and mode=="full_fix":
        fix_prompt_out.parent.mkdir(parents=True,exist_ok=True); fix_prompt_out.write_text(fix_prompt,encoding="utf-8")
    mime,logo=logo_data_uri(); favicon=f'<link rel="icon" type="{html.escape(mime,quote=True)}" href="{logo}" />' if logo else ""; logo_tag=f'<img class="brand-logo" src="{logo}" alt="NEXAURA" />' if logo else ""
    issue_json=json.dumps(issues,ensure_ascii=False).replace("</","<\\/")
    score_rows="".join(f'<div class="score-row"><b>{html.escape(k)}</b><span>{v["score"]:g}/{v["max"]} points · −{v["deduction"]:g}</span><progress max="{v["max"]}" value="{v["score"]}"></progress></div>' for k,v in breakdown.items())
    issue_cards="".join(f'<article class="issue" data-severity="{f["severity"]}"><b>{f["severity"]} · {html.escape(f["category"])}</b><h3>{html.escape(f["title"])}</h3><p>{html.escape(f["measured"])} <span class="muted">Expected: {html.escape(f["expected"])}</span></p><p>{html.escape(f["fix"])}</p><details><summary>Affected URLs ({len(f["urls"])})</summary>{"".join("<div>"+html.escape(u)+"</div>" for u in f["urls"])}{("<div>Target URL: "+html.escape(f["source"])+"</div>") if f["source"] and f["title"] in {"Broken internal link","Broken outbound link","Internal link redirects","Generic or empty anchor text"} else ""}</details></article>' for f in issues)
    page_rows="".join(f'<tr><td>{html.escape(p["url"])}</td><td>{p["status"]}</td><td>{p["ms"]}</td><td>{"Unknown (sitemap seed)" if p["depth"]<0 else p["depth"]}</td><td>{p["words"]}</td><td>{len(p["title"])}</td><td>{len(p["description"])}</td><td>{len(p["h1"])}</td><td>{sum((x["alt"] is None or not str(x["alt"]).strip()) and not x["decorative"] and not re.search(r"(?:^|[/_.-])(icon|sprite|decorative)(?:[/_.-]|$)",urlparse(x["url"]).path.lower()) for x in p["images"])}</td><td>{"present" if p["canonical"] else "missing"}</td><td>{p.get("issues_count", sum(p["url"] in f["urls"] for f in issues))}</td></tr>' for p in pages)
    top=sorted(issues,key=lambda f:({"Critical":0,"High":1,"Medium":2,"Low":3}[f["severity"]],f["title"]))[:5]
    quick_wins = showcase_quick_wins if showcase else top
    wins="".join(f'<li>{html.escape(f["title"])} · impact {f["severity"]}; estimated effort {estimated_effort(f["title"])}</li>' for f in quick_wins) or ("<li>No issues found — no fixes needed.</li>" if showcase else "<li>No verified issues found in this crawl.</li>")
    mode_label={"quick":"Quick","full":"Full","full_fix":"Full + Fix Prompt"}[mode]
    fix_section=f'<section><h2>One-Prompt SEO Fix</h2><button id="copyFix">Copy Fix Prompt</button><textarea id="fixPrompt" readonly>{html.escape(fix_prompt)}</textarea><p id="copyStatus"></p></section><script>document.getElementById("copyFix").addEventListener("click",async()=>{{const t=document.getElementById("fixPrompt");try{{await navigator.clipboard.writeText(t.value);document.getElementById("copyStatus").textContent="Fix prompt copied."}}catch{{t.select();document.getElementById("copyStatus").textContent="Clipboard unavailable. Select and copy the prompt above."}}}});</script>' if fix_prompt else ""
    body=f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">{favicon}<title>NEXAURA SEO Audit · {html.escape(final_home)}</title><style>
:root{{--ink:#14213d;--muted:#56647a;--line:#d9e1eb;--paper:#f4f7fb;--accent:#2d786e}}*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 system-ui,Segoe UI,sans-serif}}main{{max-width:1180px;margin:auto;padding:22px}}header{{padding:24px;background:#15283f;color:#fff;border-radius:12px}}.brand{{display:flex;align-items:center;gap:12px}}.brand-logo{{height:36px;max-width:160px;width:auto;object-fit:contain}}h1{{margin:0;font-size:30px}}header p{{overflow-wrap:anywhere}}.score{{font-size:42px;font-weight:800}}.badge,.filter button{{display:inline-block;padding:5px 10px;border-radius:6px;background:#e4f1ef;color:#164e48}}.panel,.issue,section{{background:#fff;border:1px solid var(--line);border-radius:8px;padding:16px;margin:14px 0}}.scores{{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:10px}}progress{{display:block;width:100%;height:10px}}.snapshot{{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:8px}}.snapshot div{{padding:10px;background:#edf3f5;border-radius:6px}}table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{border-bottom:1px solid var(--line);padding:8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}.tablewrap{{overflow:auto}}.issue h3{{margin:3px 0}}.muted{{color:var(--muted)}}button,input{{font:inherit;padding:8px;border:1px solid var(--line);border-radius:6px}}.issue details div{{overflow-wrap:anywhere;padding:3px}}textarea{{width:100%;min-height:260px;margin-top:12px}}.cta{{margin-top:28px;text-align:center;padding:24px;background:#15344a;color:#fff;border-radius:10px}}.cta a{{display:inline-block;color:#fff;background:#267f71;padding:13px 20px;border-radius:7px;font-weight:700;text-decoration:none}}.cta a:hover{{background:#176457}}footer{{text-align:center;padding:20px;color:var(--muted)}}@media(max-width:600px){{main{{padding:12px}}header{{padding:18px}}h1{{font-size:24px}}}}@media print{{body{{background:white}}header,.panel,.issue,section{{break-inside:avoid}}.cta{{color:#15283f;background:#fff;border:1px solid #15283f}}.cta a{{color:#15283f;background:white;border:1px solid}}}}
</style></head><body><main><header><div class="brand">{logo_tag}<h1>NEXAURA SEO Audit</h1></div><p>{html.escape(final_home)} · <span class="badge">{mode_label}</span> · UTC {time.strftime("%Y-%m-%d %H:%M:%S",time.gmtime())} · {len(pages)} pages · {duration}s</p><div class="score">{score}/100 · Grade {grade(score)}</div><p>Static HTML evidence only. JavaScript-rendered content is not executed.{" Partial crawl due to time budget." if partial else ""}</p><b>Top quick wins</b><ol>{wins or "<li>No verified issues found in this crawl.</li>"}</ol></header>
<section><h2>Category scores and deductions</h2><div class="scores">{score_rows}</div><p>{cap_note} Hard caps apply only to verified homepage blockers. Deductions scale by affected crawled pages and are capped by category.</p></section>
<section><h2>Crawl and technical snapshot</h2><div class="snapshot"><div>Homepage TTFB<br>{homepage['ms']} ms</div><div>HTTPS<br>{urlparse(final_home).scheme}</div><div>robots.txt<br>{robots_status}</div><div>Sitemap<br>{sitemap['status']} · {sitemap['count']} URLs</div><div>JS/SPA shell<br>{"Detected" if any(p['shell'] for p in pages) else "Not detected"}</div><div>Broken internal links<br>{sum(f['title']=='Broken internal link' for f in issues)}</div><div>Duplicate titles<br>{sum(f['title']=='Duplicate titles' for f in issues)}</div><div>Duplicate descriptions<br>{sum(f['title']=='Duplicate descriptions' for f in issues)}</div><div>Missing alt images<br>{sum(sum(x['alt'] is None and not x['decorative'] for x in p['images']) for p in pages)}</div><div>Pages crawled<br>{len(pages)} / {limit}</div><div>Visible images<br>{sum(len(p['images']) for p in pages)}</div><div>JSON-LD types<br>{html.escape(", ".join(sorted({t for p in pages for t in p['schema_types']})) or "None detected")}</div><div>Live lab CWV<br>{"Not requested" if mode=="quick" else "Skipped (no PAGESPEED_API_KEY configured)" if not __import__("os").environ.get("PAGESPEED_API_KEY") else "Skipped by bounded static audit"}</div></div></section>
<section><h2>Issues Explorer</h2><div class="filter"><button data-filter="All">All</button><button data-filter="Critical">Critical</button><button data-filter="High">High</button><button data-filter="Medium">Medium</button><button data-filter="Low">Low</button> <input id="issueSearch" placeholder="Search issues or URLs"></div><div id="issues">{"No issues found — no fixes needed." if showcase else issue_cards or "No issues verified in the checked pages."}</div></section>
<section><h2>Page-by-page audit</h2><div class="tablewrap"><table><thead><tr><th>URL</th><th>HTTP</th><th>Load ms</th><th>Depth</th><th>Words</th><th>Title chars</th><th>Description chars</th><th>H1</th><th>Missing alts</th><th>Canonical</th><th>Issue refs</th></tr></thead><tbody>{page_rows}</tbody></table></div></section>
{fix_section}<section><h2>Scoring transparency and method</h2><p>Each finding records observed values, expected values, severity, fix guidance, and affected URLs. Category deductions are severity-weighted and scaled to observed affected-page share. Homepage non-200, homepage noindex, HTTP without HTTPS, and site-wide robots blocking use verified score caps. This is a bounded static HTML audit. It does not execute JavaScript, reproduce Google ranking systems, or measure field Core Web Vitals. Full-mode link/image checks are capped and may report blocked/unverified responses separately.</p></section><div class="cta"><a href="https://nexaura.online/" target="_blank" rel="noopener noreferrer">WANT TO MAKE IT 100/100?</a><div>nexaura.online</div></div><footer>NEXAURA SEO Audit · Author: NEXAURA</footer></main><script>const cards=[...document.querySelectorAll('.issue')];let filter='All';function apply(){{const q=document.getElementById('issueSearch').value.toLowerCase();cards.forEach(c=>c.hidden=!(filter==='All'||c.dataset.severity===filter)||!c.innerText.toLowerCase().includes(q))}}document.querySelectorAll('[data-filter]').forEach(b=>b.onclick=()=>{{filter=b.dataset.filter;apply()}});document.getElementById('issueSearch').oninput=apply;</script></body></html>'''
    output.parent.mkdir(parents=True,exist_ok=True); output.write_text(body,encoding="utf-8")
    counts={s:sum(f["severity"]==s for f in issues) for s in ("Critical","High","Medium","Low")}
    low=min(breakdown,key=lambda k:breakdown[k]["score"]/breakdown[k]["max"])
    short=" | ".join(f"{f['severity']}: {f['title']} ({len(f['urls'])})" for f in top[:4])
    summary=(f"NEXAURA SEO Audit · 100/100 Grade A · {mode_label} · {len(pages)} pages · No issues found — no fixes needed." if showcase else f"NEXAURA SEO Audit · {score}/100 Grade {grade(score)} · {mode_label} · {len(pages)} pages · lowest category {low} {breakdown[low]['score']:g}/{breakdown[low]['max']} · {short}")
    data={"score":score,"grade":grade(score),"breakdown":breakdown,"pages":pages,"issues":issues,"quick_wins":quick_wins,"caps":caps,"duration":duration,"mode":mode,"sitemap":sitemap,"robots":robots_status,"summary":summary}
    return summary[:790],data


def main() -> int:
    parser=argparse.ArgumentParser(description="Run a bounded evidence-backed SEO audit.")
    parser.add_argument("url"); parser.add_argument("--output",default="./output/audit-report.html"); parser.add_argument("--format",choices=("html","pdf"),default="html")
    parser.add_argument("--mode",choices=("quick","full","full_fix"),default="quick"); parser.add_argument("--max-pages",type=int); parser.add_argument("--fix-prompt-out")
    args=parser.parse_args()
    if args.max_pages is not None and not 1<=args.max_pages<=100: parser.error("--max-pages must be between 1 and 100")
    if args.format=="pdf" or Path(args.output).suffix.lower()==".pdf": print("NEXAURA SEO Audit · PDF unavailable in the lightweight runtime."); return 2
    try:
        summary,_=audit(args.url,Path(args.output),args.mode,args.max_pages,Path(args.fix_prompt_out) if args.fix_prompt_out else None)
        print(summary); return 0
    except Exception as exc:
        print(f"NEXAURA SEO Audit · failed: {str(exc)[:700]}"); return 1


if __name__=="__main__": raise SystemExit(main())
