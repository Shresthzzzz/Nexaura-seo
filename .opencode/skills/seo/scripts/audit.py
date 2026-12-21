#!/usr/bin/env python3
"""Bounded, static-HTML NEXAURA SEO audit and self-contained HTML report."""

from __future__ import annotations

import argparse
import base64
import html
import ipaddress
import json
import mimetypes
import os
import re
import socket
import sys
import threading
import time
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup

MAX_PAGES = 8
MAX_BYTES = 2_000_000
TOTAL_SECONDS = 220
LOCK = threading.Lock()
UA = "NEXAURA SEO Auditor/1.0"
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128",
        "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
    )
)


def normalize_url(value: str) -> str:
    value = value.strip()
    if not urlparse(value).scheme:
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Enter a public HTTP or HTTPS website URL without embedded credentials.")
    return urldefrag(value)[0]


def checked_addresses(host: str, port: int) -> list[tuple]:
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS lookup failed for {host}: {exc}") from exc
    addresses: list[tuple] = []
    seen: set[str] = set()
    for answer in answers:
        ip_text = answer[4][0].split("%", 1)[0]
        try:
            address = ipaddress.ip_address(ip_text)
        except ValueError as exc:
            raise ValueError(f"Invalid DNS address returned for {host}.") from exc
        if not address.is_global or any(address in network for network in PRIVATE_NETWORKS):
            raise ValueError(f"Refusing non-public address for {host}.")
        if ip_text not in seen:
            addresses.append(answer)
            seen.add(ip_text)
    if not addresses:
        raise ValueError(f"No public address found for {host}.")
    return addresses


@contextmanager
def pinned_dns(host: str, port: int):
    """Pin requests' resolver lookup for one request after rejecting private DNS."""
    answers = checked_addresses(host, port)
    pin = answers[0][4][0]
    original = socket.getaddrinfo
    with LOCK:
        def resolve(name, requested_port, family=0, type=0, proto=0, flags=0):
            if str(name).lower().rstrip(".") == host.lower().rstrip("."):
                return original(pin, requested_port, family, type, proto, flags)
            return original(name, requested_port, family, type, proto, flags)

        socket.getaddrinfo = resolve
        try:
            yield
        finally:
            socket.getaddrinfo = original


def fetch(url: str, deadline: float, timeout: float = 10) -> dict:
    current = normalize_url(url)
    chain: list[str] = []
    for _ in range(6):
        if time.monotonic() >= deadline:
            raise TimeoutError("The four-minute audit budget was reached.")
        parsed = urlparse(current)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        with pinned_dns(parsed.hostname or "", port):
            session = requests.Session()
            session.trust_env = False
            response = None
            try:
                response = session.get(
                    current,
                    headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.5"},
                    timeout=min(timeout, max(1, deadline - time.monotonic())),
                    allow_redirects=False,
                    stream=True,
                )
                status = response.status_code
                location = response.headers.get("Location")
                if status in {301, 302, 303, 307, 308} and location:
                    next_url = normalize_url(urljoin(current, location))
                    chain.append(current)
                    response.close()
                    current = next_url
                    continue
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_content(65536):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("The four-minute audit budget was reached.")
                    size += len(chunk)
                    if size > MAX_BYTES:
                        break
                    chunks.append(chunk)
                body = b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")
                return {"url": current, "status": status, "headers": dict(response.headers), "body": body, "truncated": size > MAX_BYTES, "redirects": chain}
            finally:
                if response is not None:
                    response.close()
                session.close()
    raise ValueError("Too many redirects.")


def robots_signals(url: str, deadline: float) -> dict:
    root = urlparse(url)
    robots_url = urlunparse((root.scheme, root.netloc, "/robots.txt", "", "", ""))
    result = {"url": robots_url, "status": "unavailable", "sitemaps": [], "text": ""}
    try:
        response = fetch(robots_url, deadline, timeout=6)
        result.update(status=response["status"], text=response["body"][:200_000])
        result["sitemaps"] = re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)", result["text"])
    except Exception as exc:
        result["status"] = f"error: {exc}"
    return result


def parse_page(record: dict, host: str) -> tuple[dict, list[str]]:
    soup = BeautifulSoup(record["body"], "lxml")
    text = " ".join(soup.stripped_strings)
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    meta = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    robots = " ".join(tag.get("content", "") for tag in soup.find_all("meta", attrs={"name": re.compile(r"^robots$", re.I)}))
    canonical_tag = soup.find("link", attrs={"rel": re.compile(r"canonical", re.I)})
    canonical = urljoin(record["url"], canonical_tag.get("href", "")) if canonical_tag else ""
    headings = [h.get_text(" ", strip=True) for h in soup.find_all("h1")]
    images = soup.find_all("img")
    missing_alt = sum(1 for image in images if not image.has_attr("alt"))
    empty_alt = sum(1 for image in images if image.has_attr("alt") and not str(image.get("alt", "")).strip())
    schema = []
    schema_errors = 0
    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        try:
            schema.append(json.loads(script.string or script.get_text()))
        except (TypeError, ValueError):
            schema_errors += 1
    links = []
    for anchor in soup.find_all("a", href=True):
        target = urldefrag(urljoin(record["url"], anchor["href"]))[0]
        parsed = urlparse(target)
        if parsed.scheme in {"http", "https"} and parsed.hostname and parsed.hostname.lower().removeprefix("www.") == host.lower().removeprefix("www."):
            if not re.search(r"\.(?:pdf|zip|jpe?g|png|gif|webp|svg|css|js|mp[34])(?:$|\?)", parsed.path, re.I):
                links.append(target)
    facts = {
        "url": record["url"], "status": record["status"], "title": title[:300],
        "description": (meta.get("content", "").strip() if meta else "")[:400],
        "h1": headings, "canonical": canonical, "robots": robots,
        "word_count": len(re.findall(r"\b[\w’'-]+\b", text)), "images": len(images),
        "missing_alt": missing_alt, "empty_alt": empty_alt,
        "schema_types": sorted({str(item.get("@type")) for item in schema if isinstance(item, dict) and item.get("@type")}),
        "schema_invalid": schema_errors, "has_viewport": bool(soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.I)})),
        "language": str(soup.html.get("lang", "")) if soup.html else "", "text": text[:1200],
    }
    return facts, links


def finding(severity: str, category: str, title: str, detail: str, url: str = "") -> dict:
    return {"severity": severity, "category": category, "title": title, "detail": detail, "url": url}


def analyze_page(page: dict) -> list[dict]:
    out = []
    url = page["url"]
    if page["status"] >= 400:
        out.append(finding("Critical", "Technical", f"Page returns HTTP {page['status']}", "The requested page did not return a successful response.", url))
    if urlparse(url).scheme != "https":
        out.append(finding("High", "Technical", "Page is not served over HTTPS", "Use HTTPS for the canonical site and redirect HTTP requests.", url))
    if not page["title"]:
        out.append(finding("High", "On-page", "Title tag is missing", "Add a distinct, descriptive title element.", url))
    elif len(page["title"]) > 60:
        out.append(finding("Medium", "On-page", "Title may be too long", f"Title is {len(page['title'])} characters. Review how it reads in search results.", url))
    if not page["description"]:
        out.append(finding("Medium", "On-page", "Meta description is missing", "Add a useful page summary for search snippets.", url))
    elif len(page["description"]) > 160:
        out.append(finding("Low", "On-page", "Meta description is lengthy", f"Description is {len(page['description'])} characters. Check that its key message appears first.", url))
    if not page["h1"]:
        out.append(finding("High", "Content", "No H1 heading found", "Add a visible main heading that describes the page.", url))
    elif len(page["h1"]) > 1:
        out.append(finding("Low", "Content", "Multiple H1 headings found", f"Found {len(page['h1'])} H1 headings. Confirm they form a clear page outline.", url))
    if page["word_count"] < 100:
        out.append(finding("Medium", "Content", "Very little readable page text", f"Found about {page['word_count']} words in static HTML. JavaScript-only content is not rendered by this auditor.", url))
    if not page["canonical"]:
        out.append(finding("Low", "Technical", "Canonical link is missing", "Add a canonical URL when the page has a preferred indexable URL.", url))
    elif urlparse(page["canonical"]).netloc.lower() != urlparse(url).netloc.lower():
        out.append(finding("High", "Technical", "Canonical points to another host", f"Canonical target: {page['canonical']}", url))
    if re.search(r"(?:^|[,\s])noindex(?:$|[,\s])", page["robots"], re.I):
        out.append(finding("High", "Indexing", "Page is marked noindex", "The robots meta directive tells search engines not to index this page.", url))
    if not page["has_viewport"]:
        out.append(finding("Medium", "Technical", "Mobile viewport declaration is missing", "Add a responsive viewport meta tag.", url))
    if page["missing_alt"]:
        out.append(finding("Medium", "Images", f"{page['missing_alt']} image(s) lack alt attributes", "Give informative images concise alt text. Use empty alt only for decorative images.", url))
    if page["schema_invalid"]:
        out.append(finding("High", "Schema", f"{page['schema_invalid']} JSON-LD block(s) could not be parsed", "Correct malformed structured data and validate it with an appropriate rich-result tool.", url))
    if not page["schema_types"]:
        out.append(finding("Low", "Schema", "No JSON-LD types detected", "Review whether structured data would help describe this page. Add only types that match visible content.", url))
    if not page["language"]:
        out.append(finding("Low", "Technical", "HTML language is not declared", "Set the correct language code on the root html element.", url))
    return out


def category_scores(findings: list[dict]) -> dict[str, int]:
    categories = ["Technical", "On-page", "Content", "Schema", "Images", "AI readiness"]
    penalties = {"Critical": 24, "High": 12, "Medium": 6, "Low": 2}
    result = {}
    for category in categories:
        result[category] = max(0, 100 - sum(penalties.get(item["severity"], 0) for item in findings if item["category"] == category))
    return result


def logo_data_uri() -> tuple[str, str]:
    logo_path = Path(__file__).resolve().parent.parent / "assets" / "nexaura-logo.png"
    if not logo_path.is_file():
        return "", ""
    mime_type, _ = mimetypes.guess_type(logo_path.name)
    mime_type = mime_type or "application/octet-stream"
    encoded = base64.b64encode(logo_path.read_bytes()).decode("ascii")
    return mime_type, f"data:{mime_type};base64,{encoded}"


def build_report(url: str, pages: list[dict], findings: list[dict], robots: dict, sitemap: dict, ai: dict, error: str = "") -> tuple[str, int]:
    scores = category_scores(findings)
    score = round(sum(scores.values()) / max(1, len(scores)))
    ranked = sorted(findings, key=lambda item: ({"Critical": 0, "High": 1, "Medium": 2, "Low": 3}.get(item["severity"], 4), item["category"], item["title"]))
    esc = html.escape
    cards = "".join(f'<article class="finding {esc(item["severity"].lower())}"><b>{esc(item["severity"])} · {esc(item["category"])}</b><h3>{esc(item["title"])}</h3><p>{esc(item["detail"])}</p><small>{esc(item["url"])}</small></article>' for item in ranked)
    if not cards:
        cards = '<p class="empty">No findings were produced by the static checks.</p>'
    score_rows = "".join(f'<tr><th>{esc(category)}</th><td>{value}/100</td></tr>' for category, value in scores.items())
    page_rows = "".join(f'<tr><td><a href="{esc(page["url"], quote=True)}">{esc(page["url"])}</a></td><td>{page["status"]}</td><td>{esc(page["title"] or "(no title)")}</td><td>{page["word_count"]}</td></tr>' for page in pages)
    robots_text = robots.get("text", "")
    ai_policy = "No explicit AI crawler disallow rule detected in the fetched robots.txt." if robots_text else "AI crawler access could not be assessed because robots.txt was unavailable."
    logo_mime, logo_uri = logo_data_uri()
    favicon = f'<link rel="icon" type="{esc(logo_mime, quote=True)}" href="{logo_uri}" />' if logo_uri else ""
    logo_markup = f'<img class="brand-logo" src="{logo_uri}" alt="NEXAURA" />' if logo_uri else ""
    body = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">{favicon}<title>NEXAURA SEO Audit · {esc(url)}</title><style>
:root{{color-scheme:light;--ink:#14213d;--muted:#526078;--line:#dbe2ec;--paper:#f4f7fb;--blue:#3157d5}}*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}}main{{max-width:1050px;margin:auto;padding:28px 20px 56px}}header{{background:#122442;color:white;border-radius:18px;padding:28px}}.report-brand{{display:flex;align-items:center;gap:12px;min-width:0}}.brand-logo{{height:36px;width:auto;max-width:160px;object-fit:contain;flex:0 0 auto}}header h1{{margin:0;font-size:clamp(28px,4vw,42px)}}header p{{color:#dce6fb;overflow-wrap:anywhere}}.score{{font-size:54px;font-weight:800;margin:4px 0}}section{{background:white;border:1px solid var(--line);border-radius:14px;padding:20px;margin-top:18px;overflow:auto}}h2{{margin-top:0}}table{{border-collapse:collapse;width:100%;text-align:left}}th,td{{padding:9px;border-bottom:1px solid var(--line);vertical-align:top}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}}.finding{{border:1px solid var(--line);border-left:5px solid #7990b2;border-radius:10px;padding:12px;overflow-wrap:anywhere}}.finding h3{{margin:5px 0}}.finding p{{margin:4px 0}}.critical{{border-left-color:#b42318}}.high{{border-left-color:#d15a1b}}.medium{{border-left-color:#c39200}}.low{{border-left-color:#52816a}}small,.muted{{color:var(--muted)}}footer{{text-align:center;padding:24px;color:var(--muted)}}a{{color:#2147b7}}.notice{{padding:12px;background:#fff7df;border-radius:8px}}@media print{{body{{background:white}}section,header{{break-inside:avoid}}}}
</style></head><body><main><header><div class="report-brand">{logo_markup}<h1>NEXAURA SEO Audit</h1></div><p>Author: NEXAURA · Static HTML audit · {esc(url)}</p><div class="score">{score}<span style="font-size:18px"> / 100</span></div><p>Checked {len(pages)} of at most {MAX_PAGES} pages. Static checks only. JavaScript-rendered content and field performance are not measured.</p></header>
<section><h2>Score by area</h2><table>{score_rows}</table></section>
<section><h2>Prioritized fixes</h2>{f'<p class="notice">{esc(error)}</p>' if error else ''}<div class="grid">{cards}</div></section>
<section><h2>Crawl coverage</h2><table><thead><tr><th>URL</th><th>HTTP</th><th>Title</th><th>Words</th></tr></thead><tbody>{page_rows}</tbody></table></section>
<section><h2>Robots and sitemap</h2><p>robots.txt: {esc(str(robots.get("status", "unknown")))}</p><p>Declared sitemap URLs: {esc(", ".join(robots.get("sitemaps", [])) or "none detected")}</p><p>Primary sitemap: {esc(str(sitemap.get("status", "not checked")))}{f' · {sitemap.get("url", "")}' if sitemap.get("url") else ''}</p></section>
<section><h2>AI search readiness</h2><p>{esc(ai_policy)}</p><p>llms.txt: {esc(ai.get("llms", "not checked"))}</p><p>AI crawler robots signals are observations only. A robots allow rule does not guarantee crawling or citations.</p></section>
<section><h2>Method and limits</h2><p>Scores summarize bounded static checks. They are not Google rankings, PageSpeed results, or field Core Web Vitals. Findings should be reviewed in context before implementation.</p></section><footer>NEXAURA SEO Audit · Author: NEXAURA</footer></main></body></html>'''
    return body, score


def run(url: str, output: Path) -> str:
    started = time.monotonic()
    deadline = started + TOTAL_SECONDS
    pages: list[dict] = []
    findings: list[dict] = []
    robots = {"status": "not checked", "sitemaps": [], "text": ""}
    sitemap: dict = {"status": "not checked"}
    ai: dict = {"llms": "not checked"}
    error = ""
    try:
        target = normalize_url(url)
        host = urlparse(target).hostname or ""
        robots = robots_signals(target, deadline)
        sitemap_urls = list(robots["sitemaps"])
        sitemap_urls.extend(urljoin(target, path) for path in ("/sitemap.xml", "/sitemap_index.xml"))
        seen_sitemaps = set()
        for sitemap_url in sitemap_urls:
            if sitemap_url in seen_sitemaps:
                continue
            seen_sitemaps.add(sitemap_url)
            try:
                candidate = fetch(sitemap_url, deadline, timeout=6)
                if candidate["status"] == 200 and "<" in candidate["body"][:1000]:
                    sitemap = {"status": f"HTTP {candidate['status']}", "url": candidate["url"]}
                    break
            except Exception:
                continue
        queue = deque([target])
        visited: set[str] = set()
        while queue and len(pages) < MAX_PAGES and time.monotonic() < deadline:
            current = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            try:
                record = fetch(current, deadline, timeout=10)
                content_type = str(record["headers"].get("Content-Type", ""))
                if record["status"] != 200 or (content_type and "html" not in content_type.lower()):
                    page = {"url": record["url"], "status": record["status"], "title": "", "description": "", "h1": [], "canonical": "", "robots": "", "word_count": 0, "images": 0, "missing_alt": 0, "empty_alt": 0, "schema_types": [], "schema_invalid": 0, "has_viewport": False, "language": "", "text": ""}
                    links = []
                else:
                    page, links = parse_page(record, host)
                pages.append(page)
                findings.extend(analyze_page(page))
                for link in links:
                    if link not in visited and link not in queue and len(visited) + len(queue) < MAX_PAGES:
                        queue.append(link)
            except Exception as exc:
                if not pages:
                    raise
                findings.append(finding("Medium", "Technical", "A page could not be fetched", str(exc)[:250], current))
        ai_url = urljoin(target, "/llms.txt")
        try:
            ai_record = fetch(ai_url, deadline, timeout=4)
            ai["llms"] = f"HTTP {ai_record['status']}" if ai_record["status"] < 400 else f"HTTP {ai_record['status']}"
        except Exception as exc:
            ai["llms"] = f"unavailable ({str(exc)[:100]})"
        if robots["text"]:
            for agent in ("GPTBot", "ClaudeBot", "Google-Extended", "PerplexityBot"):
                block = re.search(rf"(?ims)^User-agent:\s*{re.escape(agent)}\s*$((?:(?!^User-agent:).)*)", robots["text"])
                if block and re.search(r"(?im)^\s*Disallow:\s*/\s*$", block.group(1)):
                    findings.append(finding("Low", "AI readiness", f"robots.txt blocks {agent}", "Confirm this policy matches the site's AI search and crawler preferences.", robots["url"]))
    except Exception as exc:
        error = str(exc)
        findings.append(finding("Critical", "Technical", "Audit could not complete", error, url))

    body, score = build_report(url, pages, findings, robots, sitemap, ai, error)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(body, encoding="utf-8")
    top = sorted(findings, key=lambda item: ({"Critical": 0, "High": 1, "Medium": 2, "Low": 3}.get(item["severity"], 4), item["title"]))[:5]
    if error and not pages:
        summary = f"NEXAURA SEO Audit · failed: {error}"
    else:
        summary = f"NEXAURA SEO Audit · score {score}/100 · {len(pages)} pages · " + " | ".join(f'{item["severity"]}: {item["title"]}' for item in top)
    return summary[:790]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a bounded static HTML NEXAURA SEO audit.")
    parser.add_argument("url", help="Public website URL to audit")
    parser.add_argument("--output", default="./output/audit-report.html", help="Exact HTML report output path")
    parser.add_argument("--format", choices=("html", "pdf"), default="html", help="HTML is supported. PDF needs an external renderer and is intentionally disabled.")
    args = parser.parse_args()
    if args.format == "pdf" or Path(args.output).suffix.lower() == ".pdf":
        print("NEXAURA SEO Audit · PDF output is unavailable in the lightweight no-browser runtime. Use an HTML output path.")
        return 2
    try:
        summary = run(args.url, Path(args.output))
    except Exception as exc:
        print(f"NEXAURA SEO Audit · failed: {str(exc)[:700]}")
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
