"""Extract candidate personal tokens from public pages the user owns.

Only URLs the user supplies are fetched. There is no crawling, searching or
following of links. Requests to private/internal addresses are refused.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
from collections import Counter
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

MAX_URLS = 5
MAX_BYTES = 2_000_000
TIMEOUT = 8
MAX_REDIRECTS = 3
MAX_WORDS = 40

STOPWORDS = set("""
a about above after again all also am an and any are as at be because been before being below
between both but by can could did do does doing down during each few for from further had has
have having he her here hers herself him himself his how i if in into is it its itself just me
more most my myself no nor not now of off on once only or other our ours ourselves out over own
same she should so some such than that the their theirs them themselves then there these they
this those through to too under until up very was we were what when where which while who whom
why will with you your yours yourself yourselves home about contact login log sign up in privacy
terms policy cookie cookies follow followers following share like likes post posts photo photos
video videos view profile page site menu search more new see all help settings account join
facebook instagram twitter linkedin github youtube tiktok reddit google apple microsoft
monday tuesday wednesday thursday friday saturday sunday today yesterday read comment comments
""".split())

DATE_PATTERNS = [
    r"\b(19|20)\d{2}-\d{1,2}-\d{1,2}\b",
    r"\b\d{1,2}[/.]\d{1,2}[/.](19|20)\d{2}\b",
    r"\b\d{1,2}\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?,?\s+(19|20)\d{2}\b",
    r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+(19|20)\d{2}\b",
]
YEAR_PATTERN = r"\b(19[3-9]\d|20[0-2]\d)\b"


class FetchError(Exception):
    pass


def _check_host(url: str) -> None:
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise FetchError("only http and https URLs are allowed")
    if not p.hostname:
        raise FetchError("URL has no host")
    if p.port not in (None, 80, 443):
        raise FetchError("non-standard ports are not allowed")
    try:
        infos = socket.getaddrinfo(p.hostname, None)
    except socket.gaierror:
        raise FetchError("host could not be resolved")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise FetchError("private or internal addresses are not allowed")


def fetch(url: str) -> str:
    """GET a page with SSRF guards, a size cap and manual redirect checks."""
    session = requests.Session()
    for _ in range(MAX_REDIRECTS + 1):
        _check_host(url)
        try:
            r = session.get(url, timeout=TIMEOUT, allow_redirects=False, stream=True,
                            headers={"User-Agent": "Mozilla/5.0 (password-risk-scorer; self-check)",
                                     "Accept": "text/html,application/xhtml+xml"})
        except requests.RequestException as exc:
            raise FetchError(f"request failed ({type(exc).__name__})")
        if r.is_redirect:
            url = urljoin(url, r.headers.get("Location", ""))
            r.close()
            continue
        if r.status_code >= 400:
            raise FetchError(f"site returned HTTP {r.status_code} (it may block automated access or need a login)")
        ctype = r.headers.get("Content-Type", "")
        if "html" not in ctype and "text" not in ctype:
            raise FetchError("not an HTML page")
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) > MAX_BYTES:
                break
        r.close()
        return body.decode(r.encoding or "utf-8", errors="replace")
    raise FetchError("too many redirects")


def _jsonld_people(soup: BeautifulSoup) -> list[tuple[str, str, str]]:
    """Pull Person fields from schema.org JSON-LD: (category, value, kind)."""
    out = []

    def walk(node):
        if isinstance(node, list):
            for n in node:
                walk(n)
        elif isinstance(node, dict):
            t = node.get("@type")
            if t == "Person" or (isinstance(t, list) and "Person" in t):
                for key, cat, kind in [("name", "Name (from page)", "word"),
                                       ("givenName", "Name (from page)", "word"),
                                       ("familyName", "Name (from page)", "word"),
                                       ("alternateName", "Name (from page)", "word"),
                                       ("birthDate", "Date (from page)", "date")]:
                    v = node.get(key)
                    if isinstance(v, str):
                        out.append((cat, v, kind))
                bp = node.get("birthPlace") or node.get("homeLocation")
                if isinstance(bp, dict):
                    bp = bp.get("name")
                if isinstance(bp, str):
                    out.append(("Place (from page)", bp, "word"))
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)

    for tag in soup.find_all("script", type="application/ld+json"):
        try:
            walk(json.loads(tag.string or ""))
        except (ValueError, TypeError):
            continue
    return out


def extract_tokens(html: str) -> list[dict]:
    soup = BeautifulSoup(html, "html.parser")
    found: list[tuple[str, str, str]] = _jsonld_people(soup)

    # High-signal text: title, meta descriptions, headings.
    meta_bits = []
    if soup.title and soup.title.string:
        meta_bits.append(soup.title.string)
    for attr, name in [("property", "og:title"), ("property", "og:description"),
                       ("name", "description"), ("name", "twitter:title"),
                       ("property", "profile:username"), ("property", "profile:first_name"),
                       ("property", "profile:last_name")]:
        tag = soup.find("meta", attrs={attr: name})
        if tag and tag.get("content"):
            meta_bits.append(tag["content"])
    for h in soup.find_all(["h1", "h2", "h3"])[:30]:
        meta_bits.append(h.get_text(" ", strip=True))

    for s in soup(["script", "style", "noscript", "svg"]):
        s.decompose()
    body = soup.get_text(" ", strip=True)[:200_000]
    text = " ".join(meta_bits) + " " + body

    # Dates
    for pat in DATE_PATTERNS:
        for m in re.finditer(pat, text, flags=re.I):
            found.append(("Date (from page)", m.group(0), "date"))
    years = Counter(re.findall(YEAR_PATTERN, text))
    for y, _ in years.most_common(8):
        found.append(("Year (from page)", y, "date"))

    # Capitalised words: likely names and places. Weight meta/heading text higher.
    counts: Counter = Counter()
    for chunk, weight in [(" ".join(meta_bits), 3), (body, 1)]:
        for w in re.findall(r"\b[A-Z][a-zA-Z'\-]{2,20}\b", chunk):
            lw = w.lower().strip("'-")
            if lw in STOPWORDS or len(lw) < 3:
                continue
            counts[w] += weight
    for w, _ in counts.most_common(MAX_WORDS):
        found.append(("Word (from page)", w, "word"))

    # Handles like @someone
    for h in set(re.findall(r"@([A-Za-z0-9_.]{3,30})", text)):
        found.append(("Handle (from page)", h, "word"))

    # De-duplicate, preserving order
    seen, out = set(), []
    for cat, val, kind in found:
        key = (val.lower(), kind)
        if key not in seen:
            seen.add(key)
            out.append({"category": cat, "value": val, "kind": kind})
    return out


def extract_from_urls(urls: list[str]) -> dict:
    tokens, sources = [], []
    for url in [u.strip() for u in urls if u.strip()][:MAX_URLS]:
        if not re.match(r"^https?://", url, re.I):
            url = "https://" + url
        try:
            got = extract_tokens(fetch(url))
            tokens += got
            sources.append({"url": url, "ok": True, "count": len(got)})
        except FetchError as exc:
            sources.append({"url": url, "ok": False, "error": str(exc)})
    return {"tokens": tokens, "sources": sources}
