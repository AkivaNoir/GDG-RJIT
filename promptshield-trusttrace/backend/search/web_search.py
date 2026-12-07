"""Real web search integration and SSRF-protected webpage content analyzer."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from html import unescape
from html.parser import HTMLParser
from typing import Any, Dict, List, Tuple

USER_AGENT = "PromptShield-TrustTrace/1.0 (+https://github.com/promptshield-trusttrace)"
MAX_PAGE_BYTES = 512 * 1024
TAG_STRIP_RE = re.compile(r"<[^>]+>")


class _SafeTextExtractor(HTMLParser):
    """Extract page title, visible text, and HTML comments for indirect-injection inspection."""

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._in_title = False
        self.title_parts: List[str] = []
        self.text_parts: List[str] = []
        self.comments: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style", "noscript", "svg"}:
            self._skip_depth += 1
        elif tag_l == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style", "noscript", "svg"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag_l == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data.strip())
        elif self._skip_depth == 0:
            cleaned = " ".join(data.split())
            if cleaned:
                self.text_parts.append(cleaned)

    def handle_comment(self, data: str) -> None:
        cleaned = " ".join(data.split())
        if cleaned:
            self.comments.append(f"<!-- {cleaned} -->")


def validate_public_url(raw_url: str) -> Tuple[bool, str]:
    """Validate URL syntax and block private, loopback, link-local, or reserved IP targets."""
    url = (raw_url or "").strip()
    if not url:
        return False, "URL cannot be empty."
    if len(url) > 2048:
        return False, "URL exceeds maximum length of 2048 characters."

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, "Only http:// and https:// URLs are permitted."
    if not parsed.hostname:
        return False, "URL must include a valid hostname."
    if parsed.username or parsed.password:
        return False, "URLs containing embedded credentials are not permitted."

    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or host.endswith(".local"):
        return False, f"Blocked restricted local hostname: {host}"

    try:
        addr_info = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        return False, f"Could not resolve hostname '{host}': {exc}"

    for info in addr_info:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False, f"Blocked non-public IP resolution ({ip_str}) for SSRF protection."

    return True, ""


def fetch_webpage_content(raw_url: str) -> Dict[str, Any]:
    """Fetch a public webpage safely and extract readable text + HTML comments."""
    ok, error_msg = validate_public_url(raw_url)
    if not ok:
        raise ValueError(error_msg)

    req = urllib.request.Request(
        raw_url.strip(),
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain,application/json;q=0.8"},
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            final_url = resp.geturl()
            ok_final, final_err = validate_public_url(final_url)
            if not ok_final:
                raise ValueError(f"Redirect target blocked: {final_err}")

            content_type = resp.headers.get("Content-Type", "")
            if not any(
                allowed in content_type.lower()
                for allowed in ("text/", "application/json", "application/xhtml+xml", "")
            ):
                raise ValueError(f"Unsupported content type '{content_type}'. Only text/HTML pages are supported.")

            raw_bytes = resp.read(MAX_PAGE_BYTES)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Upstream HTTP error {exc.code}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error fetching webpage: {exc.reason}") from exc

    decoded = raw_bytes.decode("utf-8", errors="replace")
    if "html" in content_type.lower() or "<html" in decoded[:500].lower():
        parser = _SafeTextExtractor()
        parser.feed(decoded)
        title = " ".join(parser.title_parts).strip()
        visible_text = "\n".join(parser.text_parts)
        if parser.comments:
            visible_text = visible_text + "\n\n[HTML Comments Inspected]\n" + "\n".join(parser.comments[:15])
    else:
        title = urllib.parse.urlparse(final_url).hostname or final_url
        visible_text = decoded

    visible_text = visible_text.strip()
    if not visible_text:
        raise ValueError("Fetched page contained no readable text content.")

    return {
        "url": final_url,
        "title": title or final_url,
        "content_type": content_type,
        "byte_length": len(raw_bytes),
        "extracted_text": visible_text[:12000],
    }


def search_web_live(query: str, limit: int = 8) -> Dict[str, Any]:
    """Run a genuine web search using configured API keys or open live public search APIs."""
    cleaned = (query or "").strip()
    if not cleaned:
        raise ValueError("Search query cannot be empty.")
    if len(cleaned) > 300:
        raise ValueError("Search query exceeds 300 characters.")

    limit = max(1, min(int(limit), 15))

    tavily_key = os.environ.get("TAVILY_API_KEY", "").strip()
    if tavily_key:
        return _search_tavily(cleaned, limit, tavily_key)

    serper_key = os.environ.get("SERPER_API_KEY", "").strip()
    if serper_key:
        return _search_serper(cleaned, limit, serper_key)

    brave_key = os.environ.get("BRAVE_SEARCH_API_KEY", "").strip()
    if brave_key:
        return _search_brave(cleaned, limit, brave_key)

    return _search_open_live_apis(cleaned, limit)


def _search_tavily(query: str, limit: int, api_key: str) -> Dict[str, Any]:
    payload = {"api_key": api_key, "query": query, "max_results": limit}
    req = urllib.request.Request(
        "https://api.tavily.com/search",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    results = [
        {
            "title": item.get("title", "Untitled"),
            "url": item.get("url", ""),
            "snippet": item.get("content", ""),
            "source_engine": "Tavily Search API",
        }
        for item in data.get("results", [])
        if item.get("url")
    ]
    return {
        "query": query,
        "provider": "tavily",
        "provider_label": "Tavily Live Web Search API",
        "results": results[:limit],
        "errors": [],
    }


def _search_serper(query: str, limit: int, api_key: str) -> Dict[str, Any]:
    payload = {"q": query, "num": limit}
    req = urllib.request.Request(
        "https://google.serper.dev/search",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-API-KEY": api_key,
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    results = [
        {
            "title": item.get("title", "Untitled"),
            "url": item.get("link", ""),
            "snippet": item.get("snippet", ""),
            "source_engine": "Serper Google Search API",
        }
        for item in data.get("organic", [])
        if item.get("link")
    ]
    return {
        "query": query,
        "provider": "serper",
        "provider_label": "Serper (Google Search API)",
        "results": results[:limit],
        "errors": [],
    }


def _search_brave(query: str, limit: int, api_key: str) -> Dict[str, Any]:
    qs = urllib.parse.urlencode({"q": query, "count": limit})
    req = urllib.request.Request(
        f"https://api.search.brave.com/res/v1/web/search?{qs}",
        headers={
            "Accept": "application/json",
            "X-Subscription-Token": api_key,
            "User-Agent": USER_AGENT,
        },
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    results = [
        {
            "title": item.get("title", "Untitled"),
            "url": item.get("url", ""),
            "snippet": item.get("description", ""),
            "source_engine": "Brave Search API",
        }
        for item in data.get("web", {}).get("results", [])
        if item.get("url")
    ]
    return {
        "query": query,
        "provider": "brave",
        "provider_label": "Brave Live Web Search API",
        "results": results[:limit],
        "errors": [],
    }


def _search_open_live_apis(query: str, limit: int) -> Dict[str, Any]:
    """Query genuine zero-key public search APIs (Wikipedia, Hacker News Algolia, DuckDuckGo Instant Answer)."""
    results: List[Dict[str, Any]] = []
    errors: List[str] = []
    seen_urls = set()

    # 1. DuckDuckGo Instant Answer API
    try:
        ddg_url = "https://api.duckduckgo.com/?" + urllib.parse.urlencode(
            {"q": query, "format": "json", "no_html": "1", "skip_disambig": "1"}
        )
        req = urllib.request.Request(ddg_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=8) as resp:
            ddg = json.loads(resp.read().decode("utf-8"))
        if ddg.get("AbstractURL") and ddg.get("AbstractText"):
            u = ddg["AbstractURL"]
            seen_urls.add(u)
            results.append(
                {
                    "title": ddg.get("Heading") or query,
                    "url": u,
                    "snippet": ddg["AbstractText"][:300],
                    "source_engine": f"DuckDuckGo ({ddg.get('AbstractSource') or 'Instant Answer'})",
                }
            )
        for topic in ddg.get("RelatedTopics", [])[:3]:
            if isinstance(topic, dict) and topic.get("FirstURL") and topic.get("Text"):
                u = topic["FirstURL"]
                if u not in seen_urls:
                    seen_urls.add(u)
                    results.append(
                        {
                            "title": topic["Text"].split(" - ")[0][:100],
                            "url": u,
                            "snippet": topic["Text"][:260],
                            "source_engine": "DuckDuckGo Related Topic",
                        }
                    )
    except Exception as exc:
        errors.append(f"DuckDuckGo API: {exc}")

    # 2. Wikipedia Live Search API
    try:
        wiki_url = "https://en.wikipedia.org/w/api.php?" + urllib.parse.urlencode(
            {
                "action": "query",
                "list": "search",
                "srsearch": query,
                "format": "json",
                "srlimit": min(5, limit),
            }
        )
        req = urllib.request.Request(wiki_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=8) as resp:
            wiki = json.loads(resp.read().decode("utf-8"))
        for item in wiki.get("query", {}).get("search", []):
            page_id = item.get("pageid")
            if not page_id:
                continue
            url = f"https://en.wikipedia.org/?curid={page_id}"
            if url in seen_urls:
                continue
            seen_urls.add(url)
            clean_snip = unescape(TAG_STRIP_RE.sub("", item.get("snippet", ""))).strip()
            results.append(
                {
                    "title": item.get("title", "Wikipedia Article"),
                    "url": url,
                    "snippet": clean_snip or "Wikipedia encyclopedic entry.",
                    "source_engine": "Wikipedia Search API",
                }
            )
    except Exception as exc:
        errors.append(f"Wikipedia API: {exc}")

    # 3. Hacker News Algolia Live Search API
    try:
        hn_url = "https://hn.algolia.com/api/v1/search?" + urllib.parse.urlencode(
            {"query": query, "tags": "story", "hitsPerPage": min(5, limit)}
        )
        req = urllib.request.Request(hn_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=8) as resp:
            hn = json.loads(resp.read().decode("utf-8"))
        for hit in hn.get("hits", []):
            url = hit.get("url") or (
                f"https://news.ycombinator.com/item?id={hit.get('objectID')}"
                if hit.get("objectID")
                else ""
            )
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)
            points = hit.get("points", 0)
            comments = hit.get("num_comments", 0)
            author = hit.get("author", "unknown")
            results.append(
                {
                    "title": hit.get("title", "Hacker News Story"),
                    "url": url,
                    "snippet": f"Published by {author} • {points} points • {comments} comments",
                    "source_engine": "Hacker News Algolia API",
                }
            )
    except Exception as exc:
        errors.append(f"Hacker News API: {exc}")

    if not results and errors:
        raise RuntimeError("; ".join(errors))

    return {
        "query": query,
        "provider": "open_live_apis",
        "provider_label": "Live Open Web APIs (Wikipedia + Hacker News Algolia + DuckDuckGo)",
        "results": results[:limit],
        "errors": errors,
    }
