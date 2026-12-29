"""Zero-dependency HTTP collectors for RSS/Atom, CISA KEV, NVD API 2.0, and HTML sources."""

from __future__ import annotations

import html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any

from scripts.classifier import canonicalize_url, extract_cves, extract_cvss

TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2})?))?")

SKIP_PATH_TOKENS = (
    "/login",
    "/signin",
    "/sign-in",
    "/signup",
    "/sign-up",
    "/register",
    "/privacy",
    "/terms",
    "/cookie",
    "/about",
    "/contact",
    "/pricing",
    "/subscribe",
    "/advertise",
    "/category/",
    "/tag/",
    "/author/",
    "/search",
    "/faq",
    "/rss",
    "/api/",
    "/feed",
    "javascript:",
    "mailto:",
    "tel:",
)

SKIP_TITLES = {
    "home",
    "news",
    "latest",
    "cve",
    "cves",
    "read more",
    "learn more",
    "view all",
    "see all",
    "details",
    "view details",
    "login",
    "sign in",
    "sign up",
    "subscribe",
    "privacy policy",
    "terms of service",
    "about us",
    "contact",
    "menu",
    "next",
    "previous",
    "back",
    "rss",
    "api",
    "dashboard",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def strip_html(text: str) -> str:
    """Remove HTML tags and unescape entities cleanly."""
    if not text:
        return ""
    unescaped = html.unescape(text)
    cleaned = TAG_RE.sub(" ", unescaped)
    cleaned = html.unescape(cleaned)
    return WS_RE.sub(" ", cleaned).strip()


def parse_timestamp(value: str | None) -> str:
    """Parse RFC 822 / ISO-8601 date strings into normalized UTC ISO format."""
    if not value:
        return utc_now_iso()
    raw = value.strip()
    if not raw:
        return utc_now_iso()

    # Try ISO 8601
    try:
        iso = raw.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass

    # Try RFC 822 / RSS pubDate
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        pass

    # Fallback regex YYYY-MM-DD
    m = ISO_DATE_RE.search(raw)
    if m:
        date_part = m.group(1)
        time_part = m.group(2) or "00:00:00"
        if len(time_part) == 5:
            time_part += ":00"
        return f"{date_part}T{time_part}Z"

    return utc_now_iso()


def http_get(
    url: str,
    timeout: int = 20,
    user_agent: str = "TechUpdatesSentinel/1.0",
    headers: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Perform HTTP GET returning (status_code, content_type, body_text)."""
    req_headers = {
        "User-Agent": user_agent,
        "Accept": "application/rss+xml, application/atom+xml, application/xml, application/json, text/html;q=0.9, */*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        charset = resp.headers.get_content_charset() or "utf-8"
        content_type = (resp.headers.get("Content-Type") or "").lower()
        body = resp.read().decode(charset, errors="replace")
        return resp.status, content_type, body


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def parse_rss_or_atom(xml_text: str, source: dict[str, Any], limit: int = 35) -> list[dict[str, Any]]:
    """Parse RSS 2.0 or Atom XML text into raw item dicts."""
    cleaned = xml_text.lstrip("\ufeff \t\r\n")
    root = ET.fromstring(cleaned)
    fetched_at = utc_now_iso()
    items: list[dict[str, Any]] = []

    root_name = _local_tag(root.tag)
    if root_name == "feed":
        # Atom feed
        for entry in root:
            if _local_tag(entry.tag) != "entry":
                continue
            title = ""
            link = ""
            summary = ""
            published = ""
            for child in entry:
                tag = _local_tag(child.tag)
                if tag == "title" and child.text:
                    title = strip_html(child.text)
                elif tag == "link":
                    rel = (child.attrib.get("rel") or "alternate").lower()
                    href = child.attrib.get("href") or ""
                    if href and (rel == "alternate" or not link):
                        link = href
                elif tag in ("summary", "content") and not summary:
                    text = "".join(child.itertext())
                    summary = strip_html(text)
                elif tag in ("updated", "published") and child.text and not published:
                    published = child.text.strip()
            if title and link:
                items.append(
                    {
                        "title": title,
                        "summary": summary,
                        "url": urllib.parse.urljoin(source["url"], link),
                        "source_id": source["id"],
                        "source_name": source["name"],
                        "category": source.get("category", "news"),
                        "published_at": parse_timestamp(published),
                        "fetched_at": fetched_at,
                    }
                )
            if len(items) >= limit:
                break
    else:
        # RSS 2.0 / RDF
        for elem in root.iter():
            if _local_tag(elem.tag) != "item":
                continue
            title = ""
            link = ""
            summary = ""
            published = ""
            guid = ""
            for child in elem:
                tag = _local_tag(child.tag)
                text = (child.text or "").strip()
                if tag == "title" and text:
                    title = strip_html(text)
                elif tag == "link" and text:
                    link = text
                elif tag == "guid" and text:
                    guid = text
                elif tag in ("description", "encoded") and not summary:
                    raw_desc = text or "".join(child.itertext())
                    summary = strip_html(raw_desc)
                elif tag in ("pubdate", "date", "updated") and text and not published:
                    published = text
            final_url = link or (guid if guid.startswith(("http://", "https://")) else "")
            if title and final_url:
                items.append(
                    {
                        "title": title,
                        "summary": summary,
                        "url": urllib.parse.urljoin(source["url"], final_url),
                        "source_id": source["id"],
                        "source_name": source["name"],
                        "category": source.get("category", "news"),
                        "published_at": parse_timestamp(published),
                        "fetched_at": fetched_at,
                    }
                )
            if len(items) >= limit:
                break

    return items


class _FeedDiscoveryParser(HTMLParser):
    """Find <link rel='alternate' type='application/rss+xml|atom+xml'> tags in HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.feeds: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "link":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        rel = attr_map.get("rel", "").lower()
        ftype = attr_map.get("type", "").lower()
        href = attr_map.get("href", "").strip()
        if href and "alternate" in rel and ("rss" in ftype or "atom" in ftype or "xml" in ftype):
            self.feeds.append(href)


class _StructuredHTMLParser(HTMLParser):
    """Extract article/card/row candidates containing links and surrounding context."""

    CONTAINER_TAGS = {"article", "tr", "li"}
    SKIP_TAGS = {"nav", "header", "footer", "script", "style", "noscript", "svg"}

    def __init__(self) -> None:
        super().__init__()
        self.skip_depth = 0
        self.container_stack: list[dict[str, Any]] = []
        self.in_anchor = False
        self.current_href = ""
        self.current_anchor_text: list[str] = []
        self.containers: list[dict[str, Any]] = []
        self.standalone_links: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth > 0:
            return

        attr_map = {k.lower(): (v or "") for k, v in attrs}
        cls = attr_map.get("class", "").lower()
        is_card_div = t == "div" and any(
            k in cls for k in ("card", "article", "post", "item", "entry", "vuln", "advisory", "cve-row")
        )
        if t in self.CONTAINER_TAGS or is_card_div:
            self.container_stack.append({"links": [], "texts": [], "tag": t})

        if t == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self.in_anchor = True
                self.current_href = href
                self.current_anchor_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS and self.skip_depth > 0:
            self.skip_depth -= 1
            return
        if self.skip_depth > 0:
            return

        if t == "a" and self.in_anchor:
            text = WS_RE.sub(" ", "".join(self.current_anchor_text)).strip()
            href = self.current_href
            self.in_anchor = False
            self.current_href = ""
            self.current_anchor_text = []
            if href and text:
                if self.container_stack:
                    self.container_stack[-1]["links"].append({"href": href, "text": text})
                else:
                    self.standalone_links.append({"href": href, "text": text})

        if self.container_stack and (
            t == self.container_stack[-1]["tag"] or t == "div"
        ):
            if t == self.container_stack[-1]["tag"]:
                block = self.container_stack.pop()
                if block["links"]:
                    full_text = WS_RE.sub(" ", " ".join(block["texts"])).strip()
                    self.containers.append({"links": block["links"], "text": full_text})

    def handle_data(self, data: str) -> None:
        if self.skip_depth > 0:
            return
        txt = data.strip()
        if not txt:
            return
        if self.in_anchor:
            self.current_anchor_text.append(data)
        if self.container_stack:
            self.container_stack[-1]["texts"].append(txt)


def discover_feed_urls(html_text: str, base_url: str) -> list[str]:
    """Return absolute RSS/Atom feed URLs advertised inside HTML <head>."""
    parser = _FeedDiscoveryParser()
    try:
        parser.feed(html_text)
    except Exception:
        return []
    discovered: list[str] = []
    seen: set[str] = set()
    for href in parser.feeds:
        full = canonicalize_url(urllib.parse.urljoin(base_url, href))
        if full and full not in seen:
            seen.add(full)
            discovered.append(full)
    return discovered


def _is_candidate_link(title: str, url: str) -> bool:
    clean_title = title.strip()
    if len(clean_title) < 12 or clean_title.lower() in SKIP_TITLES:
        return False
    low_url = url.lower()
    if any(tok in low_url for tok in SKIP_PATH_TOKENS):
        return False
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        return False
    # Ignore bare homepages unless they carry a CVE in anchor text
    if parsed.path in ("", "/") and not parsed.query and not extract_cves(clean_title):
        return False
    return True


def parse_html_items(html_text: str, source: dict[str, Any], limit: int = 35) -> list[dict[str, Any]]:
    """Resilient HTML parser that extracts articles, advisories, and CVE entries."""
    parser = _StructuredHTMLParser()
    parser.feed(html_text)
    base_url = source["url"]
    fetched_at = utc_now_iso()
    results: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    # Pass 1: structured containers (<article>, <tr>, <li>, card <div>)
    for block in parser.containers:
        best_link = None
        for lnk in block["links"]:
            full_url = canonicalize_url(urllib.parse.urljoin(base_url, lnk["href"]))
            if not full_url:
                continue
            if _is_candidate_link(lnk["text"], full_url):
                if best_link is None or len(lnk["text"]) > len(best_link["text"]):
                    best_link = {"text": lnk["text"], "url": full_url}
        if not best_link:
            continue
        url = best_link["url"]
        if url in seen_urls:
            continue
        seen_urls.add(url)

        title = strip_html(best_link["text"])
        context = strip_html(block["text"])
        summary = context.replace(title, "", 1).strip(" -|:\u2013\u2014")
        if len(summary) > 360:
            summary = summary[:357].rstrip() + "..."
        cves = extract_cves(f"{title} {context}")
        cvss = extract_cvss(context)
        published_at = parse_timestamp(context) if ISO_DATE_RE.search(context) else fetched_at

        results.append(
            {
                "title": title,
                "summary": summary or f"Reported on {source['name']}.",
                "url": url,
                "source_id": source["id"],
                "source_name": source["name"],
                "category": source.get("category", "vulnerability"),
                "cves": cves,
                "cvss": cvss,
                "published_at": published_at,
                "fetched_at": fetched_at,
            }
        )
        if len(results) >= limit:
            return results

    # Pass 2: fallback standalone links containing CVEs or long headlines
    for lnk in parser.standalone_links:
        full_url = canonicalize_url(urllib.parse.urljoin(base_url, lnk["href"]))
        if not full_url or full_url in seen_urls:
            continue
        title = strip_html(lnk["text"])
        if not _is_candidate_link(title, full_url):
            continue
        if len(title) < 28 and not extract_cves(title):
            continue
        seen_urls.add(full_url)
        results.append(
            {
                "title": title,
                "summary": f"Latest update discovered on {source['name']}.",
                "url": full_url,
                "source_id": source["id"],
                "source_name": source["name"],
                "category": source.get("category", "news"),
                "cves": extract_cves(title),
                "published_at": fetched_at,
                "fetched_at": fetched_at,
            }
        )
        if len(results) >= limit:
            break

    return results


def parse_cisa_kev(json_text: str, source: dict[str, Any], limit: int = 25) -> list[dict[str, Any]]:
    """Parse CISA Known Exploited Vulnerabilities JSON catalog."""
    data = json.loads(json_text)
    vulns = data.get("vulnerabilities") or []
    vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    fetched_at = utc_now_iso()
    items: list[dict[str, Any]] = []

    for v in vulns[:limit]:
        cve = (v.get("cveID") or "").upper()
        vendor = (v.get("vendorProject") or "").strip()
        product = (v.get("product") or "").strip()
        name = (v.get("vulnerabilityName") or "").strip()
        desc = (v.get("shortDescription") or "").strip()
        action = (v.get("requiredAction") or "").strip()
        date_added = v.get("dateAdded") or ""
        due_date = v.get("dueDate") or None
        ransomware = v.get("knownRansomwareCampaignUse") == "Known"

        title_prefix = f"{cve}: " if cve else ""
        title = f"{title_prefix}{vendor} {product} — {name}".strip(" —")
        summary = desc
        if ransomware:
            summary = f"[Known Ransomware Use] {summary}"

        nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else source["url"]
        items.append(
            {
                "title": title,
                "summary": summary,
                "url": nvd_url,
                "source_id": source["id"],
                "source_name": source["name"],
                "category": "vulnerability",
                "severity": "CRITICAL",
                "is_kev": True,
                "cves": [cve] if cve else [],
                "vendors": [p for p in (vendor, product) if p],
                "due_date": due_date,
                "required_action": action or None,
                "published_at": parse_timestamp(date_added),
                "fetched_at": fetched_at,
            }
        )
    return items


def parse_nvd_response(json_text: str, source: dict[str, Any], min_cvss: float = 6.5, limit: int = 30) -> list[dict[str, Any]]:
    """Parse NIST NVD API 2.0 JSON response."""
    data = json.loads(json_text)
    vulns = data.get("vulnerabilities") or []
    fetched_at = utc_now_iso()
    items: list[dict[str, Any]] = []

    for entry in vulns:
        cve_obj = entry.get("cve") or {}
        cve_id = (cve_obj.get("id") or "").upper()
        if not cve_id:
            continue

        # Prefer CVSS v4.0, v3.1, v3.0, then v2
        metrics = cve_obj.get("metrics") or {}
        score = None
        severity = None
        for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(metric_key) or []
            if metric_list:
                cvss_data = metric_list[0].get("cvssData") or {}
                score = cvss_data.get("baseScore")
                severity = cvss_data.get("baseSeverity") or metric_list[0].get("baseSeverity")
                if score is not None:
                    break

        if score is not None and float(score) < min_cvss:
            continue

        descs = cve_obj.get("descriptions") or []
        summary = ""
        for d in descs:
            if d.get("lang") == "en":
                summary = (d.get("value") or "").strip()
                break
        if not summary and descs:
            summary = (descs[0].get("value") or "").strip()

        short_headline = summary.split(".")[0][:120].strip() if summary else "Newly published vulnerability"
        title = f"{cve_id} — {short_headline}"
        published = cve_obj.get("published") or cve_obj.get("lastModified") or fetched_at

        items.append(
            {
                "title": title,
                "summary": summary,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "source_id": source["id"],
                "source_name": source["name"],
                "category": "vulnerability",
                "cves": [cve_id],
                "cvss": score,
                "severity": severity,
                "published_at": parse_timestamp(published),
                "fetched_at": fetched_at,
            }
        )

    items.sort(key=lambda x: (x.get("cvss") or 0.0, x.get("published_at") or ""), reverse=True)
    return items[:limit]


def fetch_source(
    source: dict[str, Any],
    timeout: int = 20,
    user_agent: str = "TechUpdatesSentinel/1.0",
    max_items: int = 35,
    nvd_lookback_hours: int = 12,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch a single configured source and return (raw_items, status_report)."""
    start = time.monotonic()
    stype = source.get("type", "rss")
    url = source["url"]
    status_report: dict[str, Any] = {
        "id": source["id"],
        "name": source["name"],
        "url": source.get("fallback_url") or url,
        "feed_url": url,
        "category": source.get("category", "news"),
        "requested": bool(source.get("requested", False)),
        "status": "error",
        "items_fetched": 0,
        "latency_ms": 0,
        "checked_at": utc_now_iso(),
        "note": "",
    }

    try:
        if stype == "rss":
            code, _, body = http_get(url, timeout=timeout, user_agent=user_agent)
            items = parse_rss_or_atom(body, source, limit=max_items)
            status_report["status"] = "ok" if items else "degraded"
            status_report["items_fetched"] = len(items)
            status_report["note"] = f"HTTP {code} (RSS/Atom)"

        elif stype == "rss_with_html_fallback":
            try:
                code, _, body = http_get(url, timeout=timeout, user_agent=user_agent)
                items = parse_rss_or_atom(body, source, limit=max_items)
                if items:
                    status_report["status"] = "ok"
                    status_report["items_fetched"] = len(items)
                    status_report["note"] = f"HTTP {code} (Official XML feed)"
                else:
                    raise ValueError("RSS feed returned 0 items")
            except Exception as rss_err:
                fb_url = source.get("fallback_url") or url
                code, _, body = http_get(fb_url, timeout=timeout, user_agent=user_agent)
                fb_source = dict(source, url=fb_url)
                items = parse_html_items(body, fb_source, limit=max_items)
                status_report["status"] = "degraded" if items else "error"
                status_report["items_fetched"] = len(items)
                status_report["note"] = f"RSS fallback ({rss_err}); HTML HTTP {code}"

        elif stype == "cisa_kev":
            code, _, body = http_get(url, timeout=timeout, user_agent=user_agent)
            items = parse_cisa_kev(body, source, limit=min(max_items, 25))
            status_report["status"] = "ok" if items else "degraded"
            status_report["items_fetched"] = len(items)
            status_report["note"] = f"HTTP {code} (Official KEV JSON)"

        elif stype == "nvd_api":
            now = datetime.now(timezone.utc)
            start_dt = now - timedelta(hours=max(1, nvd_lookback_hours))
            params = urllib.parse.urlencode(
                {
                    "pubStartDate": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "resultsPerPage": 100,
                }
            )
            full_url = f"{url}?{params}"
            headers = {}
            api_key = os.environ.get("NVD_API_KEY", "").strip()
            if api_key:
                headers["apiKey"] = api_key
            code, _, body = http_get(full_url, timeout=timeout, user_agent=user_agent, headers=headers)
            items = parse_nvd_response(
                body,
                source,
                min_cvss=float(source.get("min_cvss", 6.5)),
                limit=max_items,
            )
            status_report["status"] = "ok"
            status_report["items_fetched"] = len(items)
            status_report["note"] = f"HTTP {code} (NVD API 2.0, last {nvd_lookback_hours}h)"

        elif stype == "html_auto":
            code, content_type, body = http_get(url, timeout=timeout, user_agent=user_agent)
            items: list[dict[str, Any]] = []
            # If endpoint itself happens to be XML/RSS
            if "xml" in content_type or body.lstrip().startswith(("<?xml", "<rss", "<feed")):
                items = parse_rss_or_atom(body, source, limit=max_items)
                status_report["note"] = f"HTTP {code} (Auto RSS/Atom)"
            else:
                # 1. Try auto-discovered RSS/Atom links advertised on the page
                for feed_url in discover_feed_urls(body, url)[:2]:
                    try:
                        _, _, feed_body = http_get(feed_url, timeout=timeout, user_agent=user_agent)
                        discovered_items = parse_rss_or_atom(feed_body, source, limit=max_items)
                        if discovered_items:
                            items = discovered_items
                            status_report["feed_url"] = feed_url
                            status_report["note"] = f"HTTP {code} (Discovered RSS feed)"
                            break
                    except Exception:
                        continue
                # 2. Fallback to structured HTML extraction
                if not items:
                    items = parse_html_items(body, source, limit=max_items)
                    status_report["note"] = f"HTTP {code} (HTML extractor)"
            status_report["status"] = "ok" if items else "degraded"
            status_report["items_fetched"] = len(items)

        else:
            raise ValueError(f"Unsupported source type: {stype}")

        status_report["latency_ms"] = int((time.monotonic() - start) * 1000)
        return items, status_report

    except urllib.error.HTTPError as err:
        status_report["latency_ms"] = int((time.monotonic() - start) * 1000)
        if err.code in (403, 429, 503):
            status_report["status"] = "blocked"
            status_report["note"] = f"HTTP {err.code} (rate-limited or bot-protected)"
        else:
            status_report["status"] = "error"
            status_report["note"] = f"HTTP {err.code}: {err.reason}"
        return [], status_report

    except Exception as err:
        status_report["latency_ms"] = int((time.monotonic() - start) * 1000)
        status_report["status"] = "error"
        status_report["note"] = str(err)[:160]
        return [], status_report
