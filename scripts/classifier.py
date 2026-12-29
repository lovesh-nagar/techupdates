"""Classification, CVE/CVSS extraction, severity scoring, and deduplication."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CVSS_PATTERN = re.compile(
    r"(?:CVSS(?:\s*v?\d(?:\.\d)?)?\s*(?:base\s*)?(?:score)?\s*[:=\-]?\s*|score\s*[:=]\s*)"
    r"(10(?:\.0)?|[0-9](?:\.[0-9])?)\b",
    re.IGNORECASE,
)

CRITICAL_KEYWORDS = (
    "zero-day",
    "zero day",
    "0-day",
    "0day",
    "actively exploited",
    "active exploitation",
    "in the wild",
    "under attack",
    "known exploited",
    "unauthenticated rce",
    "remote code execution",
    "pre-auth",
    "authentication bypass",
    "auth bypass",
    "wormable",
    "critical vulnerability",
    "critical flaw",
    "cvss 9",
    "cvss 10",
    "cisa kev",
    "emergency patch",
    "out-of-band",
    "command injection",
    "arbitrary code execution",
)

HIGH_KEYWORDS = (
    "privilege escalation",
    "sql injection",
    "sqli",
    "deserialization",
    "path traversal",
    "directory traversal",
    "ssrf",
    "buffer overflow",
    "heap overflow",
    "use-after-free",
    "memory corruption",
    "exploit poc",
    "proof of concept",
    "exploit code",
    "ransomware",
    "supply chain",
    "backdoor",
    "high severity",
    "high-severity",
    "data breach",
    "credential theft",
    "sandbox escape",
    "arbitrary file",
    "code execution",
    "rce",
    "exploit available",
    "bypass",
)

MEDIUM_KEYWORDS = (
    "cross-site scripting",
    "xss",
    "csrf",
    "denial of service",
    "dos vulnerability",
    "information disclosure",
    "sensitive data",
    "open redirect",
    "vulnerability",
    "security update",
    "security patch",
    "advisory",
    "flaw",
    "cve-",
    "patch tuesday",
    "bug fix",
    "misconfiguration",
)

VENDOR_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("microsoft", "Microsoft"),
    ("windows", "Windows"),
    ("linux", "Linux"),
    ("ubuntu", "Ubuntu"),
    ("debian", "Debian"),
    ("redhat", "Red Hat"),
    ("red hat", "Red Hat"),
    ("apple", "Apple"),
    ("macos", "macOS"),
    ("ios ", "iOS"),
    ("android", "Android"),
    ("chrome", "Chrome"),
    ("chromium", "Chrome"),
    ("firefox", "Firefox"),
    ("safari", "Safari"),
    ("edge ", "Edge"),
    ("cisco", "Cisco"),
    ("fortinet", "Fortinet"),
    ("fortigate", "Fortinet"),
    ("palo alto", "Palo Alto"),
    ("pan-os", "Palo Alto"),
    ("ivanti", "Ivanti"),
    ("vmware", "VMware"),
    ("esxi", "VMware"),
    ("citrix", "Citrix"),
    ("netscaler", "Citrix"),
    ("apache", "Apache"),
    ("tomcat", "Apache"),
    ("nginx", "Nginx"),
    ("openssl", "OpenSSL"),
    ("openssh", "OpenSSH"),
    ("wordpress", "WordPress"),
    ("drupal", "Drupal"),
    ("joomla", "Joomla"),
    ("atlassian", "Atlassian"),
    ("confluence", "Atlassian"),
    ("jira", "Atlassian"),
    ("gitlab", "GitLab"),
    ("github", "GitHub"),
    ("jenkins", "Jenkins"),
    ("docker", "Docker"),
    ("kubernetes", "Kubernetes"),
    ("oracle", "Oracle"),
    ("sap ", "SAP"),
    ("adobe", "Adobe"),
    ("sonicwall", "SonicWall"),
    ("juniper", "Juniper"),
    ("f5 ", "F5"),
    ("big-ip", "F5"),
    ("php", "PHP"),
    ("python", "Python"),
    ("node.js", "Node.js"),
    ("nodejs", "Node.js"),
    ("react", "React"),
    ("next.js", "Next.js"),
    ("nextjs", "Next.js"),
    ("django", "Django"),
    ("spring", "Spring"),
    ("aws", "AWS"),
    ("azure", "Azure"),
    ("google cloud", "GCP"),
    ("cloudflare", "Cloudflare"),
    ("postgresql", "PostgreSQL"),
    ("mysql", "MySQL"),
    ("redis", "Redis"),
    ("mongodb", "MongoDB"),
    ("exchange", "Exchange"),
    ("sharepoint", "SharePoint"),
    ("teams", "Teams"),
    ("outlook", "Outlook"),
)

TRACKING_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "ref",
    "source",
}


def canonicalize_url(raw_url: str) -> str:
    """Normalize URL and strip common tracking parameters."""
    if not raw_url:
        return ""
    url = raw_url.strip()
    try:
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            return ""
        query_items = [
            (k, v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if k.lower() not in TRACKING_PARAMS
        ]
        netloc = parts.netloc.lower()
        path = parts.path.rstrip("/") or "/"
        return urlunsplit(
            (parts.scheme.lower(), netloc, path, urlencode(query_items), "")
        )
    except ValueError:
        return ""


def make_item_id(url: str, title: str, source_id: str) -> str:
    """Create a deterministic short SHA-256 ID for an item."""
    basis = canonicalize_url(url) or f"{source_id}|{normalize_text(title)}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def normalize_text(text: str) -> str:
    """Lowercase and collapse whitespace/punctuation for dedup matching."""
    cleaned = re.sub(r"[^a-z0-9\s]", " ", (text or "").lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def extract_cves(text: str) -> list[str]:
    """Return sorted unique CVE IDs in uppercase."""
    if not text:
        return []
    found = {m.group(0).upper() for m in CVE_PATTERN.finditer(text)}
    return sorted(found)


def extract_cvss(text: str) -> float | None:
    """Extract highest plausible CVSS score (0.0 - 10.0) mentioned in text."""
    if not text:
        return None
    scores: list[float] = []
    for m in CVSS_PATTERN.finditer(text):
        try:
            score = float(m.group(1))
            if 0.0 <= score <= 10.0:
                scores.append(score)
        except ValueError:
            continue
    return max(scores) if scores else None


def extract_vendors(text: str) -> list[str]:
    """Identify prominent vendors/products mentioned in text."""
    haystack = f" {(text or '').lower()} "
    matched: list[str] = []
    seen: set[str] = set()
    for token, label in VENDOR_KEYWORDS:
        if token in haystack and label not in seen:
            seen.add(label)
            matched.append(label)
        if len(matched) >= 6:
            break
    return matched


def severity_from_cvss(score: float | None) -> str | None:
    """Map numeric CVSS score to standard severity bucket."""
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def score_severity(
    title: str,
    summary: str,
    cves: list[str],
    cvss: float | None,
    is_kev: bool = False,
    explicit_severity: str | None = None,
) -> tuple[str, list[str]]:
    """Compute final severity level and reasons list."""
    reasons: list[str] = []
    combined = f"{title} {summary}".lower()

    best = "LOW"

    def promote(level: str, reason: str) -> None:
        nonlocal best
        if SEVERITY_ORDER[level] > SEVERITY_ORDER[best]:
            best = level
        if reason not in reasons:
            reasons.append(reason)

    if is_kev:
        promote("CRITICAL", "Actively exploited (CISA KEV)")

    if explicit_severity:
        exp = explicit_severity.strip().upper()
        if exp in SEVERITY_ORDER:
            promote(exp, f"Source rating: {exp}")

    cvss_sev = severity_from_cvss(cvss)
    if cvss_sev and cvss is not None:
        promote(cvss_sev, f"CVSS {cvss:.1f}")

    for kw in CRITICAL_KEYWORDS:
        if kw in combined:
            promote("CRITICAL", f"Keyword: {kw}")
            break

    for kw in HIGH_KEYWORDS:
        if kw in combined:
            promote("HIGH", f"Keyword: {kw}")
            break

    if cves:
        promote("MEDIUM", "CVE referenced")

    for kw in MEDIUM_KEYWORDS:
        if kw in combined:
            promote("MEDIUM", f"Keyword: {kw}")
            break

    if not reasons:
        reasons.append("General tech / security update")

    return best, reasons


def infer_category(raw_category: str, cves: list[str], title: str, summary: str, is_kev: bool) -> str:
    """Promote news items that clearly describe CVEs, zero-days, or RCEs into vulnerability category."""
    if is_kev or raw_category == "vulnerability":
        return "vulnerability"
    combined = f"{title} {summary}".lower()
    if cves or any(
        k in combined
        for k in (
            "zero-day",
            "zero day",
            "0-day",
            "0day",
            "actively exploited",
            "active exploitation",
            "exploited in the wild",
            "in the wild",
            "remote code execution",
            "unauthenticated rce",
            "arbitrary code execution",
            "authentication bypass",
            "auth bypass",
            "command injection",
            "sql injection",
            "privilege escalation",
            "security advisory",
            "critical flaw",
            "critical vulnerability",
            "patches vulnerability",
            "high-severity flaw",
            "rce ",
        )
    ):
        return "vulnerability"
    return "news"


def enrich_item(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize and enrich a raw scraped/feed item into our canonical alert schema."""
    title = re.sub(r"\s+", " ", (raw.get("title") or "").strip())
    summary = re.sub(r"\s+", " ", (raw.get("summary") or "").strip())
    if len(summary) > 480:
        summary = summary[:477].rstrip() + "..."
    url = canonicalize_url(raw.get("url") or "")
    source_id = raw.get("source_id") or "unknown"
    source_name = raw.get("source_name") or source_id

    combined_text = f"{title} {summary}"
    explicit_cves = [c.upper() for c in (raw.get("cves") or [])]
    extracted = extract_cves(combined_text)
    cves = sorted(set(explicit_cves) | set(extracted))

    cvss = raw.get("cvss")
    if cvss is None:
        cvss = extract_cvss(combined_text)
    else:
        try:
            cvss = round(float(cvss), 1)
            if not (0.0 <= cvss <= 10.0):
                cvss = None
        except (TypeError, ValueError):
            cvss = None

    is_kev = bool(raw.get("is_kev", False))
    severity, reasons = score_severity(
        title=title,
        summary=summary,
        cves=cves,
        cvss=cvss,
        is_kev=is_kev,
        explicit_severity=raw.get("severity"),
    )

    category = infer_category(raw.get("category") or "news", cves, title, summary, is_kev)
    vendors = list(dict.fromkeys([*(raw.get("vendors") or []), *extract_vendors(combined_text)]))[:6]
    is_zero_day = any(
        tok in combined_text.lower()
        for tok in ("zero-day", "zero day", "0-day", "0day", "unpatched")
    )

    item_id = raw.get("id") or make_item_id(url, title, source_id)
    published_at = raw.get("published_at") or raw.get("fetched_at") or ""

    return {
        "id": item_id,
        "title": title,
        "summary": summary,
        "url": url,
        "source_id": source_id,
        "source_name": source_name,
        "sources": [{"id": source_id, "name": source_name, "url": url}],
        "category": category,
        "severity": severity,
        "severity_weight": SEVERITY_ORDER[severity],
        "severity_reasons": reasons,
        "cves": cves,
        "cvss": cvss,
        "is_kev": is_kev,
        "is_zero_day": is_zero_day,
        "vendors": vendors,
        "due_date": raw.get("due_date") or None,
        "required_action": raw.get("required_action") or None,
        "published_at": published_at,
        "first_seen_at": raw.get("fetched_at") or published_at,
    }


def dedup_fingerprint(item: dict[str, Any]) -> str:
    """Build fuzzy fingerprint to collapse duplicate articles across multiple aggregators."""
    stop_words = {
        "the", "and", "for", "with", "that", "from", "new", "after", "over",
        "into", "about", "amid", "says", "warns", "alert", "update", "news",
        "how", "why", "are", "was", "have", "has", "will", "you", "your",
    }
    tokens = [
        tok for tok in normalize_text(item.get("title", "")).split()
        if len(tok) >= 3 and tok not in stop_words
    ]
    return " ".join(tokens[:10])


def _merge_two(primary: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Merge duplicate items, preserving highest severity, KEV flag, CVSS, and all sources."""
    merged = dict(primary)
    existing_src_keys = {(s["id"], s["url"]) for s in merged.get("sources", [])}
    for src in incoming.get("sources", []):
        key = (src["id"], src["url"])
        if key not in existing_src_keys:
            merged.setdefault("sources", []).append(src)
            existing_src_keys.add(key)

    if incoming.get("severity_weight", 0) > merged.get("severity_weight", 0):
        merged["severity"] = incoming["severity"]
        merged["severity_weight"] = incoming["severity_weight"]
        merged["severity_reasons"] = list(
            dict.fromkeys([*incoming.get("severity_reasons", []), *merged.get("severity_reasons", [])])
        )[:4]

    if incoming.get("is_kev") and not merged.get("is_kev"):
        merged["is_kev"] = True
        merged["due_date"] = incoming.get("due_date") or merged.get("due_date")
        merged["required_action"] = incoming.get("required_action") or merged.get("required_action")

    merged["is_zero_day"] = bool(merged.get("is_zero_day") or incoming.get("is_zero_day"))

    if incoming.get("cvss") is not None:
        if merged.get("cvss") is None or incoming["cvss"] > merged["cvss"]:
            merged["cvss"] = incoming["cvss"]

    merged["cves"] = sorted(set(merged.get("cves", [])) | set(incoming.get("cves", [])))
    merged["vendors"] = list(dict.fromkeys([*merged.get("vendors", []), *incoming.get("vendors", [])]))[:6]

    if merged.get("category") != "vulnerability" and incoming.get("category") == "vulnerability":
        merged["category"] = "vulnerability"

    if len(incoming.get("summary", "")) > len(merged.get("summary", "")) + 30:
        merged["summary"] = incoming["summary"]

    # Prefer earlier first_seen_at
    if incoming.get("first_seen_at") and (
        not merged.get("first_seen_at") or incoming["first_seen_at"] < merged["first_seen_at"]
    ):
        merged["first_seen_at"] = incoming["first_seen_at"]

    return merged


def deduplicate_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate items by ID, single-CVE focus, and normalized title fingerprint."""
    by_id: dict[str, dict[str, Any]] = {}
    by_url: dict[str, str] = {}
    by_fp: dict[str, str] = {}
    by_single_cve: dict[str, str] = {}

    for item in items:
        item_id = item["id"]
        url = item.get("url") or ""
        fp = dedup_fingerprint(item)
        single_cve = item["cves"][0] if len(item.get("cves", [])) == 1 else ""

        match_id = None
        if item_id in by_id:
            match_id = item_id
        elif url and url in by_url:
            match_id = by_url[url]
        elif single_cve and single_cve in by_single_cve:
            match_id = by_single_cve[single_cve]
        elif fp and len(fp.split()) >= 4 and fp in by_fp:
            match_id = by_fp[fp]

        if match_id:
            by_id[match_id] = _merge_two(by_id[match_id], item)
            canonical = by_id[match_id]
        else:
            by_id[item_id] = item
            canonical = item
            match_id = item_id

        if url:
            by_url[url] = match_id
        if fp and len(fp.split()) >= 4:
            by_fp[fp] = match_id
        if len(canonical.get("cves", [])) == 1:
            by_single_cve[canonical["cves"][0]] = match_id

    result = list(by_id.values())
    result.sort(
        key=lambda x: (
            x.get("published_at") or x.get("first_seen_at") or "",
            1 if x.get("is_kev") else 0,
            x.get("severity_weight", 0),
        ),
        reverse=True,
    )
    return result


def build_summary(items: list[dict[str, Any]]) -> dict[str, int]:
    """Compute dashboard KPI counts."""
    unique_cves: set[str] = set()
    summary = {
        "total": len(items),
        "vulnerabilities": 0,
        "news": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "kev_count": 0,
        "zero_day_count": 0,
        "cve_count": 0,
    }
    for item in items:
        if item.get("category") == "vulnerability":
            summary["vulnerabilities"] += 1
        else:
            summary["news"] += 1
        sev = (item.get("severity") or "LOW").lower()
        if sev in ("critical", "high", "medium", "low"):
            summary[sev] += 1
        if item.get("is_kev"):
            summary["kev_count"] += 1
        if item.get("is_zero_day"):
            summary["zero_day_count"] += 1
        for cve in item.get("cves", []):
            unique_cves.add(cve)
    summary["cve_count"] = len(unique_cves)
    return summary
