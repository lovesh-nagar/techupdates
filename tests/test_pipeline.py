"""Unit & integration tests for TechUpdates Sentinel pipeline."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.classifier import (  # noqa: E402
    build_summary,
    canonicalize_url,
    deduplicate_items,
    enrich_item,
    extract_cves,
    extract_cvss,
    extract_vendors,
)
from scripts.collector import (  # noqa: E402
    discover_feed_urls,
    parse_cisa_kev,
    parse_html_items,
    parse_nvd_response,
    parse_rss_or_atom,
)
from scripts.monitor import identify_new_alerts, update_state  # noqa: E402
from scripts.notifier import (  # noqa: E402
    build_email_subject,
    is_valid_email,
    recipient_matches_item,
    render_alert_email,
)


class ClassifierTests(unittest.TestCase):
    def test_canonicalize_url_strips_tracking(self) -> None:
        raw = "https://Example.COM/advisory/123/?utm_source=rss&id=9&fbclid=abc#section"
        self.assertEqual(canonicalize_url(raw), "https://example.com/advisory/123?id=9")
        self.assertEqual(canonicalize_url("javascript:alert(1)"), "")

    def test_extract_cves_cvss_and_vendors(self) -> None:
        text = "Critical Fortinet FortiGate flaw cve-2026-12345 and CVE-2026-00010 (CVSS 3.1 Base Score: 9.8) impacts Linux."
        self.assertEqual(extract_cves(text), ["CVE-2026-00010", "CVE-2026-12345"])
        self.assertEqual(extract_cvss(text), 9.8)
        vendors = extract_vendors(text)
        self.assertIn("Fortinet", vendors)
        self.assertIn("Linux", vendors)

    def test_severity_and_kev_promotion(self) -> None:
        item = enrich_item(
            {
                "title": "New flaw in VPN appliance",
                "summary": "Unauthenticated RCE exploited in the wild",
                "url": "https://zerodaybrief.com/vuln/99",
                "source_id": "zerodaybrief-latest",
                "source_name": "ZeroDay Brief",
                "category": "news",
            }
        )
        self.assertEqual(item["severity"], "CRITICAL")
        self.assertEqual(item["category"], "vulnerability")

    def test_deduplication_merges_sources_and_upgrades_kev(self) -> None:
        a = enrich_item(
            {
                "title": "CVE-2026-55555 Apache Tomcat issue",
                "summary": "Short summary.",
                "url": "https://www.attackfeed.com/cve/55555",
                "source_id": "attackfeed-cve",
                "source_name": "AttackFeed CVE Tracker",
                "category": "vulnerability",
                "cvss": 7.5,
            }
        )
        b = enrich_item(
            {
                "title": "CVE-2026-55555: Apache Tomcat — Remote Code Execution",
                "summary": "Detailed CISA KEV advisory warning of active exploitation against Tomcat servers worldwide.",
                "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-55555",
                "source_id": "cisa-kev",
                "source_name": "CISA KEV",
                "category": "vulnerability",
                "is_kev": True,
                "cvss": 9.8,
                "required_action": "Patch immediately.",
            }
        )
        deduped = deduplicate_items([a, b])
        self.assertEqual(len(deduped), 1)
        merged = deduped[0]
        self.assertTrue(merged["is_kev"])
        self.assertEqual(merged["severity"], "CRITICAL")
        self.assertEqual(merged["cvss"], 9.8)
        self.assertEqual(len(merged["sources"]), 2)
        self.assertEqual(merged["required_action"], "Patch immediately.")

        summary = build_summary(deduped)
        self.assertEqual(summary["kev_count"], 1)
        self.assertEqual(summary["cve_count"], 1)


class CollectorTests(unittest.TestCase):
    def test_parse_rss_2_0(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel>
          <item>
            <title>CISA Releases Advisory for CVE-2026-10001</title>
            <link>https://www.cisa.gov/news-events/alerts/2026/12/29/test</link>
            <description><![CDATA[<p>Apply patches &amp; monitor logs.</p>]]></description>
            <pubDate>Tue, 29 Dec 2026 08:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
        items = parse_rss_or_atom(xml, {"id": "cisa-advisories", "name": "CISA", "url": "https://www.cisa.gov/all.xml", "category": "vulnerability"})
        self.assertEqual(len(items), 1)
        self.assertIn("Apply patches & monitor logs.", items[0]["summary"])
        self.assertEqual(items[0]["published_at"], "2026-12-29T08:00:00Z")

    def test_parse_atom(self) -> None:
        atom = """<?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <title>Zero-day spotted in browser engine</title>
            <link rel="alternate" href="/post/browser-0day"/>
            <summary>Active exploitation reported.</summary>
            <updated>2026-12-29T09:15:00Z</updated>
          </entry>
        </feed>"""
        items = parse_rss_or_atom(atom, {"id": "zdb", "name": "ZeroDay Brief", "url": "https://zerodaybrief.com/feed.xml", "category": "vulnerability"})
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["url"], "https://zerodaybrief.com/post/browser-0day")

    def test_discover_rss_and_parse_html(self) -> None:
        html_doc = """
        <html>
          <head>
            <link rel="alternate" type="application/rss+xml" href="/rss.xml" />
          </head>
          <body>
            <nav><a href="/login">Login</a><a href="/privacy">Privacy Policy</a></nav>
            <article class="vuln-card">
              <a href="/detail/cve-2026-77777">CVE-2026-77777 Critical Auth Bypass in Gateway</a>
              <p>CVSS 9.6 — Published 2026-12-29. Patch available.</p>
            </article>
            <article class="vuln-card">
              <a href="/news/api-auth-flaw-disclosed">New API Authorization Flaw Disclosed in Cloud Gateway</a>
              <p>Published 2026-12-29. Update to latest version.</p>
            </article>
            <footer><a href="/contact">Contact Us</a></footer>
          </body>
        </html>
        """
        feeds = discover_feed_urls(html_doc, "https://zerodaybrief.com/latest.php")
        self.assertEqual(feeds, ["https://zerodaybrief.com/rss.xml"])
        items = parse_html_items(html_doc, {"id": "zerodaybrief-latest", "name": "ZeroDay Brief", "url": "https://zerodaybrief.com/latest.php", "category": "vulnerability"})
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["cves"], ["CVE-2026-77777"])
        self.assertEqual(items[0]["cvss"], 9.6)
        self.assertIn("/news/api-auth-flaw-disclosed", items[1]["url"])

    def test_parse_cisa_kev(self) -> None:
        payload = json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-88888",
                        "vendorProject": "Cisco",
                        "product": "IOS XE",
                        "vulnerabilityName": "Privilege Escalation Vulnerability",
                        "shortDescription": "Allows local escalation.",
                        "requiredAction": "Apply mitigations per vendor instructions.",
                        "dateAdded": "2026-12-28",
                        "dueDate": "2027-01-18",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ]
            }
        )
        items = parse_cisa_kev(payload, {"id": "cisa-kev", "name": "CISA KEV", "url": "https://www.cisa.gov/"})
        self.assertEqual(len(items), 1)
        self.assertTrue(items[0]["is_kev"])
        self.assertIn("[Known Ransomware Use]", items[0]["summary"])
        self.assertEqual(items[0]["due_date"], "2027-01-18")

    def test_parse_nvd_filters_low_cvss(self) -> None:
        payload = json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-11111",
                            "published": "2026-12-29T05:00:00.000",
                            "descriptions": [{"lang": "en", "value": "Low flaw."}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}}]},
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2026-22222",
                            "published": "2026-12-29T06:00:00.000",
                            "descriptions": [{"lang": "en", "value": "Critical RCE in web server."}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                        }
                    },
                ]
            }
        )
        items = parse_nvd_response(payload, {"id": "nvd-recent", "name": "NVD", "url": "https://nvd.nist.gov"}, min_cvss=7.0)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["cves"], ["CVE-2026-22222"])


class NotifierAndStateTests(unittest.TestCase):
    def test_recipient_filtering(self) -> None:
        item = enrich_item(
            {
                "title": "CVE-2026-99999 Critical Nginx RCE",
                "summary": "Remote code execution on Linux Nginx workers.",
                "url": "https://zerodaybrief.com/99999",
                "source_id": "zerodaybrief-latest",
                "source_name": "ZeroDay Brief",
                "category": "vulnerability",
                "cvss": 9.8,
            }
        )
        self.assertTrue(is_valid_email("alice@company.com"))
        self.assertFalse(is_valid_email("bad-email"))

        rec_match = {"email": "ops@company.com", "active": True, "categories": ["vulnerability"], "min_severity": "HIGH", "keywords": ["nginx"]}
        rec_wrong_kw = {"email": "wp@company.com", "active": True, "categories": ["vulnerability"], "min_severity": "HIGH", "keywords": ["wordpress"]}
        rec_paused = {"email": "old@company.com", "active": False, "categories": ["vulnerability"], "min_severity": "LOW", "keywords": []}

        self.assertTrue(recipient_matches_item(rec_match, item))
        self.assertFalse(recipient_matches_item(rec_wrong_kw, item))
        self.assertFalse(recipient_matches_item(rec_paused, item))

    def test_email_rendering_escapes_html(self) -> None:
        item = enrich_item(
            {
                "title": "Test <script>alert(1)</script> CVE-2026-44444",
                "summary": "Summary with <b>tags</b>.",
                "url": "https://www.cisa.gov/test",
                "source_id": "cisa-kev",
                "source_name": "CISA KEV",
                "category": "vulnerability",
                "is_kev": True,
                "cvss": 9.9,
            }
        )
        subject = build_email_subject([item], "TechUpdates Sentinel")
        self.assertIn("[CRITICAL][KEV]", subject)
        html_body, plain = render_alert_email([item], "https://techupdates.netlify.app", "TechUpdates Sentinel")
        self.assertNotIn("<script>alert(1)</script>", html_body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_body)
        self.assertIn("CVE-2026-44444", plain)

    def test_state_and_kev_escalation_realert(self) -> None:
        base_item = enrich_item(
            {
                "title": "CVE-2026-30001 Advisory",
                "summary": "Initial report.",
                "url": "https://example.com/30001",
                "source_id": "attackfeed-cve",
                "source_name": "AttackFeed CVE",
                "category": "vulnerability",
                "cvss": 7.4,
            }
        )
        state = update_state({"initialized": False, "scan_count": 0}, [base_item], [], "2026-12-29T08:00:00Z")
        self.assertEqual(identify_new_alerts([base_item], state), [])

        escalated = dict(base_item, id="new-kev-id", is_kev=True, severity="CRITICAL", severity_weight=4)
        new_alerts = identify_new_alerts([escalated], state)
        self.assertEqual(len(new_alerts), 1)

    def test_repo_json_files_are_valid(self) -> None:
        for rel in (
            "config/sources.json",
            "config/recipients.json",
            "data/alerts.json",
            "data/status.json",
            "data/state.json",
            "public/data/alerts.json",
            "public/data/status.json",
            "package.json",
        ):
            data = json.loads((ROOT / rel).read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict)


if __name__ == "__main__":
    unittest.main()
