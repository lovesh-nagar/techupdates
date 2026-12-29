"""Main CLI orchestrator for TechUpdates Sentinel."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

# Ensure repo root is on sys.path when invoked as `python scripts/monitor.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scripts.classifier import build_summary, deduplicate_items, enrich_item  # noqa: E402
from scripts.collector import fetch_source, utc_now_iso  # noqa: E402
from scripts.notifier import (  # noqa: E402
    build_email_subject,
    detect_email_provider,
    dispatch_alerts,
    is_valid_email,
    render_alert_email,
    send_email_batch,
    send_webhook_notification,
)


def read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as err:
        print(f"[WARN] Failed to parse {path}: {err}; using default.")
        return default


def write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False, suffix=".tmp"
    ) as tmp:
        json.dump(data, tmp, indent=2, ensure_ascii=False)
        tmp.write("\n")
        tmp_path = Path(tmp.name)
    tmp_path.replace(path)


def identify_new_alerts(
    items: list[dict[str, Any]],
    state: dict[str, Any],
) -> list[dict[str, Any]]:
    """Return items that are brand new OR newly escalated to CISA KEV."""
    seen_ids: dict[str, str] = state.get("seen_ids") or {}
    seen_cves: dict[str, dict[str, Any]] = state.get("seen_cves") or {}
    new_alerts: list[dict[str, Any]] = []

    for item in items:
        item_id = item["id"]
        is_kev = bool(item.get("is_kev"))

        if item_id not in seen_ids:
            # Check if single-CVE item was already reported (avoid duplicate spam from late aggregators)
            single_cve = item["cves"][0] if len(item.get("cves", [])) == 1 else None
            if single_cve and single_cve in seen_cves:
                prev_kev = bool(seen_cves[single_cve].get("is_kev"))
                if is_kev and not prev_kev:
                    new_alerts.append(item)
                continue
            new_alerts.append(item)
        elif is_kev:
            # Existing item newly upgraded to KEV
            for cve in item.get("cves", []):
                if not (seen_cves.get(cve) or {}).get("is_kev"):
                    new_alerts.append(item)
                    break

    return new_alerts


def update_state(
    state: dict[str, Any],
    items: list[dict[str, Any]],
    notified_items: list[dict[str, Any]],
    timestamp: str,
) -> dict[str, Any]:
    """Update persistent dedup state and prune old entries."""
    seen_ids: dict[str, str] = dict(state.get("seen_ids") or {})
    seen_cves: dict[str, dict[str, Any]] = dict(state.get("seen_cves") or {})
    notified_ids: dict[str, str] = dict(state.get("notified_ids") or {})

    for item in items:
        seen_ids.setdefault(item["id"], timestamp)
        for cve in item.get("cves", []):
            prev = seen_cves.get(cve) or {}
            seen_cves[cve] = {
                "first_seen": prev.get("first_seen") or timestamp,
                "is_kev": bool(prev.get("is_kev") or item.get("is_kev")),
            }

    for item in notified_items:
        notified_ids[item["id"]] = timestamp

    # Bound state size cleanly
    if len(seen_ids) > 5000:
        sorted_ids = sorted(seen_ids.items(), key=lambda kv: kv[1], reverse=True)[:5000]
        seen_ids = dict(sorted_ids)
    if len(notified_ids) > 3000:
        sorted_notif = sorted(notified_ids.items(), key=lambda kv: kv[1], reverse=True)[:3000]
        notified_ids = dict(sorted_notif)

    return {
        "initialized": True,
        "scan_count": int(state.get("scan_count", 0)) + 1,
        "last_scan_at": timestamp,
        "seen_ids": seen_ids,
        "seen_cves": seen_cves,
        "notified_ids": notified_ids,
    }


def run_test_email(recipients_cfg: dict[str, Any], dashboard_url: str, site_name: str, dry_run: bool) -> int:
    active_emails = [
        r["email"].strip()
        for r in (recipients_cfg.get("recipients") or [])
        if r.get("active") and is_valid_email(r.get("email", ""))
    ]
    if not active_emails:
        print("[ERROR] No active valid emails found in config/recipients.json. Set active=true on at least one recipient.")
        return 1

    sample = [
        {
            "id": "test-alert",
            "title": "TEST ALERT — TechUpdates Sentinel Email Pipeline Is Live",
            "summary": "Your company's vulnerability & tech update notification system is properly configured. You will automatically receive early-warning alerts whenever new zero-days, CISA KEV items, high/critical CVEs, or tech advisories are published.",
            "url": dashboard_url,
            "source_name": "System Health Check",
            "sources": [{"id": "system", "name": "System Health Check", "url": dashboard_url}],
            "category": "vulnerability",
            "severity": "HIGH",
            "severity_weight": 3,
            "cves": [],
            "cvss": None,
            "is_kev": False,
            "is_zero_day": False,
            "published_at": utc_now_iso(),
        }
    ]
    subject = f"[{site_name}] Test Alert — Office Email Notification Verified"
    html_body, text_body = render_alert_email(
        sample,
        dashboard_url=dashboard_url,
        site_name=site_name,
        heading_note="This is a verification email triggered manually from TechUpdates Sentinel.",
    )
    provider = detect_email_provider()
    if dry_run or provider == "none":
        print(f"[DRY-RUN / {provider}] Would send test email to: {', '.join(active_emails)}")
        return 0 if dry_run else 1

    used = send_email_batch(
        active_emails,
        subject,
        html_body,
        text_body,
        reply_to=(recipients_cfg.get("reply_to") or "").strip(),
        provider=provider,
    )
    print(f"[OK] Test email sent via {used} to {len(active_emails)} recipient(s).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TechUpdates Sentinel monitor")
    parser.add_argument("--config-dir", type=Path, default=ROOT_DIR / "config")
    parser.add_argument("--data-dir", type=Path, default=ROOT_DIR / "data")
    parser.add_argument("--dry-run", action="store_true", help="Do not send real emails or webhooks")
    parser.add_argument("--test-email", action="store_true", help="Send a verification email to active recipients")
    parser.add_argument("--send-digest", action="store_true", help="Send digest of latest stored items")
    parser.add_argument("--preview-email", type=Path, default=None, help="Write rendered HTML email preview to file")
    args = parser.parse_args(argv)

    site_name = os.environ.get("SITE_NAME", "TechUpdates Sentinel").strip() or "TechUpdates Sentinel"
    dashboard_url = os.environ.get("DASHBOARD_URL", "https://techupdates.netlify.app").strip()
    initial_notify = os.environ.get("INITIAL_RUN_NOTIFY", "false").strip().lower() in ("1", "true", "yes")
    max_per_email = int(os.environ.get("ALERT_MAX_PER_EMAIL", "15") or "15")
    digest_max = int(os.environ.get("DIGEST_MAX_ITEMS", "20") or "20")

    sources_cfg = read_json(args.config_dir / "sources.json", {"settings": {}, "sources": []})
    recipients_cfg = read_json(args.config_dir / "recipients.json", {"recipients": []})

    if args.test_email:
        return run_test_email(recipients_cfg, dashboard_url, site_name, dry_run=args.dry_run)

    alerts_path = args.data_dir / "alerts.json"
    status_path = args.data_dir / "status.json"
    state_path = args.data_dir / "state.json"

    if args.send_digest:
        existing_feed = read_json(alerts_path, {"items": []})
        digest_items = (existing_feed.get("items") or [])[:digest_max]
        if args.preview_email and digest_items:
            html_body, _ = render_alert_email(digest_items, dashboard_url, site_name, "Digest preview")
            args.preview_email.write_text(html_body, encoding="utf-8")
            print(f"[OK] Wrote email preview to {args.preview_email}")
        if not digest_items:
            print("[INFO] No items available for digest yet.")
            return 0
        result = dispatch_alerts(
            digest_items,
            recipients_cfg,
            dashboard_url=dashboard_url,
            site_name=site_name,
            is_digest=True,
            dry_run=args.dry_run,
            max_per_email=digest_max,
        )
        print(f"[OK] Digest complete: {result}")
        return 0 if not result["errors"] else 1

    # Normal live scan
    started = time.monotonic()
    scan_time = utc_now_iso()
    settings = sources_cfg.get("settings") or {}
    timeout = int(settings.get("request_timeout_seconds", 20))
    user_agent = settings.get("user_agent") or "TechUpdatesSentinel/1.0"
    max_per_source = int(settings.get("max_items_per_source", 35))
    max_retained = int(settings.get("max_items_retained", 600))
    nvd_lookback = int(settings.get("nvd_lookback_hours", 12))

    raw_items: list[dict[str, Any]] = []
    source_reports: list[dict[str, Any]] = []

    for source in sources_cfg.get("sources") or []:
        if not source.get("enabled", True):
            continue
        fetched, report = fetch_source(
            source,
            timeout=timeout,
            user_agent=user_agent,
            max_items=max_per_source,
            nvd_lookback_hours=nvd_lookback,
        )
        print(
            f"[{report['status'].upper():8s}] {source['name']}: "
            f"{report['items_fetched']} items ({report['latency_ms']}ms) — {report['note']}"
        )
        source_reports.append(report)
        raw_items.extend(fetched)

    enriched = [enrich_item(r) for r in raw_items if r.get("title") and r.get("url")]
    existing_feed = read_json(alerts_path, {"items": []})
    state = read_json(state_path, {"initialized": False, "scan_count": 0, "seen_ids": {}, "seen_cves": {}})

    was_initialized = bool(state.get("initialized", False))
    combined = deduplicate_items([*enriched, *(existing_feed.get("items") or [])])[:max_retained]
    new_alerts = identify_new_alerts(deduplicate_items(enriched), state)

    notified_items: list[dict[str, Any]] = []
    notify_result: dict[str, Any] = {
        "provider": detect_email_provider(),
        "batches_sent": 0,
        "recipients_notified": 0,
        "errors": [],
    }

    if new_alerts and (was_initialized or initial_notify):
        notify_result = dispatch_alerts(
            new_alerts,
            recipients_cfg,
            dashboard_url=dashboard_url,
            site_name=site_name,
            is_digest=False,
            dry_run=args.dry_run,
            max_per_email=max_per_email,
        )
        notified_items = new_alerts
        if not args.dry_run:
            send_webhook_notification(new_alerts, dashboard_url=dashboard_url, site_name=site_name)
    elif not was_initialized:
        print(
            f"[BASELINE] First run indexed {len(combined)} items. "
            "Skipping email blast to avoid inbox spam (future new items will alert immediately)."
        )

    if args.preview_email and (new_alerts or combined):
        preview_items = (new_alerts or combined)[:8]
        html_body, _ = render_alert_email(
            preview_items,
            dashboard_url=dashboard_url,
            site_name=site_name,
            heading_note="Sample rendered alert preview.",
        )
        args.preview_email.write_text(html_body, encoding="utf-8")
        print(f"[OK] Preview saved to {args.preview_email}")

    new_state = update_state(state, enriched, notified_items, scan_time)
    duration = round(time.monotonic() - started, 2)

    feed_payload = {
        "generated_at": scan_time,
        "scan_count": new_state["scan_count"],
        "summary": build_summary(combined),
        "items": combined,
    }
    status_payload = {
        "last_scan_at": scan_time,
        "duration_seconds": duration,
        "mode": "baseline" if not was_initialized else "live",
        "new_items_found": len(new_alerts),
        "notifications_sent": notify_result["recipients_notified"],
        "batches_sent": notify_result["batches_sent"],
        "email_provider": notify_result["provider"],
        "email_errors": notify_result["errors"],
        "sources": source_reports,
    }

    write_json_atomic(alerts_path, feed_payload)
    write_json_atomic(status_path, status_payload)
    write_json_atomic(state_path, new_state)

    print(
        f"[DONE] Total retained={len(combined)}, new={len(new_alerts)}, "
        f"notified={notify_result['recipients_notified']}, duration={duration}s"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
