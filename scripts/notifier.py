"""HTML email renderer & multi-provider sender (Resend, Brevo, SMTP, Webhook)."""

from __future__ import annotations

import html
import json
import os
import re
import smtplib
import ssl
import urllib.error
import urllib.request
from collections import defaultdict
from email.message import EmailMessage
from typing import Any

from scripts.classifier import SEVERITY_ORDER

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

SEVERITY_COLORS: dict[str, tuple[str, str]] = {
    "CRITICAL": ("#DC2626", "#FEF2F2"),
    "HIGH": ("#EA580C", "#FFF7ED"),
    "MEDIUM": ("#D97706", "#FFFBEB"),
    "LOW": ("#2563EB", "#EFF6FF"),
}


def is_valid_email(email: str) -> bool:
    return bool(EMAIL_RE.match((email or "").strip()))


def detect_email_provider() -> str:
    """Detect active email delivery provider from environment variables."""
    if os.environ.get("RESEND_API_KEY", "").strip():
        return "resend"
    if os.environ.get("BREVO_API_KEY", "").strip():
        return "brevo"
    if (
        os.environ.get("SMTP_HOST", "").strip()
        and os.environ.get("SMTP_USER", "").strip()
        and os.environ.get("SMTP_PASS", "").strip()
    ):
        return "smtp"
    return "none"


def _parse_sender(raw_from: str) -> tuple[str, str]:
    """Split 'Display Name <addr@example.com>' into (name, address)."""
    raw = (raw_from or "").strip()
    m = re.match(r"^(.*?)\s*<([^>]+)>$", raw)
    if m:
        return m.group(1).strip().strip('"'), m.group(2).strip()
    return "TechUpdates Sentinel", raw


def _get_sender_header() -> str:
    return (
        os.environ.get("EMAIL_FROM", "").strip()
        or os.environ.get("SMTP_FROM", "").strip()
        or os.environ.get("SMTP_USER", "").strip()
        or "TechUpdates Sentinel <alerts@localhost>"
    )


def recipient_matches_item(recipient: dict[str, Any], item: dict[str, Any]) -> bool:
    """Check whether an alert item passes a team member's filter rules."""
    if not recipient.get("active", False):
        return False
    email = (recipient.get("email") or "").strip()
    if not is_valid_email(email):
        return False

    allowed_cats = [c.lower() for c in (recipient.get("categories") or ["vulnerability", "news"])]
    if item.get("category", "news").lower() not in allowed_cats:
        return False

    min_sev = (recipient.get("min_severity") or "MEDIUM").upper()
    min_weight = SEVERITY_ORDER.get(min_sev, 2)
    if item.get("severity_weight", 1) < min_weight:
        return False

    keywords = [k.strip().lower() for k in (recipient.get("keywords") or []) if k.strip()]
    if keywords:
        blob = " ".join(
            [
                item.get("title", ""),
                item.get("summary", ""),
                " ".join(item.get("cves", [])),
                " ".join(item.get("vendors", [])),
            ]
        ).lower()
        if not any(kw in blob for kw in keywords):
            return False

    return True


def build_email_subject(items: list[dict[str, Any]], site_name: str, is_digest: bool = False) -> str:
    """Generate a high-signal, scannable email subject line."""
    if is_digest:
        return f"[{site_name}] Security & Tech Digest — {len(items)} Latest Updates"
    if not items:
        return f"[{site_name}] Test Alert — Notification Pipeline Active"

    has_kev = any(i.get("is_kev") for i in items)
    top = max(items, key=lambda i: (1 if i.get("is_kev") else 0, i.get("severity_weight", 0)))
    top_sev = top.get("severity", "MEDIUM")
    tag = f"[{top_sev}][KEV]" if has_kev else f"[{top_sev}]"

    if len(items) == 1:
        headline = top.get("title", "New security update")[:92]
        return f"{tag} {headline}"

    crit_count = sum(1 for i in items if i.get("severity") == "CRITICAL")
    vuln_count = sum(1 for i in items if i.get("category") == "vulnerability")
    if crit_count:
        return f"{tag} {crit_count} Critical / {len(items)} New Security Alerts — {top.get('title', '')[:58]}"
    if vuln_count:
        return f"[{site_name}] {vuln_count} Vulnerabilities & {len(items) - vuln_count} Tech Updates"
    return f"[{site_name}] {len(items)} New Tech & Security Updates"


def render_alert_email(
    items: list[dict[str, Any]],
    dashboard_url: str,
    site_name: str = "TechUpdates Sentinel",
    heading_note: str = "",
) -> tuple[str, str]:
    """Render mobile-friendly HTML and plain-text email bodies."""
    sorted_items = sorted(
        items,
        key=lambda x: (1 if x.get("is_kev") else 0, x.get("severity_weight", 0), x.get("published_at") or ""),
        reverse=True,
    )
    crit = sum(1 for i in sorted_items if i.get("severity") == "CRITICAL")
    high = sum(1 for i in sorted_items if i.get("severity") == "HIGH")
    vulns = sum(1 for i in sorted_items if i.get("category") == "vulnerability")
    kev = sum(1 for i in sorted_items if i.get("is_kev"))

    safe_site = html.escape(site_name)
    safe_dash = html.escape(dashboard_url)
    safe_note = html.escape(heading_note) if heading_note else ""

    cards_html: list[str] = []
    plain_lines: list[str] = [
        f"{site_name} — Security & Tech Alert",
        "=" * 50,
    ]
    if heading_note:
        plain_lines.append(heading_note)
        plain_lines.append("")

    for item in sorted_items:
        sev = (item.get("severity") or "LOW").upper()
        fg, bg = SEVERITY_COLORS.get(sev, ("#2563EB", "#EFF6FF"))
        title = html.escape(item.get("title") or "Untitled")
        summary = html.escape(item.get("summary") or "")
        url = html.escape(item.get("url") or dashboard_url)
        src_names = ", ".join(s.get("name", "") for s in item.get("sources", []) if s.get("name")) or item.get("source_name", "")
        safe_sources = html.escape(src_names)
        pub = html.escape((item.get("published_at") or "")[:19].replace("T", " ") + " UTC")

        badges = [
            f'<span style="display:inline-block;background:{fg};color:#ffffff;font-size:10px;font-weight:700;letter-spacing:0.5px;padding:3px 8px;border-radius:4px;margin-right:6px;">{sev}</span>'
        ]
        if item.get("is_kev"):
            badges.append(
                '<span style="display:inline-block;background:#991B1B;color:#FEE2E2;font-size:10px;font-weight:700;padding:3px 8px;border-radius:4px;margin-right:6px;">ACTIVELY EXPLOITED (KEV)</span>'
            )
        if item.get("is_zero_day"):
            badges.append(
                '<span style="display:inline-block;background:#7C2D12;color:#FFEDD5;font-size:10px;font-weight:700;padding:3px 8px;border-radius:4px;margin-right:6px;">ZERO-DAY</span>'
            )
        if item.get("cvss") is not None:
            badges.append(
                f'<span style="display:inline-block;background:#1E293B;color:#F8FAFC;font-size:10px;font-weight:600;padding:3px 8px;border-radius:4px;margin-right:6px;">CVSS {float(item["cvss"]):.1f}</span>'
            )
        cat_label = "VULNERABILITY" if item.get("category") == "vulnerability" else "TECH NEWS"
        badges.append(
            f'<span style="display:inline-block;background:#E2E8F0;color:#334155;font-size:10px;font-weight:600;padding:3px 8px;border-radius:4px;">{cat_label}</span>'
        )

        cve_html = ""
        if item.get("cves"):
            chips = "".join(
                f'<a href="https://nvd.nist.gov/vuln/detail/{html.escape(c)}" style="display:inline-block;background:#F1F5F9;border:1px solid #CBD5E1;color:#0F172A;text-decoration:none;font-family:Consolas,monospace;font-size:11px;font-weight:600;padding:2px 7px;border-radius:4px;margin:4px 6px 0 0;">{html.escape(c)}</a>'
                for c in item["cves"][:6]
            )
            cve_html = f'<div style="margin-top:8px;">{chips}</div>'

        action_html = ""
        if item.get("required_action"):
            action_html = (
                f'<div style="margin-top:10px;padding:8px 10px;background:#FEF2F2;border-left:3px solid #DC2626;color:#7F1D1D;font-size:12px;">'
                f'<strong>Required Action:</strong> {html.escape(item["required_action"])}'
                + (f' (Due: {html.escape(item["due_date"])})' if item.get("due_date") else "")
                + "</div>"
            )

        cards_html.append(
            f"""
            <tr>
              <td style="padding:0 0 14px 0;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#FFFFFF;border:1px solid #E2E8F0;border-left:4px solid {fg};border-radius:8px;overflow:hidden;">
                  <tr>
                    <td style="padding:16px 18px;background:{bg};border-bottom:1px solid #E2E8F0;">
                      <div style="margin-bottom:8px;">{"".join(badges)}</div>
                      <a href="{url}" style="color:#0F172A;text-decoration:none;font-size:16px;font-weight:700;line-height:1.35;">{title}</a>
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:14px 18px;">
                      <p style="margin:0 0 10px 0;color:#334155;font-size:13px;line-height:1.55;">{summary}</p>
                      {cve_html}
                      {action_html}
                      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:12px;">
                        <tr>
                          <td style="font-size:11px;color:#64748B;">Source: <strong>{safe_sources}</strong> &bull; {pub}</td>
                          <td align="right"><a href="{url}" style="font-size:12px;font-weight:600;color:#0F766E;text-decoration:none;">Read Advisory &rarr;</a></td>
                        </tr>
                      </table>
                    </td>
                  </tr>
                </table>
              </td>
            </tr>
            """
        )

        plain_lines.append(f"[{sev}]{' [KEV]' if item.get('is_kev') else ''} {item.get('title')}")
        if item.get("cves"):
            plain_lines.append(f"CVEs: {', '.join(item['cves'])}")
        plain_lines.append(f"Summary: {item.get('summary', '')}")
        plain_lines.append(f"Source: {src_names} | Link: {item.get('url')}")
        plain_lines.append("")

    plain_lines.append(f"Open full live dashboard: {dashboard_url}")

    note_banner = (
        f'<div style="background:#EEF2FF;border:1px solid #C7D2FE;color:#312E81;padding:10px 14px;border-radius:6px;font-size:13px;margin-bottom:16px;">{safe_note}</div>'
        if safe_note
        else ""
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1.0" />
  <title>{safe_site} Alert</title>
</head>
<body style="margin:0;padding:0;background:#F1F5F9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0F172A;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F1F5F9;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:680px;">
          <!-- Header -->
          <tr>
            <td style="background:#0B1220;padding:22px 24px;border-radius:10px 10px 0 0;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0">
                <tr>
                  <td>
                    <div style="color:#2DD4BF;font-size:11px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;">Early Warning Security Feed</div>
                    <div style="color:#FFFFFF;font-size:21px;font-weight:800;margin-top:4px;">{safe_site}</div>
                  </td>
                  <td align="right" valign="middle">
                    <a href="{safe_dash}" style="display:inline-block;background:#0F766E;color:#FFFFFF;text-decoration:none;font-size:12px;font-weight:700;padding:9px 14px;border-radius:6px;">Open Dashboard</a>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- KPI Strip -->
          <tr>
            <td style="background:#111B2E;padding:12px 24px;border-bottom:3px solid #0F766E;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="color:#E2E8F0;font-size:12px;">
                <tr>
                  <td><strong>{len(sorted_items)}</strong> Alerts</td>
                  <td><strong style="color:#F87171;">{crit}</strong> Critical</td>
                  <td><strong style="color:#FB923C;">{high}</strong> High</td>
                  <td><strong style="color:#FDE047;">{kev}</strong> Active KEV</td>
                  <td align="right"><strong>{vulns}</strong> Vulnerabilities</td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- Body -->
          <tr>
            <td style="background:#F8FAFC;padding:20px 20px 8px 20px;border-left:1px solid #E2E8F0;border-right:1px solid #E2E8F0;">
              {note_banner}
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0">
                {"".join(cards_html)}
              </table>
            </td>
          </tr>
          <!-- Footer -->
          <tr>
            <td style="background:#0F172A;color:#94A3B8;font-size:11px;line-height:1.5;padding:16px 24px;border-radius:0 0 10px 10px;text-align:center;">
              Sent automatically by <strong style="color:#E2E8F0;">{safe_site}</strong> to your team's registered office email.<br />
              Manage recipients &amp; severity filters inside <a href="{safe_dash}" style="color:#5EEAD4;text-decoration:none;">{safe_dash}</a> or <code>config/recipients.json</code>.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    return html_body, "\n".join(plain_lines)


def _send_via_resend(to_emails: list[str], subject: str, html_body: str, text_body: str, reply_to: str = "") -> None:
    api_key = os.environ["RESEND_API_KEY"].strip()
    sender = _get_sender_header()
    payload: dict[str, Any] = {
        "from": sender,
        "to": [to_emails[0]],
        "subject": subject,
        "html": html_body,
        "text": text_body,
    }
    if len(to_emails) > 1:
        payload["bcc"] = to_emails[1:]
    if reply_to:
        payload["reply_to"] = reply_to

    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "TechUpdatesSentinel/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        if resp.status >= 300:
            raise RuntimeError(f"Resend API returned HTTP {resp.status}")


def _send_via_brevo(to_emails: list[str], subject: str, html_body: str, text_body: str, reply_to: str = "") -> None:
    api_key = os.environ["BREVO_API_KEY"].strip()
    sender_name, sender_email = _parse_sender(_get_sender_header())
    payload: dict[str, Any] = {
        "sender": {"name": sender_name, "email": sender_email},
        "to": [{"email": to_emails[0]}],
        "subject": subject,
        "htmlContent": html_body,
        "textContent": text_body,
    }
    if len(to_emails) > 1:
        payload["bcc"] = [{"email": addr} for addr in to_emails[1:]]
    if reply_to:
        payload["replyTo"] = {"email": reply_to}

    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "api-key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        if resp.status >= 300:
            raise RuntimeError(f"Brevo API returned HTTP {resp.status}")


def _send_via_smtp(to_emails: list[str], subject: str, html_body: str, text_body: str, reply_to: str = "") -> None:
    host = os.environ["SMTP_HOST"].strip()
    port = int(os.environ.get("SMTP_PORT", "587").strip() or "587")
    user = os.environ["SMTP_USER"].strip()
    password = os.environ["SMTP_PASS"].strip()
    use_ssl = os.environ.get("SMTP_USE_SSL", "").strip().lower() in ("1", "true", "yes") or port == 465

    msg = EmailMessage()
    msg["From"] = _get_sender_header()
    msg["To"] = to_emails[0] if len(to_emails) == 1 else _parse_sender(_get_sender_header())[1]
    if len(to_emails) > 1:
        msg["Bcc"] = ", ".join(to_emails)
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Subject"] = subject
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    context = ssl.create_default_context()
    if use_ssl:
        with smtplib.SMTP_SSL(host, port, context=context, timeout=20) as server:
            server.login(user, password)
            server.send_message(msg, to_addrs=to_emails)
    else:
        with smtplib.SMTP(host, port, timeout=20) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(user, password)
            server.send_message(msg, to_addrs=to_emails)


def send_email_batch(
    to_emails: list[str],
    subject: str,
    html_body: str,
    text_body: str,
    reply_to: str = "",
    provider: str | None = None,
) -> str:
    """Send an email to one or more recipients via configured provider."""
    clean_emails = [e.strip() for e in to_emails if is_valid_email(e)]
    if not clean_emails:
        return "skipped_no_recipients"

    active = provider or detect_email_provider()
    if active == "resend":
        _send_via_resend(clean_emails, subject, html_body, text_body, reply_to=reply_to)
    elif active == "brevo":
        _send_via_brevo(clean_emails, subject, html_body, text_body, reply_to=reply_to)
    elif active == "smtp":
        _send_via_smtp(clean_emails, subject, html_body, text_body, reply_to=reply_to)
    else:
        return "skipped_no_provider"
    return active


def dispatch_alerts(
    items: list[dict[str, Any]],
    recipients_config: dict[str, Any],
    dashboard_url: str,
    site_name: str = "TechUpdates Sentinel",
    is_digest: bool = False,
    dry_run: bool = False,
    max_per_email: int = 15,
) -> dict[str, Any]:
    """Group matching alerts per recipient preference signature and send emails."""
    recipients = recipients_config.get("recipients") or []
    reply_to = (recipients_config.get("reply_to") or "").strip()
    provider = detect_email_provider()

    grouped: dict[tuple[str, ...], list[str]] = defaultdict(list)
    item_lookup = {i["id"]: i for i in items}

    for person in recipients:
        matched_ids = [
            i["id"]
            for i in items
            if recipient_matches_item(person, i)
        ][:max_per_email]
        if matched_ids:
            grouped[tuple(matched_ids)].append(person["email"].strip())

    sent_batches = 0
    recipient_count = 0
    errors: list[str] = []

    for id_tuple, email_list in grouped.items():
        subset = [item_lookup[iid] for iid in id_tuple]
        subject = build_email_subject(subset, site_name=site_name, is_digest=is_digest)
        note = (
            "Latest summary digest of recent vulnerabilities & tech updates."
            if is_digest
            else f"{len(subset)} new security & tech alert(s) matched your notification profile."
        )
        html_body, text_body = render_alert_email(
            subset, dashboard_url=dashboard_url, site_name=site_name, heading_note=note
        )
        if dry_run or provider == "none":
            print(f"[DRY-RUN / {provider}] Would send '{subject}' to {len(email_list)} recipient(s): {', '.join(email_list)}")
            sent_batches += 1
            recipient_count += len(email_list)
            continue

        try:
            # Resend/Brevo free plans stay cleaner in batches of 40
            for idx in range(0, len(email_list), 40):
                chunk = email_list[idx : idx + 40]
                send_email_batch(chunk, subject, html_body, text_body, reply_to=reply_to, provider=provider)
                sent_batches += 1
                recipient_count += len(chunk)
        except Exception as err:
            errors.append(f"{err}")

    return {
        "provider": provider,
        "batches_sent": sent_batches,
        "recipients_notified": recipient_count,
        "errors": errors,
    }


def send_webhook_notification(items: list[dict[str, Any]], dashboard_url: str, site_name: str) -> bool:
    """Optional Slack/Discord/Teams webhook push for high & critical alerts."""
    webhook_url = os.environ.get("WEBHOOK_URL", "").strip()
    if not webhook_url:
        return False
    high_items = [i for i in items if i.get("severity_weight", 0) >= 3 or i.get("is_kev")][:8]
    if not high_items:
        return False

    lines = [f"*{site_name}* — {len(high_items)} High/Critical Alert(s):"]
    for i in high_items:
        tag = f"[{i['severity']}{'/KEV' if i.get('is_kev') else ''}]"
        cves = f" ({', '.join(i['cves'][:3])})" if i.get("cves") else ""
        lines.append(f"• {tag} {i['title']}{cves} — {i['url']}")
    lines.append(f"Dashboard: {dashboard_url}")
    message = "\n".join(lines)

    if "discord.com/api/webhooks" in webhook_url:
        payload: dict[str, Any] = {"content": message[:1950]}
    else:
        payload = {"text": message}

    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 200 <= resp.status < 300
    except Exception as err:
        print(f"[WARN] Webhook delivery failed: {err}")
        return False
