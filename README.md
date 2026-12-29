# TechUpdates Sentinel

Production-grade **Company Vulnerability & Tech Update Alert System** with:
- **Early-warning automated monitoring** every **15 minutes** (GitHub Actions — free, zero server maintenance!)
- **Smart HTML email alerts** to your whole team's office emails (per-person severity, category & keyword filtering)
- **Live Netlify Dashboard** (dark/light SOC UI, CVE Tracker, Sources Health monitor, and built-in Team Email Manager)
- **Zero-dependency stack** (Python 3 stdlib collector + static HTML/CSS/JS frontend + optional Netlify Functions)

---

## Monitored Sources

Your 4 core sources + official high-signal feeds for zero blind spots:

| Source | Type | Focus |
| :--- | :--- | :--- |
| [ZeroDay Brief](https://zerodaybrief.com/latest.php) | Auto RSS discovery / HTML | Zero-days & early warnings |
| [AttackFeed CVE Tracker](https://www.attackfeed.com/cve) | Auto RSS discovery / HTML | Real-time CVEs + CVSS |
| [AttackFeed News](https://www.attackfeed.com/category/news) | Auto RSS discovery / HTML | Hourly cybersecurity news |
| [CISA Advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | Official XML RSS + HTML fallback | Gov security advisories |
| [CISA KEV Catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | Official JSON feed | **Actively exploited CVEs** |
| [NIST NVD API 2.0](https://services.nvd.nist.gov/rest/json/cves/2.0) | Official JSON API | Newly published High/Critical CVEs |
| The Hacker News, BleepingComputer, SecurityWeek | Official RSS feeds | Breaking exploit & patch coverage |

> You can enable/disable any source or add new RSS/HTML sources inside [`config/sources.json`](config/sources.json).

---

## Project Architecture

```text
GitHub Actions (every 15 min)
   └─► scripts/monitor.py (zero-dependency Python)
          ├─► Fetches all sources + extracts CVEs / CVSS / vendors
          ├─► Deduplicates cross-source alerts (re-alerts if escalated to CISA KEV!)
          ├─► Sends priority HTML emails (Resend / Brevo / Office 365 / Gmail SMTP)
          ├─► Optional Slack / Discord / Teams webhook
          └─► Pushes live JSON feed to `data` branch (0 extra Netlify build minutes!)

Netlify Dashboard (techupdates.netlify.app or techupdates.yourcompany.com)
   ├─► Loads live alerts.json & status.json (auto-refreshes every 5 min)
   ├─► CVE Tracker, filters, search, source health & detail modal
   └─► Team Emails manager (Zero-Config GitHub export OR Live Netlify Sync!)
```

---

## Step-by-Step Deployment Guide

### 1. Push Code to GitHub
Target repository: `https://github.com/lovesh-nagar/techupdates.git`

```bash
git init
git add .
git commit -m "feat: initial TechUpdates Sentinel production setup"
git branch -M main
git remote add origin https://github.com/lovesh-nagar/techupdates.git
git push -u origin main
```

*(If Git isn't installed on your PC yet, you can also upload all files directly on GitHub via **Add file → Upload files** — just keep folder structure intact including `.github/workflows/monitor.yml`.)*

### 2. Connect Netlify & Create `techupdates` Subdomain
1. Sign in to **Netlify** → **Add new site** → **Import an existing project**.
2. Select **GitHub** → repository `lovesh-nagar/techupdates` → branch `main`.
3. Leave Build command as-is (`netlify.toml` auto-configures `publish = "public"` and `functions = "netlify/functions"`).
4. Go to **Site configuration → Domain management**:
   - Change site name to **`techupdates`** (`https://techupdates.netlify.app`), **OR**
   - Add your custom company subdomain (e.g. `techupdates.yourcompany.com`) and point a `CNAME` record in your DNS to your Netlify site URL.

### 3. Add Your Team's Office Emails
Open `config/recipients.json` (or use the **Team Emails** tab in the dashboard to generate it visually!), add your colleagues, and set `"active": true`:

```json
{
  "organization": "Your Company Security Team",
  "reply_to": "security@yourcompany.com",
  "updated_at": "2026-12-29T00:00:00Z",
  "recipients": [
    {
      "email": "lovesh@yourcompany.com",
      "name": "Lovesh Nagar",
      "role": "Security Lead",
      "active": true,
      "categories": ["vulnerability", "news"],
      "min_severity": "MEDIUM",
      "keywords": []
    },
    {
      "email": "devops@yourcompany.com",
      "name": "DevOps Team",
      "role": "Infrastructure",
      "active": true,
      "categories": ["vulnerability"],
      "min_severity": "HIGH",
      "keywords": ["linux", "nginx", "docker", "aws", "kubernetes"]
    }
  ]
}
```

### 4. Configure Email Notifications (GitHub Secrets)
Go to **GitHub Repo → Settings → Secrets and variables → Actions → New repository secret** and add **ANY ONE** provider:

#### Option A — Resend (Recommended: 3,000 free emails/month, clean branding)
- `RESEND_API_KEY`: your API key from resend.com
- `EMAIL_FROM`: `TechUpdates Sentinel <alerts@yourdomain.com>`

#### Option B — Brevo (300 free emails/day ≈ 9,000/month)
- `BREVO_API_KEY`: your API key from brevo.com
- `EMAIL_FROM`: `TechUpdates Sentinel <alerts@yourdomain.com>`

#### Option C — SMTP (Office 365 / Google Workspace / Gmail App Password / Zoho)
- `SMTP_HOST`: e.g. `smtp.gmail.com` or `smtp.office365.com`
- `SMTP_PORT`: `587` (or `465` with `SMTP_USE_SSL=true`)
- `SMTP_USER`: `alerts@yourcompany.com`
- `SMTP_PASS`: App password (never use your main login password!)
- `SMTP_FROM`: `TechUpdates Sentinel <alerts@yourcompany.com>`

*(Optional)*
- `DASHBOARD_URL` (Repository Variable): your custom URL, e.g. `https://techupdates.yourcompany.com`
- `NVD_API_KEY` (Secret): free API key from NIST for higher NVD rate limits
- `WEBHOOK_URL` (Secret): Slack or Discord incoming webhook URL for instant High/Critical pings

### 5. First Run & Inbox Verification
1. Open **GitHub → Actions → Monitor Vulnerabilities & Tech Updates**.
2. Click **Run workflow** with `mode = scan`.
   - First run creates the `data` branch with baseline items (**no inbox spam blast**!).
3. Click **Run workflow** again with `mode = test_email`.
   - Confirms every active office email receives the HTML alert!
4. From now on, GitHub Actions runs **every 15 minutes** and emails your team the moment a new vulnerability or tech update is detected.

---

## Optional: One-Click Team Editing Inside the Dashboard (Live Netlify Sync)

To edit `config/recipients.json`, trigger scans, or send test emails **directly from the Netlify dashboard UI** (and also to support **private GitHub repos**):

Add these Environment Variables in **Netlify → Site configuration → Environment variables**:

| Variable | Value |
| :--- | :--- |
| `ADMIN_PASSWORD` | A strong password for your admin team |
| `GITHUB_TOKEN` | Fine-grained GitHub PAT scoped to `lovesh-nagar/techupdates` with `Contents: Read & Write` and `Actions: Read & Write` |
| `GITHUB_REPO` | `lovesh-nagar/techupdates` |

---

## Local Development & Tests

```bash
# Run unit tests
python -m unittest discover -s tests -v

# Dry-run scan without sending emails & generate HTML email preview
python scripts/monitor.py --dry-run --preview-email preview-email.html
```

To preview the dashboard locally, serve the `public/` folder with any static HTTP server (e.g. `python -m http.server 8080 --directory public`).
# techupdates
