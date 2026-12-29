(() => {
  "use strict";

  const CFG = window.TECHUPDATES_CONFIG || {
    repo: "lovesh-nagar/techupdates",
    codeBranch: "main",
    dataBranch: "data",
    autoRefreshMs: 300000,
  };

  const DEFAULT_SOURCES = [
    { id: "zerodaybrief-latest", name: "ZeroDay Brief", url: "https://zerodaybrief.com/latest.php", category: "vulnerability", requested: true, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
    { id: "attackfeed-cve", name: "AttackFeed CVE Tracker", url: "https://www.attackfeed.com/cve", category: "vulnerability", requested: true, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
    { id: "attackfeed-news", name: "AttackFeed News", url: "https://www.attackfeed.com/category/news", category: "news", requested: true, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
    { id: "cisa-advisories", name: "CISA Cybersecurity Advisories", url: "https://www.cisa.gov/news-events/cybersecurity-advisories", category: "vulnerability", requested: true, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
    { id: "cisa-kev", name: "CISA KEV (Actively Exploited)", url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", category: "vulnerability", requested: false, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
    { id: "nvd-recent", name: "NVD Recent CVEs", url: "https://services.nvd.nist.gov/rest/json/cves/2.0", category: "vulnerability", requested: false, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
    { id: "thehackernews", name: "The Hacker News", url: "https://feeds.feedburner.com/TheHackersNews", category: "news", requested: false, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
    { id: "bleepingcomputer", name: "BleepingComputer", url: "https://www.bleepingcomputer.com/feed/", category: "news", requested: false, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
    { id: "securityweek", name: "SecurityWeek", url: "https://feeds.feedburner.com/securityweek", category: "news", requested: false, status: "idle", items_fetched: 0, note: "Waiting for first scan" },
  ];

  const EMAIL_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
  const STORAGE_KEY_RECIPIENTS = "techupdates_recipients_v1";
  const STORAGE_KEY_THEME = "techupdates_theme";

  const state = {
    alerts: [],
    status: { sources: [] },
    isSampleMode: false,
    filters: {
      search: "",
      category: "all",
      severity: "all",
      source: "all",
      sort: "newest",
      cveSearch: "",
    },
    recipientsConfig: loadLocalRecipients(),
    liveAdminAvailable: false,
    adminPassword: "",
  };

  function loadLocalRecipients() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY_RECIPIENTS);
      if (saved) return JSON.parse(saved);
    } catch {
      // ignore storage errors
    }
    return {
      organization: "Your Company Security Team",
      reply_to: "",
      updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      recipients: [
        {
          email: "lovesh@yourcompany.com",
          name: "Lovesh Nagar",
          role: "Security Lead",
          active: true,
          categories: ["vulnerability", "news"],
          min_severity: "HIGH",
          keywords: [],
          notes: "Edit with your actual office email.",
        },
      ],
    };
  }

  function persistLocalRecipients() {
    state.recipientsConfig.updated_at = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    try {
      localStorage.setItem(STORAGE_KEY_RECIPIENTS, JSON.stringify(state.recipientsConfig));
    } catch {
      // ignore storage errors
    }
  }

  // ---- Safe DOM helpers ----
  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeUrl(url) {
    const raw = String(url || "").trim();
    try {
      const u = new URL(raw, window.location.origin);
      if (u.protocol === "http:" || u.protocol === "https:") return u.href;
    } catch {
      // fall through
    }
    return "#";
  }

  function formatRelativeTime(iso) {
    if (!iso) return "—";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    const diffSec = Math.floor((Date.now() - dt.getTime()) / 1000);
    if (diffSec < 60) return "just now";
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    return `${Math.floor(diffSec / 86400)}d ago`;
  }

  function showToast(msg, isError = false) {
    const container = document.getElementById("toastContainer");
    const el = document.createElement("div");
    el.className = `toast${isError ? " error" : ""}`;
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  // ---- Theme ----
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    const sun = document.getElementById("themeIconSun");
    const moon = document.getElementById("themeIconMoon");
    if (theme === "light") {
      sun.classList.add("hidden");
      moon.classList.remove("hidden");
    } else {
      sun.classList.remove("hidden");
      moon.classList.add("hidden");
    }
    try {
      localStorage.setItem(STORAGE_KEY_THEME, theme);
    } catch {
      // ignore
    }
  }

  // ---- Data Loading ----
  async function fetchJsonQuiet(url) {
    const res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  async function loadFeed(showFeedback = false) {
    const statusText = document.getElementById("liveStatusText");
    const statusDot = document.getElementById("liveStatusDot");

    const rawAlertsUrl = `https://raw.githubusercontent.com/${CFG.repo}/${CFG.dataBranch}/alerts.json?t=${Date.now()}`;
    const rawStatusUrl = `https://raw.githubusercontent.com/${CFG.repo}/${CFG.dataBranch}/status.json?t=${Date.now()}`;

    const attempts = [
      () => Promise.all([fetchJsonQuiet(`/api/feed?file=alerts`), fetchJsonQuiet(`/api/feed?file=status`)]),
      () => Promise.all([fetchJsonQuiet(rawAlertsUrl), fetchJsonQuiet(rawStatusUrl)]),
      () => Promise.all([fetchJsonQuiet(`./data/alerts.json?t=${Date.now()}`), fetchJsonQuiet(`./data/status.json?t=${Date.now()}`)]),
    ];

    let loaded = null;
    for (const attempt of attempts) {
      try {
        loaded = await attempt();
        break;
      } catch {
        // try next source
      }
    }

    if (loaded) {
      const [alertsData, statusData] = loaded;
      state.isSampleMode = false;
      state.alerts = Array.isArray(alertsData.items) ? alertsData.items : [];
      state.status = statusData || { sources: [] };
      document.getElementById("sampleBanner").classList.add("hidden");

      if (state.alerts.length === 0 && !statusData.last_scan_at) {
        statusDot.className = "pulse-dot idle";
        statusText.textContent = "Awaiting first scan";
        document.getElementById("uninitializedBanner").classList.remove("hidden");
      } else {
        statusDot.className = "pulse-dot ok";
        statusText.textContent = `Updated ${formatRelativeTime(statusData.last_scan_at || alertsData.generated_at)}`;
        document.getElementById("uninitializedBanner").classList.add("hidden");
      }
      if (showFeedback) showToast("Feed refreshed");
    } else {
      statusDot.className = "pulse-dot idle";
      statusText.textContent = "Feed unavailable";
      if (showFeedback) showToast("Could not reach live feed yet", true);
    }

    renderAll();
  }

  function enterSampleMode() {
    const sample = window.TECHUPDATES_SAMPLE_DATA;
    if (!sample) return;
    state.isSampleMode = true;
    state.alerts = sample.alerts.items;
    state.status = sample.status;
    document.getElementById("uninitializedBanner").classList.add("hidden");
    document.getElementById("sampleBanner").classList.remove("hidden");
    document.getElementById("liveStatusDot").className = "pulse-dot sample";
    document.getElementById("liveStatusText").textContent = "Sample Preview";
    renderAll();
    showToast("Viewing sample layout preview (not live data)");
  }

  // ---- Filtering & Sorting ----
  function getFilteredAlerts() {
    const { search, category, severity, source, sort } = state.filters;
    const q = search.trim().toLowerCase();

    const filtered = state.alerts.filter((item) => {
      if (category === "vulnerability" && item.category !== "vulnerability") return false;
      if (category === "news" && item.category !== "news") return false;
      if (category === "kev" && !item.is_kev) return false;
      if (category === "zeroday" && !item.is_zero_day) return false;
      if (severity !== "all" && String(item.severity || "").toUpperCase() !== severity) return false;
      if (source !== "all") {
        const srcIds = (item.sources || []).map((s) => s.id);
        if (item.source_id !== source && !srcIds.includes(source)) return false;
      }
      if (q) {
        const hay = [
          item.title,
          item.summary,
          item.source_name,
          ...(item.cves || []),
          ...(item.vendors || []),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      if (sort === "severity") {
        const diff = (b.severity_weight || 0) - (a.severity_weight || 0);
        if (diff !== 0) return diff;
        if (Boolean(b.is_kev) !== Boolean(a.is_kev)) return b.is_kev ? 1 : -1;
      } else if (sort === "cvss") {
        const diff = (Number(b.cvss) || -1) - (Number(a.cvss) || -1);
        if (diff !== 0) return diff;
      }
      return String(b.published_at || "").localeCompare(String(a.published_at || ""));
    });

    return filtered;
  }

  // ---- Render KPIs & Distribution ----
  function renderSummary() {
    let crit = 0, high = 0, med = 0, low = 0, vulns = 0, news = 0, kev = 0, zd = 0;
    const cveSet = new Set();

    for (const item of state.alerts) {
      const sev = String(item.severity || "LOW").toUpperCase();
      if (sev === "CRITICAL") crit++;
      else if (sev === "HIGH") high++;
      else if (sev === "MEDIUM") med++;
      else low++;

      if (item.category === "vulnerability") vulns++;
      else news++;
      if (item.is_kev) kev++;
      if (item.is_zero_day) zd++;
      (item.cves || []).forEach((c) => cveSet.add(c));
    }

    document.getElementById("kpiCritical").textContent = crit;
    document.getElementById("kpiKev").textContent = kev;
    document.getElementById("kpiHigh").textContent = high;
    document.getElementById("kpiZeroDay").textContent = zd;
    document.getElementById("kpiVulns").textContent = vulns;
    document.getElementById("kpiCves").textContent = cveSet.size;
    document.getElementById("kpiNews").textContent = news;

    document.getElementById("tabBadgeFeed").textContent = state.alerts.length;
    document.getElementById("tabBadgeCves").textContent = cveSet.size;

    document.getElementById("legCrit").textContent = crit;
    document.getElementById("legHigh").textContent = high;
    document.getElementById("legMed").textContent = med;
    document.getElementById("legLow").textContent = low;

    const total = Math.max(1, state.alerts.length);
    document.getElementById("segCritical").style.width = `${(crit / total) * 100}%`;
    document.getElementById("segHigh").style.width = `${(high / total) * 100}%`;
    document.getElementById("segMedium").style.width = `${(med / total) * 100}%`;
    document.getElementById("segLow").style.width = `${(low / total) * 100}%`;

    const meta = document.getElementById("footerScanMeta");
    if (state.status.last_scan_at && !state.isSampleMode) {
      meta.textContent = `Last scan: ${new Date(state.status.last_scan_at).toLocaleString()} • Email provider: ${state.status.email_provider || "none"}`;
    } else if (state.isSampleMode) {
      meta.textContent = "Sample preview mode active";
    } else {
      meta.textContent = "Auto-refresh every 5 minutes";
    }
  }

  function populateSourceFilter() {
    const select = document.getElementById("sourceFilter");
    const current = select.value;
    const sourcesMap = new Map();
    for (const item of state.alerts) {
      if (item.source_id) sourcesMap.set(item.source_id, item.source_name || item.source_id);
      for (const s of item.sources || []) {
        if (s.id) sourcesMap.set(s.id, s.name || s.id);
      }
    }
    select.innerHTML = `<option value="all">All Sources</option>`;
    for (const [id, name] of sourcesMap.entries()) {
      const opt = document.createElement("option");
      opt.value = id;
      opt.textContent = name;
      select.appendChild(opt);
    }
    if (sourcesMap.has(current)) select.value = current;
  }

  // ---- Render Alerts Feed ----
  function renderAlerts() {
    const list = document.getElementById("alertsList");
    const items = getFilteredAlerts();
    const { search, category, severity, source } = state.filters;
    const hasFilter = search || category !== "all" || severity !== "all" || source !== "all";

    document.getElementById("resultsCount").textContent =
      `Showing ${items.length} of ${state.alerts.length} alert${state.alerts.length === 1 ? "" : "s"}`;
    document.getElementById("clearFiltersBtn").classList.toggle("hidden", !hasFilter);

    if (!items.length) {
      list.innerHTML = `
        <div class="empty-state">
          <h3>${state.alerts.length === 0 ? "No alerts synced yet" : "No alerts match your filters"}</h3>
          <p>${state.alerts.length === 0
            ? "Once GitHub Actions completes its first scan, vulnerabilities and tech updates will appear here automatically."
            : "Try clearing search terms or switching severity/category filters."}</p>
        </div>`;
      return;
    }

    list.innerHTML = items
      .map((item) => {
        const sev = escapeHtml(item.severity || "LOW");
        const badges = [`<span class="badge badge-${sev}">${sev}</span>`];
        if (item.is_kev) badges.push(`<span class="badge badge-kev">ACTIVE KEV</span>`);
        if (item.is_zero_day) badges.push(`<span class="badge badge-zeroday">ZERO-DAY</span>`);
        if (item.cvss != null) badges.push(`<span class="badge badge-cvss">CVSS ${Number(item.cvss).toFixed(1)}</span>`);
        badges.push(
          `<span class="badge badge-cat">${item.category === "vulnerability" ? "Vulnerability" : "Tech News"}</span>`
        );

        const cveChips = (item.cves || [])
          .slice(0, 4)
          .map(
            (c) =>
              `<a class="cve-chip" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}" target="_blank" rel="noopener noreferrer" data-stop-modal="1">${escapeHtml(c)}</a>`
          )
          .join("");
        const vendorChips = (item.vendors || [])
          .slice(0, 4)
          .map((v) => `<span class="vendor-chip">${escapeHtml(v)}</span>`)
          .join("");
        const sourceNames = (item.sources || []).map((s) => s.name).filter(Boolean).join(" • ") || item.source_name || "";

        return `
          <article class="alert-card sev-${sev}" data-alert-id="${escapeHtml(item.id)}" tabindex="0">
            <div class="alert-top">
              <div class="badge-row">${badges.join("")}</div>
              <span class="alert-time" title="${escapeHtml(item.published_at || "")}">${escapeHtml(formatRelativeTime(item.published_at))}</span>
            </div>
            <h3 class="alert-title">${escapeHtml(item.title)}</h3>
            <p class="alert-summary">${escapeHtml(item.summary || "")}</p>
            <div class="alert-bottom">
              <div class="chip-row">${cveChips}${vendorChips}</div>
              <span class="source-tag">${escapeHtml(sourceNames)}</span>
            </div>
          </article>
        `;
      })
      .join("");
  }

  // ---- Render CVE Tracker ----
  function renderCveTable() {
    const tbody = document.getElementById("cveTableBody");
    const q = state.filters.cveSearch.trim().toLowerCase();
    const map = new Map();

    for (const item of state.alerts) {
      for (const cve of item.cves || []) {
        const existing = map.get(cve);
        if (!existing || (item.severity_weight || 0) > (existing.severity_weight || 0) || item.is_kev) {
          const sources = new Set(existing ? existing.sources : []);
          (item.sources || []).forEach((s) => sources.add(s.name));
          if (!sources.size && item.source_name) sources.add(item.source_name);
          map.set(cve, {
            cve,
            severity: item.severity || "MEDIUM",
            severity_weight: item.severity_weight || 2,
            cvss: item.cvss ?? (existing ? existing.cvss : null),
            is_kev: Boolean(item.is_kev || (existing && existing.is_kev)),
            is_zero_day: Boolean(item.is_zero_day || (existing && existing.is_zero_day)),
            summary: item.title,
            url: item.url,
            sources: [...sources],
            vendors: item.vendors || [],
          });
        }
      }
    }

    let rows = [...map.values()];
    if (q) {
      rows = rows.filter((r) =>
        `${r.cve} ${r.summary} ${r.vendors.join(" ")}`.toLowerCase().includes(q)
      );
    }
    rows.sort((a, b) => {
      if (Boolean(b.is_kev) !== Boolean(a.is_kev)) return b.is_kev ? 1 : -1;
      const cvssDiff = (Number(b.cvss) || -1) - (Number(a.cvss) || -1);
      if (cvssDiff !== 0) return cvssDiff;
      return b.cve.localeCompare(a.cve);
    });

    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted" style="text-align:center;padding:30px;">No CVEs tracked yet. Run your first scan or preview sample layout.</td></tr>`;
      return;
    }

    tbody.innerHTML = rows
      .map(
        (r) => `
        <tr>
          <td><a class="cve-chip" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.cve)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.cve)}</a></td>
          <td><span class="badge badge-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span></td>
          <td><code style="font-weight:600;">${r.cvss != null ? Number(r.cvss).toFixed(1) : "N/A"}</code></td>
          <td>${r.is_kev ? '<span class="badge badge-kev">KEV</span>' : r.is_zero_day ? '<span class="badge badge-zeroday">0-DAY</span>' : '<span class="badge badge-cat">Tracked</span>'}</td>
          <td class="table-summary">${escapeHtml(r.summary)}</td>
          <td class="muted">${escapeHtml(r.sources.slice(0, 2).join(", "))}</td>
          <td><a class="link-btn" href="${escapeHtml(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">Advisory &rarr;</a></td>
        </tr>`
      )
      .join("");
  }

  // ---- Render Sources ----
  function renderSources() {
    const grid = document.getElementById("sourcesGrid");
    const dur = document.getElementById("scanDurationChip");
    dur.textContent = state.status.duration_seconds
      ? `Last scan: ${state.status.duration_seconds}s • ${state.status.new_items_found || 0} new`
      : "No scan recorded yet";

    const list =
      Array.isArray(state.status.sources) && state.status.sources.length
        ? state.status.sources
        : DEFAULT_SOURCES;

    grid.innerHTML = list
      .map((s) => {
        const st = String(s.status || "idle").toLowerCase();
        const badgeCls = st === "ok" ? "badge-ok" : st === "degraded" || st === "blocked" ? "badge-warn" : st === "error" ? "badge-err" : "badge-cat";
        const label = st === "ok" ? "Healthy" : st === "idle" ? "Pending" : st.toUpperCase();
        return `
          <div class="source-card ${s.requested ? "requested" : ""}">
            <div class="source-card-top">
              <div>
                <div class="source-name">${escapeHtml(s.name)} ${s.requested ? '<span class="badge badge-cat" style="margin-left:4px;">Core</span>' : ""}</div>
                <a class="source-url" href="${escapeHtml(safeUrl(s.url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.url)}</a>
              </div>
              <span class="badge ${badgeCls}">${escapeHtml(label)}</span>
            </div>
            <div class="muted" style="font-size:12px;">${escapeHtml(s.note || "")}</div>
            <div class="source-stats">
              <span>Items: <strong>${Number(s.items_fetched || 0)}</strong></span>
              <span>Category: <strong>${escapeHtml(s.category || "news")}</strong></span>
              <span>${s.latency_ms ? `${s.latency_ms} ms` : "—"}</span>
            </div>
          </div>`;
      })
      .join("");
  }

  // ---- Detail Modal ----
  function openAlertModal(alertId) {
    const item = state.alerts.find((a) => a.id === alertId);
    if (!item) return;
    const sev = escapeHtml(item.severity || "LOW");
    const badges = [`<span class="badge badge-${sev}">${sev}</span>`];
    if (item.is_kev) badges.push(`<span class="badge badge-kev">Actively Exploited (CISA KEV)</span>`);
    if (item.is_zero_day) badges.push(`<span class="badge badge-zeroday">Zero-Day</span>`);
    if (item.cvss != null) badges.push(`<span class="badge badge-cvss">CVSS ${Number(item.cvss).toFixed(1)}</span>`);
    document.getElementById("modalBadges").innerHTML = badges.join("");

    document.getElementById("modalTitle").textContent = item.title || "Advisory";
    document.getElementById("modalSummary").textContent = item.summary || "No summary available.";

    const actionBox = document.getElementById("modalActionBox");
    if (item.required_action) {
      actionBox.classList.remove("hidden");
      actionBox.innerHTML = `<strong>Required Action${item.due_date ? ` (Due: ${escapeHtml(item.due_date)})` : ""}:</strong> ${escapeHtml(item.required_action)}`;
    } else {
      actionBox.classList.add("hidden");
    }

    const cvesDiv = document.getElementById("modalCves");
    if (item.cves && item.cves.length) {
      cvesDiv.innerHTML =
        `<strong>CVE Identifiers</strong><div class="chip-row">` +
        item.cves
          .map(
            (c) =>
              `<a class="cve-chip" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}" target="_blank" rel="noopener noreferrer">${escapeHtml(c)} ↗</a>`
          )
          .join("") +
        `</div>`;
    } else {
      cvesDiv.innerHTML = "";
    }

    const vendorsDiv = document.getElementById("modalVendors");
    if (item.vendors && item.vendors.length) {
      vendorsDiv.innerHTML =
        `<strong>Detected Vendors / Products</strong><div class="chip-row">` +
        item.vendors.map((v) => `<span class="vendor-chip">${escapeHtml(v)}</span>`).join("") +
        `</div>`;
    } else {
      vendorsDiv.innerHTML = "";
    }

    const sourcesList = item.sources && item.sources.length ? item.sources : [{ name: item.source_name, url: item.url }];
    document.getElementById("modalSources").innerHTML =
      `<strong>Reported By</strong><div class="chip-row">` +
      sourcesList
        .map(
          (s) =>
            `<a class="vendor-chip" style="text-decoration:none;color:var(--accent);" href="${escapeHtml(safeUrl(s.url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.name)} ↗</a>`
        )
        .join("") +
      `</div>`;

    document.getElementById("modalReasons").innerHTML =
      item.severity_reasons && item.severity_reasons.length
        ? `<strong>Severity Classification Factors</strong><div>${escapeHtml(item.severity_reasons.join(" • "))}</div>`
        : "";

    document.getElementById("modalTimestamp").textContent = item.published_at
      ? `Published: ${new Date(item.published_at).toLocaleString()}`
      : "";
    document.getElementById("modalSourceLink").href = safeUrl(item.url);

    document.getElementById("detailModal").classList.remove("hidden");
  }

  function closeModal() {
    document.getElementById("detailModal").classList.add("hidden");
  }

  // ---- Team Emails Manager ----
  function renderRecipients() {
    const cfg = state.recipientsConfig;
    const list = cfg.recipients || [];
    document.getElementById("orgNameInput").value = cfg.organization || "";
    document.getElementById("recipientCount").textContent = list.length;
    document.getElementById("activeRecipientCount").textContent = list.filter((r) => r.active).length;
    document.getElementById("editOnGitHubLink").href = `https://github.com/${CFG.repo}/edit/${CFG.codeBranch}/config/recipients.json`;

    const container = document.getElementById("recipientList");
    if (!list.length) {
      container.innerHTML = `<div class="empty-state"><h3>No team emails added yet</h3><p>Add your company office emails using the form on the left.</p></div>`;
      return;
    }

    container.innerHTML = list
      .map(
        (r, idx) => `
        <div class="recipient-item ${r.active ? "" : "inactive"}">
          <div>
            <div class="rec-email">${escapeHtml(r.email)}</div>
            <div class="rec-meta">
              ${r.name ? `<span>${escapeHtml(r.name)}</span>` : ""}
              ${r.role ? `<span class="vendor-chip">${escapeHtml(r.role)}</span>` : ""}
              <span class="badge badge-${escapeHtml(r.min_severity || "HIGH")}">${escapeHtml(r.min_severity || "HIGH")}+</span>
              <span class="badge badge-cat">${escapeHtml((r.categories || []).join(", "))}</span>
              ${r.keywords && r.keywords.length ? `<span class="muted">Keywords: ${escapeHtml(r.keywords.join(", "))}</span>` : ""}
              ${!r.active ? `<span class="badge badge-warn">Paused</span>` : ""}
            </div>
          </div>
          <div class="rec-actions">
            <button class="btn btn-sm btn-ghost" data-rec-action="toggle" data-idx="${idx}">${r.active ? "Pause" : "Activate"}</button>
            <button class="btn btn-sm btn-ghost" data-rec-action="edit" data-idx="${idx}">Edit</button>
            <button class="btn btn-sm btn-danger" data-rec-action="delete" data-idx="${idx}">Remove</button>
          </div>
        </div>`
      )
      .join("");
  }

  function resetRecipientForm() {
    document.getElementById("editIndex").value = "-1";
    document.getElementById("recipientFormTitle").textContent = "Add Team Member";
    document.getElementById("saveRecipientBtn").textContent = "Add Email";
    document.getElementById("cancelEditBtn").classList.add("hidden");
    document.getElementById("recipientForm").reset();
    document.getElementById("recSeverity").value = "HIGH";
    document.getElementById("recCatVuln").checked = true;
    document.getElementById("recCatNews").checked = true;
  }

  async function probeAdminApi() {
    try {
      const res = await fetch("/api/recipients", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      if (data.configured) {
        state.liveAdminAvailable = true;
        document.getElementById("adminAuthCard").classList.remove("hidden");
        document.getElementById("teamModeBadge").textContent = "Live Netlify Sync Ready";
      }
    } catch {
      // Static mode fallback
    }
  }

  async function unlockAdminSync() {
    const pw = document.getElementById("adminPasswordInput").value.trim();
    if (!pw) {
      showToast("Enter admin password first", true);
      return;
    }
    try {
      const res = await fetch("/api/recipients", {
        headers: { Authorization: `Bearer ${pw}` },
      });
      if (!res.ok) {
        showToast("Invalid admin password", true);
        return;
      }
      const data = await res.json();
      if (data.authenticated && data.config) {
        state.adminPassword = pw;
        state.recipientsConfig = data.config;
        persistLocalRecipients();
        renderRecipients();
        document.getElementById("saveToGitHubBtn").classList.remove("hidden");
        document.getElementById("triggerScanBtn").classList.remove("hidden");
        document.getElementById("triggerTestEmailBtn").classList.remove("hidden");
        document.getElementById("teamModeBadge").textContent = "Live Sync Connected";
        showToast("Loaded live team list from GitHub!");
      }
    } catch {
      showToast("Failed to connect to admin endpoint", true);
    }
  }

  async function saveRecipientsToGitHub() {
    if (!state.adminPassword) {
      showToast("Unlock Live Sync first", true);
      return;
    }
    try {
      const res = await fetch("/api/recipients", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.adminPassword}`,
        },
        body: JSON.stringify(state.recipientsConfig),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Save failed");
      state.recipientsConfig = data.config;
      persistLocalRecipients();
      renderRecipients();
      showToast("Saved team email list directly to GitHub!");
    } catch (err) {
      showToast(err.message || "Failed to save", true);
    }
  }

  async function triggerWorkflow(mode) {
    if (!state.adminPassword) return;
    try {
      const res = await fetch("/api/trigger-scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.adminPassword}`,
        },
        body: JSON.stringify({ mode }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Dispatch failed");
      showToast(mode === "test_email" ? "Test email workflow triggered!" : "Live scan workflow triggered!");
    } catch (err) {
      showToast(err.message || "Trigger failed", true);
    }
  }

  function renderAll() {
    renderSummary();
    populateSourceFilter();
    renderAlerts();
    renderCveTable();
    renderSources();
    renderRecipients();
  }

  // ---- Wire Events ----
  function switchTab(tabName) {
    document.querySelectorAll(".nav-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `panel-${tabName}`));
  }

  function initEvents() {
    // Tabs
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    document.getElementById("goToSetupBtn").addEventListener("click", () => switchTab("setup"));
    document.getElementById("previewSampleBtn").addEventListener("click", enterSampleMode);
    document.getElementById("exitSampleBtn").addEventListener("click", () => loadFeed(false));

    // Topbar
    document.getElementById("refreshBtn").addEventListener("click", () => loadFeed(true));
    document.getElementById("themeToggle").addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(current === "dark" ? "light" : "dark");
    });

    // Filters
    document.getElementById("searchInput").addEventListener("input", (e) => {
      state.filters.search = e.target.value;
      renderAlerts();
    });
    document.getElementById("sourceFilter").addEventListener("change", (e) => {
      state.filters.source = e.target.value;
      renderAlerts();
    });
    document.getElementById("sortSelect").addEventListener("change", (e) => {
      state.filters.sort = e.target.value;
      renderAlerts();
    });
    document.getElementById("cveSearchInput").addEventListener("input", (e) => {
      state.filters.cveSearch = e.target.value;
      renderCveTable();
    });

    document.querySelectorAll("#categoryPills .filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#categoryPills .filter-pill").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.filters.category = btn.dataset.cat;
        renderAlerts();
      });
    });

    document.querySelectorAll("#severityPills .filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#severityPills .filter-pill").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.filters.severity = btn.dataset.sev;
        renderAlerts();
      });
    });

    document.getElementById("clearFiltersBtn").addEventListener("click", () => {
      state.filters = { ...state.filters, search: "", category: "all", severity: "all", source: "all" };
      document.getElementById("searchInput").value = "";
      document.getElementById("sourceFilter").value = "all";
      document.querySelectorAll("#categoryPills .filter-pill").forEach((b) => b.classList.toggle("active", b.dataset.cat === "all"));
      document.querySelectorAll("#severityPills .filter-pill").forEach((b) => b.classList.toggle("active", b.dataset.sev === "all"));
      renderAlerts();
    });

    // Alert card click -> Modal
    document.getElementById("alertsList").addEventListener("click", (e) => {
      if (e.target.closest("[data-stop-modal]")) return;
      const card = e.target.closest(".alert-card");
      if (card) openAlertModal(card.dataset.alertId);
    });
    document.getElementById("alertsList").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        const card = e.target.closest(".alert-card");
        if (card) openAlertModal(card.dataset.alertId);
      }
    });

    // Modal close
    document.getElementById("closeModalBtn").addEventListener("click", closeModal);
    document.getElementById("detailModal").addEventListener("click", (e) => {
      if (e.target.id === "detailModal") closeModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeModal();
    });

    // Recipients form
    document.getElementById("orgNameInput").addEventListener("input", (e) => {
      state.recipientsConfig.organization = e.target.value;
      persistLocalRecipients();
    });

    document.getElementById("recipientForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const email = document.getElementById("recEmail").value.trim().toLowerCase();
      if (!EMAIL_RE.test(email)) {
        showToast("Please enter a valid office email address", true);
        return;
      }
      const categories = [];
      if (document.getElementById("recCatVuln").checked) categories.push("vulnerability");
      if (document.getElementById("recCatNews").checked) categories.push("news");
      if (!categories.length) {
        showToast("Select at least one alert type", true);
        return;
      }
      const keywords = document
        .getElementById("recKeywords")
        .value.split(",")
        .map((k) => k.trim())
        .filter(Boolean);

      const entry = {
        email,
        name: document.getElementById("recName").value.trim(),
        role: document.getElementById("recRole").value.trim(),
        active: true,
        categories,
        min_severity: document.getElementById("recSeverity").value,
        keywords,
        notes: "",
      };

      const editIdx = parseInt(document.getElementById("editIndex").value, 10);
      const list = state.recipientsConfig.recipients;
      if (editIdx >= 0 && list[editIdx]) {
        entry.active = list[editIdx].active;
        list[editIdx] = entry;
        showToast("Updated team member");
      } else {
        if (list.some((r) => r.email.toLowerCase() === email)) {
          showToast("That email is already in your list", true);
          return;
        }
        list.push(entry);
        showToast("Added team member email");
      }

      persistLocalRecipients();
      resetRecipientForm();
      renderRecipients();
    });

    document.getElementById("cancelEditBtn").addEventListener("click", resetRecipientForm);

    document.getElementById("bulkAddBtn").addEventListener("click", () => {
      const raw = document.getElementById("bulkEmailsInput").value;
      const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      let added = 0;
      for (const line of lines) {
        const parts = line.split(",").map((p) => p.trim());
        const email = (parts[0] || "").toLowerCase();
        if (!EMAIL_RE.test(email)) continue;
        if (state.recipientsConfig.recipients.some((r) => r.email.toLowerCase() === email)) continue;
        state.recipientsConfig.recipients.push({
          email,
          name: parts[1] || "",
          role: parts[2] || "",
          active: true,
          categories: ["vulnerability", "news"],
          min_severity: "HIGH",
          keywords: [],
          notes: "",
        });
        added++;
      }
      if (added) {
        persistLocalRecipients();
        renderRecipients();
        document.getElementById("bulkEmailsInput").value = "";
        showToast(`Added ${added} team email(s)`);
      } else {
        showToast("No new valid emails found", true);
      }
    });

    document.getElementById("recipientList").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-rec-action]");
      if (!btn) return;
      const idx = parseInt(btn.dataset.idx, 10);
      const list = state.recipientsConfig.recipients;
      const item = list[idx];
      if (!item) return;
      const action = btn.dataset.recAction;

      if (action === "toggle") {
        item.active = !item.active;
        persistLocalRecipients();
        renderRecipients();
        showToast(`${item.email} ${item.active ? "activated" : "paused"}`);
      } else if (action === "delete") {
        list.splice(idx, 1);
        persistLocalRecipients();
        renderRecipients();
        showToast(`Removed ${item.email}`);
      } else if (action === "edit") {
        document.getElementById("editIndex").value = String(idx);
        document.getElementById("recEmail").value = item.email;
        document.getElementById("recName").value = item.name || "";
        document.getElementById("recRole").value = item.role || "";
        document.getElementById("recSeverity").value = item.min_severity || "HIGH";
        document.getElementById("recCatVuln").checked = (item.categories || []).includes("vulnerability");
        document.getElementById("recCatNews").checked = (item.categories || []).includes("news");
        document.getElementById("recKeywords").value = (item.keywords || []).join(", ");
        document.getElementById("recipientFormTitle").textContent = "Edit Team Member";
        document.getElementById("saveRecipientBtn").textContent = "Save Changes";
        document.getElementById("cancelEditBtn").classList.remove("hidden");
      }
    });

    document.getElementById("copyJsonBtn").addEventListener("click", async () => {
      const jsonText = JSON.stringify(state.recipientsConfig, null, 2) + "\n";
      try {
        await navigator.clipboard.writeText(jsonText);
        showToast("Copied recipients.json to clipboard!");
      } catch {
        showToast("Clipboard blocked — use Download JSON instead", true);
      }
    });

    document.getElementById("downloadJsonBtn").addEventListener("click", () => {
      const jsonText = JSON.stringify(state.recipientsConfig, null, 2) + "\n";
      const blob = new Blob([jsonText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "recipients.json";
      a.click();
      URL.revokeObjectURL(url);
      showToast("Downloaded recipients.json");
    });

    // Admin actions
    document.getElementById("adminUnlockBtn").addEventListener("click", unlockAdminSync);
    document.getElementById("saveToGitHubBtn").addEventListener("click", saveRecipientsToGitHub);
    document.getElementById("triggerScanBtn").addEventListener("click", () => triggerWorkflow("scan"));
    document.getElementById("triggerTestEmailBtn").addEventListener("click", () => triggerWorkflow("test_email"));
  }

  // ---- Init ----
  let savedTheme = "dark";
  try {
    savedTheme = localStorage.getItem(STORAGE_KEY_THEME) || "dark";
  } catch {
    // ignore
  }
  applyTheme(savedTheme);
  initEvents();
  renderAll();
  loadFeed(false);
  probeAdminApi();
  setInterval(() => {
    if (!state.isSampleMode) loadFeed(false);
  }, CFG.autoRefreshMs || 300000);
})();
