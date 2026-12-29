// Admin-protected endpoint to read/update config/recipients.json in GitHub.
// Requires Netlify env vars: ADMIN_PASSWORD and GITHUB_TOKEN (contents:write on repo).

import crypto from "node:crypto";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
};

const EMAIL_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const VALID_SEVERITIES = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
const VALID_CATEGORIES = new Set(["vulnerability", "news"]);

function safeCompare(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length || bufA.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function getProvidedPassword(headers) {
  const auth = headers.authorization || headers.Authorization || "";
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return (headers["x-admin-password"] || headers["X-Admin-Password"] || "").trim();
}

function sanitizeRecipientConfig(input) {
  const rawList = Array.isArray(input.recipients) ? input.recipients : [];
  const seen = new Set();
  const cleaned = [];

  for (const r of rawList) {
    const email = String(r.email || "").trim().toLowerCase();
    if (!EMAIL_RE.test(email) || seen.has(email)) continue;
    seen.add(email);

    const categories = Array.isArray(r.categories)
      ? r.categories.map((c) => String(c).toLowerCase()).filter((c) => VALID_CATEGORIES.has(c))
      : ["vulnerability", "news"];
    const minSeverity = String(r.min_severity || "MEDIUM").toUpperCase();
    const keywords = Array.isArray(r.keywords)
      ? r.keywords.map((k) => String(k).trim()).filter(Boolean).slice(0, 20)
      : [];

    cleaned.push({
      email,
      name: String(r.name || "").trim().slice(0, 80),
      role: String(r.role || "").trim().slice(0, 50),
      active: Boolean(r.active),
      categories: categories.length ? [...new Set(categories)] : ["vulnerability"],
      min_severity: VALID_SEVERITIES.has(minSeverity) ? minSeverity : "MEDIUM",
      keywords,
      notes: String(r.notes || "").trim().slice(0, 200),
    });
  }

  const replyTo = String(input.reply_to || "").trim();
  return {
    organization: String(input.organization || "Company Security Team").trim().slice(0, 100),
    reply_to: EMAIL_RE.test(replyTo) ? replyTo : "",
    updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    recipients: cleaned,
  };
}

export async function handler(event) {
  const token = (process.env.GITHUB_TOKEN || "").trim();
  const adminPassword = (process.env.ADMIN_PASSWORD || "").trim();
  const repo = (process.env.GITHUB_REPO || "lovesh-nagar/techupdates").trim();
  const branch = (process.env.GITHUB_BRANCH || "main").trim();
  const filePath = "config/recipients.json";

  if (!token || !adminPassword) {
    return {
      statusCode: 200,
      headers: JSON_HEADERS,
      body: JSON.stringify({
        configured: false,
        mode: "static",
        message: "Set ADMIN_PASSWORD and GITHUB_TOKEN in Netlify env vars to enable direct one-click team saving.",
      }),
    };
  }

  if (event.httpMethod === "GET") {
    const provided = getProvidedPassword(event.headers || {});
    if (!provided) {
      return {
        statusCode: 200,
        headers: JSON_HEADERS,
        body: JSON.stringify({ configured: true, authenticated: false }),
      };
    }
    if (!safeCompare(provided, adminPassword)) {
      return { statusCode: 401, headers: JSON_HEADERS, body: JSON.stringify({ error: "Invalid admin password" }) };
    }

    const url = `https://api.github.com/repos/${repo}/contents/${filePath}?ref=${encodeURIComponent(branch)}`;
    const res = await fetch(url, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "TechUpdatesSentinel-Netlify",
      },
    });
    if (!res.ok) {
      return { statusCode: res.status, headers: JSON_HEADERS, body: JSON.stringify({ error: `GitHub API ${res.status}` }) };
    }
    const meta = await res.json();
    const decoded = Buffer.from(meta.content || "", "base64").toString("utf8");
    return {
      statusCode: 200,
      headers: JSON_HEADERS,
      body: JSON.stringify({
        configured: true,
        authenticated: true,
        sha: meta.sha,
        config: JSON.parse(decoded),
      }),
    };
  }

  if (event.httpMethod === "POST") {
    const provided = getProvidedPassword(event.headers || {});
    if (!safeCompare(provided, adminPassword)) {
      return { statusCode: 401, headers: JSON_HEADERS, body: JSON.stringify({ error: "Invalid admin password" }) };
    }

    let body;
    try {
      body = JSON.parse(event.body || "{}");
    } catch {
      return { statusCode: 400, headers: JSON_HEADERS, body: JSON.stringify({ error: "Invalid JSON body" }) };
    }

    const sanitized = sanitizeRecipientConfig(body);
    const getUrl = `https://api.github.com/repos/${repo}/contents/${filePath}?ref=${encodeURIComponent(branch)}`;
    const currentRes = await fetch(getUrl, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "TechUpdatesSentinel-Netlify",
      },
    });
    const currentSha = currentRes.ok ? (await currentRes.json()).sha : undefined;

    const putUrl = `https://api.github.com/repos/${repo}/contents/${filePath}`;
    const contentBase64 = Buffer.from(JSON.stringify(sanitized, null, 2) + "\n", "utf8").toString("base64");
    const putPayload = {
      message: `chore(recipients): update team email list (${sanitized.recipients.length} entries)`,
      content: contentBase64,
      branch,
      ...(currentSha ? { sha: currentSha } : {}),
    };

    const putRes = await fetch(putUrl, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "TechUpdatesSentinel-Netlify",
      },
      body: JSON.stringify(putPayload),
    });

    if (!putRes.ok) {
      const errText = await putRes.text();
      return {
        statusCode: putRes.status,
        headers: JSON_HEADERS,
        body: JSON.stringify({ error: `Failed to save to GitHub: ${errText.slice(0, 200)}` }),
      };
    }

    const saved = await putRes.json();
    return {
      statusCode: 200,
      headers: JSON_HEADERS,
      body: JSON.stringify({
        ok: true,
        config: sanitized,
        commit_url: saved.commit && saved.commit.html_url,
      }),
    };
  }

  return { statusCode: 405, headers: JSON_HEADERS, body: JSON.stringify({ error: "Method not allowed" }) };
}
