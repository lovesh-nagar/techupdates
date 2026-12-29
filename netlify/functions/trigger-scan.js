// Admin-protected endpoint to trigger GitHub Actions workflow_dispatch
// (mode: "scan", "test_email", or "digest").

import crypto from "node:crypto";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
};

const VALID_MODES = new Set(["scan", "test_email", "digest"]);

function safeCompare(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export async function handler(event) {
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, headers: JSON_HEADERS, body: JSON.stringify({ error: "Method not allowed" }) };
  }

  const token = (process.env.GITHUB_TOKEN || "").trim();
  const adminPassword = (process.env.ADMIN_PASSWORD || "").trim();
  const repo = (process.env.GITHUB_REPO || "lovesh-nagar/techupdates").trim();
  const branch = (process.env.GITHUB_BRANCH || "main").trim();

  if (!token || !adminPassword) {
    return { statusCode: 503, headers: JSON_HEADERS, body: JSON.stringify({ error: "Netlify admin env vars not configured" }) };
  }

  const auth = (event.headers && (event.headers.authorization || event.headers.Authorization)) || "";
  const provided = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : (event.headers["x-admin-password"] || "").trim();
  if (!safeCompare(provided, adminPassword)) {
    return { statusCode: 401, headers: JSON_HEADERS, body: JSON.stringify({ error: "Invalid admin password" }) };
  }

  let body = {};
  try {
    body = JSON.parse(event.body || "{}");
  } catch {
    return { statusCode: 400, headers: JSON_HEADERS, body: JSON.stringify({ error: "Invalid JSON" }) };
  }

  const mode = String(body.mode || "scan");
  if (!VALID_MODES.has(mode)) {
    return { statusCode: 400, headers: JSON_HEADERS, body: JSON.stringify({ error: "Invalid mode" }) };
  }

  const url = `https://api.github.com/repos/${repo}/actions/workflows/monitor.yml/dispatches`;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
      "User-Agent": "TechUpdatesSentinel-Netlify",
    },
    body: JSON.stringify({
      ref: branch,
      inputs: {
        mode,
        notify_initial: false,
      },
    }),
  });

  if (res.status === 204 || res.ok) {
    return {
      statusCode: 200,
      headers: JSON_HEADERS,
      body: JSON.stringify({ ok: true, mode, actions_url: `https://github.com/${repo}/actions` }),
    };
  }

  const errText = await res.text();
  return {
    statusCode: res.status,
    headers: JSON_HEADERS,
    body: JSON.stringify({ error: `GitHub dispatch failed: ${errText.slice(0, 200)}` }),
  };
}
