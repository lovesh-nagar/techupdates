// Optional private-repo feed proxy for Netlify.
// When GITHUB_TOKEN is set in Netlify env vars, fetches live alerts.json & status.json
// securely from your GitHub `data` branch with short CDN caching.

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "public, max-age=60, s-maxage=120",
};

async function fetchGitHubFile(repo, branch, filePath, token) {
  const url = `https://api.github.com/repos/${repo}/contents/${filePath}?ref=${encodeURIComponent(branch)}`;
  const res = await fetch(url, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github.raw+json",
      "User-Agent": "TechUpdatesSentinel-Netlify",
    },
  });
  if (!res.ok) {
    throw new Error(`GitHub returned ${res.status} for ${filePath}`);
  }
  return res.json();
}

export async function handler(event) {
  if (event.httpMethod !== "GET") {
    return { statusCode: 405, headers: JSON_HEADERS, body: JSON.stringify({ error: "Method not allowed" }) };
  }

  const token = (process.env.GITHUB_TOKEN || "").trim();
  const repo = (process.env.GITHUB_REPO || "lovesh-nagar/techupdates").trim();
  const dataBranch = (process.env.GITHUB_DATA_BRANCH || "data").trim();
  const target = (event.queryStringParameters && event.queryStringParameters.file) || "alerts";

  if (!token) {
    return {
      statusCode: 503,
      headers: JSON_HEADERS,
      body: JSON.stringify({ configured: false, error: "GITHUB_TOKEN not configured; use public raw feed or bundled snapshot." }),
    };
  }

  const fileMap = {
    alerts: "alerts.json",
    status: "status.json",
  };
  const filePath = fileMap[target];
  if (!filePath) {
    return { statusCode: 400, headers: JSON_HEADERS, body: JSON.stringify({ error: "Invalid file parameter" }) };
  }

  try {
    const data = await fetchGitHubFile(repo, dataBranch, filePath, token);
    return {
      statusCode: 200,
      headers: JSON_HEADERS,
      body: JSON.stringify(data),
    };
  } catch (err) {
    return {
      statusCode: 502,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: err.message || "Failed to fetch feed" }),
    };
  }
}
