/**
 * Cloudflare Worker: Fly.io Tailscale Exit-Node Control Panel
 * Zero external runtime dependencies.
 *
 * Required environment variables / secrets:
 *   - FLY_APP_NAME       Fly.io app name (plaintext var in wrangler.toml or Cloudflare Dashboard)
 *   - FLY_API_TOKEN      App-scoped Fly deploy token (secret, never exposed to browser)
 *   - ACCESS_PASSPHRASE  Passphrase/PIN required to view status or toggle machines (secret)
 */

const SESSION_COOKIE_NAME = "ts_panel_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24; // 24 hours
const TEXT_ENCODER = new TextEncoder();

// Optional friendly metadata for known Fly.io regions (no hardcoded machine IDs).
const REGION_META = Object.freeze({
  fra: { city: "Frankfurt", country: "DE", seldomUsed: false, note: "" },
  lhr: { city: "London", country: "GB", seldomUsed: false, note: "" },
  iad: {
    city: "Ashburn, US East",
    country: "US",
    seldomUsed: true,
    note: "Seldom used — keep stopped to stay under $5/mo",
  },
});

function getFlyApiBase(env) {
  return `https://api.machines.dev/v1/apps/${encodeURIComponent(env.FLY_APP_NAME)}/machines`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();

    if (pathname === "/favicon.ico") {
      return new Response(null, { status: 204 });
    }

    if (pathname === "/" || pathname === "/index.html") {
      if (method !== "GET" && method !== "HEAD") {
        return methodNotAllowed("GET, HEAD");
      }
      const appName = env.FLY_APP_NAME || "Not configured";
      const authenticated = env.ACCESS_PASSPHRASE
        ? await isAuthenticated(request, env.ACCESS_PASSPHRASE)
        : false;
      const missingConfig =
        !env.FLY_APP_NAME || !env.FLY_API_TOKEN || !env.ACCESS_PASSPHRASE;
      const authFailed =
        !authenticated && url.searchParams.get("auth") === "failed";
      const nonce = generateNonce();
      const html = renderHtml({
        appName,
        authenticated,
        missingConfig,
        authFailed,
        nonce,
      });
      return new Response(method === "HEAD" ? null : html, {
        status: 200,
        headers: htmlHeaders(nonce),
      });
    }

    if (pathname === "/api/login") {
      if (method !== "POST") return methodNotAllowed("POST");
      return handleLogin(request, url, env);
    }

    if (pathname === "/api/logout") {
      if (method !== "POST") return methodNotAllowed("POST");
      if (!isSameOrigin(request, url)) {
        return jsonResponse({ error: "Cross-origin request rejected." }, 403);
      }
      return jsonResponse({ ok: true }, 200, {
        "Set-Cookie": buildClearCookie(url),
      });
    }

    if (pathname === "/api/status") {
      if (method !== "GET") return methodNotAllowed("GET");
      const authError = await requireAuthAndConfig(request, env);
      if (authError) return authError;
      return handleStatus(env);
    }

    const actionMatch = pathname.match(/^\/api\/machines\/([^/]+)\/(start|stop)$/);
    if (actionMatch) {
      if (method !== "POST") return methodNotAllowed("POST");
      if (!isSameOrigin(request, url)) {
        return jsonResponse({ error: "Cross-origin request rejected." }, 403);
      }
      const authError = await requireAuthAndConfig(request, env);
      if (authError) return authError;
      const [, machineId, action] = actionMatch;
      return handleMachineAction(env, machineId, action);
    }

    return jsonResponse({ error: "Not found" }, 404);
  },
};

/* -------------------------------------------------------------------------- */
/* Route Handlers                                                             */
/* -------------------------------------------------------------------------- */

async function handleLogin(request, url, env) {
  if (!isSameOrigin(request, url)) {
    return jsonResponse({ error: "Cross-origin request rejected." }, 403);
  }
  if (!env.ACCESS_PASSPHRASE) {
    return jsonResponse(
      { error: "Server secret ACCESS_PASSPHRASE is not configured." },
      500
    );
  }

  const contentType = request.headers.get("Content-Type") || "";
  const isFormPost =
    contentType.includes("application/x-www-form-urlencoded") ||
    contentType.includes("multipart/form-data");

  let passphrase = "";
  try {
    if (contentType.includes("application/json")) {
      const body = await request.json();
      passphrase = typeof body?.passphrase === "string" ? body.passphrase : "";
    } else if (isFormPost) {
      const form = await request.formData();
      const val = form.get("passphrase");
      passphrase = typeof val === "string" ? val : "";
    } else {
      return jsonResponse({ error: "Unsupported content type." }, 415);
    }
  } catch {
    return jsonResponse({ error: "Invalid request body." }, 400);
  }

  if (!passphrase) {
    if (isFormPost) {
      return redirectResponse("/", { "X-Auth-Error": "empty" });
    }
    return jsonResponse({ error: "Enter the access passphrase." }, 400);
  }

  const valid = await safeStringEqual(passphrase, env.ACCESS_PASSPHRASE);
  if (!valid) {
    if (isFormPost) {
      return redirectResponse("/?auth=failed");
    }
    return jsonResponse({ error: "Incorrect passphrase." }, 401);
  }

  const token = await createSessionToken(env.ACCESS_PASSPHRASE);
  const cookie = buildSessionCookie(token, url);

  if (isFormPost) {
    return redirectResponse("/", { "Set-Cookie": cookie });
  }
  return jsonResponse({ ok: true }, 200, { "Set-Cookie": cookie });
}

async function fetchMachinesList(env) {
  const flyRes = await fetch(getFlyApiBase(env), {
    method: "GET",
    headers: {
      Authorization: `Bearer ${env.FLY_API_TOKEN}`,
      Accept: "application/json",
    },
    signal: AbortSignal.timeout(10000),
  });
  return flyRes;
}

async function handleStatus(env) {
  let flyRes;
  try {
    flyRes = await fetchMachinesList(env);
  } catch (err) {
    return jsonResponse(
      { error: `Could not reach Fly Machines API: ${err.message}` },
      502
    );
  }

  if (!flyRes.ok) {
    const detail = await readFlyError(flyRes);
    return jsonResponse(
      { error: `Fly API returned ${flyRes.status}: ${detail}` },
      flyRes.status === 401 || flyRes.status === 403 ? 502 : flyRes.status
    );
  }

  let rawMachines;
  try {
    rawMachines = await flyRes.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON from Fly Machines API." }, 502);
  }

  const list = Array.isArray(rawMachines) ? rawMachines : [];
  const machines = list
    .filter((live) => live && typeof live.id === "string")
    .map((live) => {
      const region =
        typeof live.region === "string" ? live.region.toLowerCase() : "unknown";
      const meta = REGION_META[region] || {
        city: region.toUpperCase(),
        country: "FLY",
        seldomUsed: false,
        note: "",
      };
      const guest = live?.config?.guest;
      return {
        id: live.id,
        name: typeof live.name === "string" ? live.name : live.id,
        region,
        city: meta.city,
        country: meta.country,
        seldomUsed: meta.seldomUsed,
        note: meta.note,
        state: typeof live.state === "string" ? live.state : "unknown",
        updatedAt: typeof live.updated_at === "string" ? live.updated_at : null,
        spec:
          guest && guest.cpu_kind && guest.memory_mb
            ? `${guest.cpu_kind}${guest.cpus ? `-${guest.cpus}x` : ""} · ${guest.memory_mb}MB`
            : null,
      };
    })
    .sort((a, b) => a.region.localeCompare(b.region));

  return jsonResponse({
    app: env.FLY_APP_NAME,
    checkedAt: new Date().toISOString(),
    machines,
  });
}

async function handleMachineAction(env, machineId, action) {
  if (!/^[a-zA-Z0-9_-]+$/.test(machineId)) {
    return jsonResponse({ error: "Invalid machine ID format." }, 400);
  }

  const endpoint = `${getFlyApiBase(env)}/${encodeURIComponent(machineId)}/${action}`;
  let flyRes;
  try {
    flyRes = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.FLY_API_TOKEN}`,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    return jsonResponse(
      { error: `Could not reach Fly Machines API: ${err.message}` },
      502
    );
  }

  if (!flyRes.ok) {
    const detail = await readFlyError(flyRes);
    return jsonResponse(
      { error: `Failed to ${action} machine ${machineId} (${flyRes.status}): ${detail}` },
      flyRes.status === 401 || flyRes.status === 403 ? 502 : flyRes.status
    );
  }

  return jsonResponse({
    ok: true,
    id: machineId,
    action,
  });
}

async function readFlyError(response) {
  const text = await response.text().catch(() => "");
  if (!text) return response.statusText || "Unknown error";
  try {
    const parsed = JSON.parse(text);
    if (typeof parsed?.error === "string") return parsed.error;
    if (typeof parsed?.message === "string") return parsed.message;
  } catch {
    // Plain text fallback below.
  }
  return text.slice(0, 200);
}

/* -------------------------------------------------------------------------- */
/* Auth & Security Helpers                                                    */
/* -------------------------------------------------------------------------- */

async function requireAuthAndConfig(request, env) {
  if (!env.FLY_APP_NAME) {
    return jsonResponse(
      { error: "Environment variable FLY_APP_NAME is not configured." },
      500
    );
  }
  if (!env.ACCESS_PASSPHRASE) {
    return jsonResponse(
      { error: "Server secret ACCESS_PASSPHRASE is not configured." },
      500
    );
  }
  if (!env.FLY_API_TOKEN) {
    return jsonResponse(
      { error: "Server secret FLY_API_TOKEN is not configured." },
      500
    );
  }
  const authed = await isAuthenticated(request, env.ACCESS_PASSPHRASE);
  if (!authed) {
    return jsonResponse({ error: "Authentication required." }, 401);
  }
  return null;
}

async function isAuthenticated(request, secret) {
  const cookies = parseCookies(request.headers.get("Cookie"));
  const token = cookies.get(SESSION_COOKIE_NAME);
  if (!token) return false;
  return verifySessionToken(token, secret);
}

async function createSessionToken(secret) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const payload = `${exp}.${base64UrlEncode(nonceBytes)}`;
  const sig = await hmacSign(payload, secret);
  return `${payload}.${sig}`;
}

async function verifySessionToken(token, secret) {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts;
  if (!/^\d+$/.test(expStr) || !nonce || !sig) return false;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp <= Math.floor(Date.now() / 1000)) {
    return false;
  }
  const expectedSig = await hmacSign(`${expStr}.${nonce}`, secret);
  return safeStringEqual(sig, expectedSig);
}

async function hmacSign(message, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(`ts-exit-panel-v1:${secret}`),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(message));
  return base64UrlEncode(new Uint8Array(sigBuf));
}

async function safeStringEqual(a, b) {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(a)),
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(b)),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = a.length ^ b.length;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

function isSameOrigin(request, url) {
  const origin = request.headers.get("Origin");
  if (origin && origin !== url.origin) return false;
  const fetchSite = request.headers.get("Sec-Fetch-Site");
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    return false;
  }
  return true;
}

function parseCookies(header) {
  const map = new Map();
  if (!header) return map;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key) map.set(key, val);
  }
  return map;
}

function buildSessionCookie(token, url) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=${token}`,
    "Path=/",
    `Max-Age=${SESSION_TTL_SECONDS}`,
    "HttpOnly",
    "SameSite=Strict",
  ];
  if (url.protocol === "https:") attrs.push("Secure");
  return attrs.join("; ");
}

function buildClearCookie(url) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=`,
    "Path=/",
    "Max-Age=0",
    "HttpOnly",
    "SameSite=Strict",
  ];
  if (url.protocol === "https:") attrs.push("Secure");
  return attrs.join("; ");
}

function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function generateNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/* -------------------------------------------------------------------------- */
/* Response Helpers                                                           */
/* -------------------------------------------------------------------------- */

function securityHeaders() {
  return {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
  };
}

function htmlHeaders(nonce) {
  return {
    ...securityHeaders(),
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "connect-src 'self'",
      "img-src 'self' data:",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join("; "),
  };
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...securityHeaders(),
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function redirectResponse(location, extraHeaders = {}) {
  return new Response(null, {
    status: 303,
    headers: {
      ...securityHeaders(),
      Location: location,
      ...extraHeaders,
    },
  });
}

function methodNotAllowed(allow) {
  return jsonResponse({ error: "Method not allowed." }, 405, { Allow: allow });
}

/* -------------------------------------------------------------------------- */
/* Embedded UI                                                                */
/* -------------------------------------------------------------------------- */

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderHtml({ appName, authenticated, missingConfig, authFailed, nonce }) {
  const safeAppName = escapeHtml(appName);
  const loginHidden = authenticated ? " hidden" : "";
  const panelHidden = authenticated ? "" : " hidden";
  const loginErrorHidden = authFailed ? "" : " hidden";
  const loginErrorText = authFailed ? "Incorrect passphrase." : "";
  const configBanner = missingConfig
    ? `<p class="banner banner-warn" role="alert">Missing Worker config: set <code>FLY_APP_NAME</code> as a variable, plus <code>FLY_API_TOKEN</code> and <code>ACCESS_PASSPHRASE</code> with <code>wrangler secret put</code>.</p>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>${safeAppName} | Exit Nodes</title>
  <style nonce="${nonce}">
    :root {
      color-scheme: light dark;

      --bg-light: #f4f5f7;
      --surface-light: #ffffff;
      --surface-muted-light: #f8f9fb;
      --border-light: #d7dce3;
      --border-strong-light: #767d87;
      --text-light: #14181f;
      --text-muted-light: #4f5866;
      --accent-light: #1d4ed8;
      --accent-hover-light: #1e40af;
      --accent-ink-light: #ffffff;
      --ok-bg-light: #dcfce7;
      --ok-ink-light: #14532d;
      --ok-dot-light: #16a34a;
      --off-bg-light: #eceff3;
      --off-ink-light: #374151;
      --off-dot-light: #6b7280;
      --warn-bg-light: #fef3c7;
      --warn-ink-light: #78350f;
      --warn-border-light: #d97706;
      --danger-light: #b91c1c;
      --danger-hover-light: #991b1b;
      --danger-bg-light: #fee2e2;
      --danger-ink-light: #7f1d1d;

      --bg-dark: #0f1318;
      --surface-dark: #171d26;
      --surface-muted-dark: #131921;
      --border-dark: #2c3543;
      --border-strong-dark: #7d8898;
      --text-dark: #eef2f6;
      --text-muted-dark: #a6b0bf;
      --accent-dark: #60a5fa;
      --accent-hover-dark: #93c5fd;
      --accent-ink-dark: #0b1220;
      --ok-bg-dark: #102a1d;
      --ok-ink-dark: #86efac;
      --ok-dot-dark: #4ade80;
      --off-bg-dark: #222a35;
      --off-ink-dark: #c9d2de;
      --off-dot-dark: #8a95a6;
      --warn-bg-dark: #2f2310;
      --warn-ink-dark: #fde68a;
      --warn-border-dark: #f59e0b;
      --danger-dark: #f87171;
      --danger-hover-dark: #fca5a5;
      --danger-bg-dark: #34161a;
      --danger-ink-dark: #fecaca;

      --bg: var(--bg-light);
      --surface: var(--surface-light);
      --surface-muted: var(--surface-muted-light);
      --border: var(--border-light);
      --border-strong: var(--border-strong-light);
      --text: var(--text-light);
      --text-muted: var(--text-muted-light);
      --accent: var(--accent-light);
      --accent-hover: var(--accent-hover-light);
      --accent-ink: var(--accent-ink-light);
      --ok-bg: var(--ok-bg-light);
      --ok-ink: var(--ok-ink-light);
      --ok-dot: var(--ok-dot-light);
      --off-bg: var(--off-bg-light);
      --off-ink: var(--off-ink-light);
      --off-dot: var(--off-dot-light);
      --warn-bg: var(--warn-bg-light);
      --warn-ink: var(--warn-ink-light);
      --warn-border: var(--warn-border-light);
      --danger: var(--danger-light);
      --danger-hover: var(--danger-hover-light);
      --danger-bg: var(--danger-bg-light);
      --danger-ink: var(--danger-ink-light);

      @media (prefers-color-scheme: dark) {
        --bg: var(--bg-dark);
        --surface: var(--surface-dark);
        --surface-muted: var(--surface-muted-dark);
        --border: var(--border-dark);
        --border-strong: var(--border-strong-dark);
        --text: var(--text-dark);
        --text-muted: var(--text-muted-dark);
        --accent: var(--accent-dark);
        --accent-hover: var(--accent-hover-dark);
        --accent-ink: var(--accent-ink-dark);
        --ok-bg: var(--ok-bg-dark);
        --ok-ink: var(--ok-ink-dark);
        --ok-dot: var(--ok-dot-dark);
        --off-bg: var(--off-bg-dark);
        --off-ink: var(--off-ink-dark);
        --off-dot: var(--off-dot-dark);
        --warn-bg: var(--warn-bg-dark);
        --warn-ink: var(--warn-ink-dark);
        --warn-border: var(--warn-border-dark);
        --danger: var(--danger-dark);
        --danger-hover: var(--danger-hover-dark);
        --danger-bg: var(--danger-bg-dark);
        --danger-ink: var(--danger-ink-dark);
      }

      @supports (color: light-dark(white, black)) {
        --bg: light-dark(var(--bg-light), var(--bg-dark));
        --surface: light-dark(var(--surface-light), var(--surface-dark));
        --surface-muted: light-dark(var(--surface-muted-light), var(--surface-muted-dark));
        --border: light-dark(var(--border-light), var(--border-dark));
        --border-strong: light-dark(var(--border-strong-light), var(--border-strong-dark));
        --text: light-dark(var(--text-light), var(--text-dark));
        --text-muted: light-dark(var(--text-muted-light), var(--text-muted-dark));
        --accent: light-dark(var(--accent-light), var(--accent-dark));
        --accent-hover: light-dark(var(--accent-hover-light), var(--accent-hover-dark));
        --accent-ink: light-dark(var(--accent-ink-light), var(--accent-ink-dark));
        --ok-bg: light-dark(var(--ok-bg-light), var(--ok-bg-dark));
        --ok-ink: light-dark(var(--ok-ink-light), var(--ok-ink-dark));
        --ok-dot: light-dark(var(--ok-dot-light), var(--ok-dot-dark));
        --off-bg: light-dark(var(--off-bg-light), var(--off-bg-dark));
        --off-ink: light-dark(var(--off-ink-light), var(--off-ink-dark));
        --off-dot: light-dark(var(--off-dot-light), var(--off-dot-dark));
        --warn-bg: light-dark(var(--warn-bg-light), var(--warn-bg-dark));
        --warn-ink: light-dark(var(--warn-ink-light), var(--warn-ink-dark));
        --warn-border: light-dark(var(--warn-border-light), var(--warn-border-dark));
        --danger: light-dark(var(--danger-light), var(--danger-dark));
        --danger-hover: light-dark(var(--danger-hover-light), var(--danger-hover-dark));
        --danger-bg: light-dark(var(--danger-bg-light), var(--danger-bg-dark));
        --danger-ink: light-dark(var(--danger-ink-light), var(--danger-ink-dark));
      }

      accent-color: var(--accent);
      --radius: 14px;
      --radius-sm: 10px;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.45;
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      min-height: 100svh;
      background: var(--bg);
      color: var(--text);
      padding: 1rem;
      display: flex;
      flex-direction: column;
      align-items: center;
    }

    .shell {
      width: 100%;
      max-width: 34rem;
      display: flex;
      flex-direction: column;
      gap: 1rem;
      flex: 1;
    }

    .visually-hidden:where(:not(:focus-within, :active)) {
      position: absolute !important;
      clip-path: inset(50%) !important;
      overflow: hidden !important;
      width: 1px !important;
      height: 1px !important;
      margin: -1px !important;
      padding: 0 !important;
      border: 0 !important;
      white-space: nowrap !important;
    }

    :where(a, button, input):focus-visible {
      outline: 3px solid var(--accent);
      outline-offset: 2px;
    }

    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding-block: 0.25rem;
    }

    .brand {
      display: flex;
      flex-direction: column;
      gap: 0.125rem;
    }

    h1 {
      font-size: 1.35rem;
      line-height: 1.2;
      margin: 0;
      letter-spacing: -0.015em;
      word-break: break-all;
    }

    .subtitle {
      font-size: 0.875rem;
      color: var(--text-muted);
      margin: 0;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1.125rem;
    }

    .card-seldom {
      background: var(--surface-muted);
      border-style: dashed;
    }

    .login-card {
      margin-block-start: 0.75rem;
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }

    .login-card h2 {
      font-size: 1.125rem;
      margin: 0;
    }

    .login-card p {
      margin: 0;
      color: var(--text-muted);
      font-size: 0.9375rem;
    }

    .field {
      display: flex;
      flex-direction: column;
      gap: 0.375rem;
    }

    label {
      font-weight: 600;
      font-size: 0.9375rem;
    }

    .hint {
      font-size: 0.8125rem;
      color: var(--text-muted);
    }

    .password-row {
      display: flex;
      gap: 0.5rem;
      align-items: stretch;
    }

    input[type="password"],
    input[type="text"] {
      flex: 1;
      min-width: 0;
      min-height: 48px;
      padding: 0.625rem 0.875rem;
      font: inherit;
      font-size: max(1rem, 1em);
      color: var(--text);
      background: var(--surface);
      border: 1.5px solid var(--border-strong);
      border-radius: var(--radius-sm);
    }

    input:user-invalid {
      border-color: var(--danger);
    }

    button {
      font: inherit;
      font-weight: 600;
      font-size: 0.9375rem;
      min-height: 48px;
      padding: 0.625rem 1rem;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.45rem;
      transition: background-color 120ms ease, border-color 120ms ease, opacity 120ms ease;
    }

    button:hover:not(:disabled) {
      background: var(--surface-muted);
    }

    button:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }

    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: var(--accent-ink);
    }

    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
      border-color: var(--accent-hover);
    }

    .btn-start {
      background: var(--ok-bg);
      border-color: var(--ok-dot);
      color: var(--ok-ink);
    }

    .btn-start:hover:not(:disabled) {
      filter: brightness(0.96);
    }

    .btn-stop {
      background: var(--danger-bg);
      border-color: var(--danger);
      color: var(--danger-ink);
    }

    .btn-stop:hover:not(:disabled) {
      filter: brightness(0.96);
    }

    .btn-icon {
      flex: 0 0 auto;
      padding-inline: 0.75rem;
      min-width: 48px;
    }

    .btn-compact {
      min-height: 40px;
      padding: 0.375rem 0.75rem;
      font-size: 0.875rem;
    }

    .header-actions {
      display: flex;
      gap: 0.5rem;
      align-items: center;
    }

    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
    }

    .summary-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.35rem 0.75rem;
      border-radius: 999px;
      font-size: 0.875rem;
      font-weight: 600;
      background: var(--surface);
      border: 1px solid var(--border);
    }

    .banner {
      margin: 0;
      padding: 0.75rem 0.875rem;
      border-radius: var(--radius-sm);
      font-size: 0.875rem;
      border: 1px solid transparent;
    }

    .banner-warn {
      background: var(--warn-bg);
      color: var(--warn-ink);
      border-color: var(--warn-border);
    }

    .banner-error {
      background: var(--danger-bg);
      color: var(--danger-ink);
      border-color: var(--danger);
    }

    .banner-ok {
      background: var(--ok-bg);
      color: var(--ok-ink);
      border-color: var(--ok-dot);
    }

    .machine-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 0.875rem;
    }

    .machine-head {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 0.75rem;
    }

    .region-wrap {
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
      min-width: 0;
    }

    .region-title {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }

    .region-code {
      font-size: 1.15rem;
      font-weight: 700;
      letter-spacing: 0.03em;
      margin: 0;
    }

    .region-city {
      font-size: 0.9375rem;
      color: var(--text-muted);
    }

    .tag-seldom {
      display: inline-flex;
      align-items: center;
      gap: 0.25rem;
      font-size: 0.75rem;
      font-weight: 600;
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      background: var(--warn-bg);
      color: var(--warn-ink);
      border: 1px solid var(--warn-border);
    }

    .meta-line {
      font-size: 0.8125rem;
      color: var(--text-muted);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      word-break: break-all;
    }

    .note-line {
      margin: 0.5rem 0 0;
      font-size: 0.8125rem;
      color: var(--text-muted);
    }

    .state-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.3rem 0.65rem;
      border-radius: 999px;
      font-size: 0.8125rem;
      font-weight: 600;
      text-transform: capitalize;
      white-space: nowrap;
      flex-shrink: 0;
      border: 1px solid transparent;
    }

    .dot {
      width: 0.5rem;
      height: 0.5rem;
      border-radius: 999px;
      background: currentColor;
      flex-shrink: 0;
    }

    .state-started {
      background: var(--ok-bg);
      color: var(--ok-ink);
      border-color: var(--ok-dot);
    }

    .state-stopped,
    .state-suspended {
      background: var(--off-bg);
      color: var(--off-ink);
      border-color: var(--off-dot);
    }

    .state-transition {
      background: var(--warn-bg);
      color: var(--warn-ink);
      border-color: var(--warn-border);
    }

    .state-missing {
      background: var(--danger-bg);
      color: var(--danger-ink);
      border-color: var(--danger);
    }

    .card-actions {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 0.625rem;
      margin-block-start: 0.875rem;
    }

    .panel-stack {
      display: flex;
      flex-direction: column;
      gap: 0.875rem;
    }

    footer {
      padding-block: 0.75rem 0.5rem;
      text-align: center;
      font-size: 0.8125rem;
      color: var(--text-muted);
    }

    .icon {
      width: 1.125rem;
      height: 1.125rem;
      flex-shrink: 0;
    }

    @media (pointer: coarse) {
      input[type="password"],
      input[type="text"],
      button {
        min-height: 52px;
      }
      .btn-compact {
        min-height: 44px;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      button {
        transition: none;
      }
    }
  </style>
</head>
<body>
  <div class="shell">
    <header>
      <div class="brand">
        <h1>${safeAppName}</h1>
        <p class="subtitle">Fly.io exit-node control panel</p>
      </div>
      <div id="header-actions" class="header-actions"${panelHidden}>
        <button id="logout-btn" type="button" class="btn-compact">Lock</button>
      </div>
    </header>

    ${configBanner}

    <main>
      <section id="login-view" class="card login-card" aria-labelledby="login-heading"${loginHidden}>
        <div>
          <h2 id="login-heading">Unlock control panel</h2>
          <p>Enter your passphrase to view status and start or stop exit nodes.</p>
        </div>

        <form id="login-form" action="/api/login" method="POST">
          <div class="field">
            <label for="passphrase">Access passphrase</label>
            <span id="passphrase-hint" class="hint">Stored as an HttpOnly session cookie for 24 hours.</span>
            <div class="password-row">
              <input
                id="passphrase"
                name="passphrase"
                type="password"
                autocomplete="current-password"
                autocorrect="off"
                autocapitalize="none"
                spellcheck="false"
                enterkeyhint="go"
                aria-describedby="passphrase-hint"
                required
              >
              <button
                id="toggle-passphrase"
                type="button"
                class="btn-icon"
                aria-pressed="false"
                aria-label="Show passphrase"
              >
                <svg id="icon-eye" class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/>
                  <circle cx="12" cy="12" r="3"/>
                </svg>
                <svg id="icon-eye-off" class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" hidden>
                  <path d="m2 2 20 20"/>
                  <path d="M6.71 6.71C4.07 8.43 2 12 2 12s3.5 7 10 7c1.9 0 3.63-.53 5.09-1.35"/>
                  <path d="M10.58 10.58a2 2 0 1 0 2.83 2.83"/>
                  <path d="M9.88 4.24A9.77 9.77 0 0 1 12 4c6.5 0 10 7 10 7a17.6 17.6 0 0 1-2.16 3.19"/>
                </svg>
              </button>
            </div>
          </div>

          <p id="login-error" class="banner banner-error" role="alert"${loginErrorHidden}>${loginErrorText}</p>

          <button id="login-submit" type="submit" class="btn-primary" style="margin-block-start: 0.75rem; width: 100%;">
            Unlock panel
          </button>
        </form>
      </section>

      <section id="panel-view" class="panel-stack" aria-labelledby="machines-heading"${panelHidden}>
        <div class="toolbar">
          <h2 id="machines-heading" class="visually-hidden">Fly.io machines</h2>
          <div id="summary-pill" class="summary-pill">Loading status…</div>
          <button id="refresh-btn" type="button" class="btn-compact">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M21 12a9 9 0 1 1-2.64-6.36"/>
              <path d="M21 3v6h-6"/>
            </svg>
            Refresh
          </button>
        </div>

        <p id="cost-warning" class="banner banner-warn" hidden>
          All 3 machines are currently running. Stop <strong>IAD</strong> or another unused region to stay under Fly.io's $5/month limit.
        </p>

        <p id="status-message" class="banner" role="status" aria-live="polite" hidden></p>

        <ul id="machine-list" class="machine-list" role="list"></ul>
      </section>
    </main>

    <footer>
      <span id="last-checked">Tokens stay server-side on Cloudflare Workers.</span>
    </footer>
  </div>

  <script nonce="${nonce}">
    (() => {
      const loginView = document.getElementById("login-view");
      const panelView = document.getElementById("panel-view");
      const headerActions = document.getElementById("header-actions");
      const loginForm = document.getElementById("login-form");
      const passphraseInput = document.getElementById("passphrase");
      const togglePassphraseBtn = document.getElementById("toggle-passphrase");
      const iconEye = document.getElementById("icon-eye");
      const iconEyeOff = document.getElementById("icon-eye-off");
      const loginError = document.getElementById("login-error");
      const loginSubmit = document.getElementById("login-submit");
      const logoutBtn = document.getElementById("logout-btn");
      const refreshBtn = document.getElementById("refresh-btn");
      const summaryPill = document.getElementById("summary-pill");
      const costWarning = document.getElementById("cost-warning");
      const statusMessage = document.getElementById("status-message");
      const machineList = document.getElementById("machine-list");
      const lastChecked = document.getElementById("last-checked");

      const busyIds = new Set();
      let isRefreshing = false;
      let pollTimer = null;

      function showLogin(errorText) {
        clearPollTimer();
        panelView.hidden = true;
        headerActions.hidden = true;
        loginView.hidden = false;
        if (errorText) {
          loginError.textContent = errorText;
          loginError.hidden = false;
        } else {
          loginError.hidden = true;
          loginError.textContent = "";
        }
        passphraseInput.focus();
      }

      function showPanel() {
        loginView.hidden = true;
        loginError.hidden = true;
        panelView.hidden = false;
        headerActions.hidden = false;
      }

      function setBanner(text, kind) {
        if (!text) {
          statusMessage.hidden = true;
          statusMessage.textContent = "";
          statusMessage.className = "banner";
          return;
        }
        statusMessage.textContent = text;
        statusMessage.className = "banner" + (kind ? " banner-" + kind : "");
        statusMessage.hidden = false;
      }

      function clearPollTimer() {
        if (pollTimer !== null) {
          clearTimeout(pollTimer);
          pollTimer = null;
        }
      }

      function stateCategory(state) {
        if (state === "started") return "started";
        if (state === "stopped") return "stopped";
        if (state === "suspended") return "suspended";
        if (state === "missing") return "missing";
        return "transition";
      }

      function formatState(state) {
        if (state === "missing") return "Not found";
        if (!state) return "Unknown";
        return state.charAt(0).toUpperCase() + state.slice(1);
      }

      function formatTime(iso) {
        if (!iso) return "";
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return "";
        return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
      }

      function renderMachines(machines) {
        machineList.replaceChildren();
        let runningCount = 0;
        let hasTransient = false;

        for (const m of machines) {
          const cat = stateCategory(m.state);
          if (m.state === "started") runningCount += 1;
          if (cat === "transition") hasTransient = true;

          const isBusy = busyIds.has(m.id);
          const li = document.createElement("li");
          li.className = m.seldomUsed ? "card card-seldom" : "card";
          li.dataset.machineId = m.id;

          const head = document.createElement("div");
          head.className = "machine-head";

          const regionWrap = document.createElement("div");
          regionWrap.className = "region-wrap";

          const titleRow = document.createElement("div");
          titleRow.className = "region-title";

          const code = document.createElement("h3");
          code.className = "region-code";
          code.textContent = m.region.toUpperCase();
          titleRow.appendChild(code);

          const city = document.createElement("span");
          city.className = "region-city";
          city.textContent = m.city + " (" + m.country + ")";
          titleRow.appendChild(city);

          if (m.seldomUsed) {
            const tag = document.createElement("span");
            tag.className = "tag-seldom";
            tag.textContent = "Seldom used";
            titleRow.appendChild(tag);
          }

          regionWrap.appendChild(titleRow);

          const metaLine = document.createElement("div");
          metaLine.className = "meta-line";
          const labelParts = [m.name, m.id];
          if (m.spec) labelParts.push(m.spec);
          metaLine.textContent = labelParts.join(" · ");
          regionWrap.appendChild(metaLine);

          const badge = document.createElement("span");
          badge.className = "state-badge state-" + cat;
          const dot = document.createElement("span");
          dot.className = "dot";
          dot.setAttribute("aria-hidden", "true");
          const label = document.createElement("span");
          label.textContent = isBusy ? "Updating…" : formatState(m.state);
          badge.append(dot, label);

          head.append(regionWrap, badge);
          li.appendChild(head);

          if (m.note) {
            const note = document.createElement("p");
            note.className = "note-line";
            note.textContent = m.note;
            li.appendChild(note);
          }

          const actions = document.createElement("div");
          actions.className = "card-actions";

          const startBtn = document.createElement("button");
          startBtn.type = "button";
          startBtn.className = "btn-start";
          startBtn.disabled = isBusy || m.state === "started" || m.state === "starting" || m.state === "missing";
          startBtn.textContent = "Start";
          startBtn.setAttribute("aria-label", "Start " + m.region.toUpperCase() + " " + m.city);
          startBtn.addEventListener("click", () => performAction(m, "start"));

          const stopBtn = document.createElement("button");
          stopBtn.type = "button";
          stopBtn.className = "btn-stop";
          stopBtn.disabled = isBusy || m.state === "stopped" || m.state === "stopping" || m.state === "missing";
          stopBtn.textContent = "Stop";
          stopBtn.setAttribute("aria-label", "Stop " + m.region.toUpperCase() + " " + m.city);
          stopBtn.addEventListener("click", () => performAction(m, "stop"));

          actions.append(startBtn, stopBtn);
          li.appendChild(actions);

          machineList.appendChild(li);
        }

        summaryPill.textContent = runningCount + " of " + machines.length + " running";
        costWarning.hidden = machines.length < 3 || runningCount < machines.length;
        return hasTransient;
      }

      async function fetchStatus({ silent = false } = {}) {
        if (isRefreshing) return;
        isRefreshing = true;
        refreshBtn.disabled = true;
        clearPollTimer();

        try {
          const res = await fetch("/api/status", {
            method: "GET",
            headers: { Accept: "application/json" },
            cache: "no-store",
          });

          if (res.status === 401) {
            showLogin("Session expired. Enter your passphrase again.");
            return;
          }

          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            setBanner(data.error || "Failed to load machine status.", "error");
            summaryPill.textContent = "Status unavailable";
            return;
          }

          const hasTransient = renderMachines(data.machines || []);
          const timeStr = formatTime(data.checkedAt);
          lastChecked.textContent = timeStr
            ? "Last checked at " + timeStr + " · tokens stay server-side."
            : "Tokens stay server-side on Cloudflare Workers.";

          if (!silent && statusMessage.classList.contains("banner-error")) {
            setBanner("", "");
          }

          if (hasTransient) {
            pollTimer = setTimeout(() => fetchStatus({ silent: true }), 2500);
          }
        } catch (err) {
          setBanner("Network error while checking status: " + err.message, "error");
          summaryPill.textContent = "Offline";
        } finally {
          isRefreshing = false;
          refreshBtn.disabled = false;
        }
      }

      async function performAction(machine, action) {
        const regionLabel = machine.region.toUpperCase();
        busyIds.add(machine.id);
        setBanner((action === "start" ? "Starting " : "Stopping ") + regionLabel + "…", "");
        const card = machineList.querySelector('li[data-machine-id="' + machine.id + '"]');
        if (card) {
          for (const btn of card.querySelectorAll("button")) {
            btn.disabled = true;
          }
          const badgeLabel = card.querySelector(".state-badge span:last-child");
          if (badgeLabel) badgeLabel.textContent = "Updating…";
        }

        let succeeded = false;
        try {
          const res = await fetch("/api/machines/" + encodeURIComponent(machine.id) + "/" + action, {
            method: "POST",
            headers: { Accept: "application/json" },
          });

          if (res.status === 401) {
            busyIds.delete(machine.id);
            showLogin("Session expired. Enter your passphrase again.");
            return;
          }

          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            setBanner(data.error || "Failed to " + action + " " + regionLabel + ".", "error");
            return;
          }

          succeeded = true;
        } catch (err) {
          setBanner("Network error sending " + action + " to " + regionLabel + ": " + err.message, "error");
        } finally {
          busyIds.delete(machine.id);
          await fetchStatus({ silent: true });
          if (succeeded) {
            setBanner(
              (action === "start" ? "Start" : "Stop") + " signal sent to " + regionLabel + ".",
              "ok"
            );
          }
        }
      }

      togglePassphraseBtn.addEventListener("click", () => {
        const showing = passphraseInput.type === "text";
        passphraseInput.type = showing ? "password" : "text";
        togglePassphraseBtn.setAttribute("aria-pressed", String(!showing));
        togglePassphraseBtn.setAttribute("aria-label", showing ? "Show passphrase" : "Hide passphrase");
        iconEye.hidden = !showing;
        iconEyeOff.hidden = showing;
      });

      passphraseInput.addEventListener("input", () => {
        passphraseInput.setCustomValidity("");
        if (!loginError.hidden) {
          loginError.hidden = true;
          loginError.textContent = "";
        }
      });

      loginForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const passphrase = passphraseInput.value;
        if (!passphrase) {
          passphraseInput.setCustomValidity("Please enter your access passphrase.");
          passphraseInput.reportValidity();
          passphraseInput.focus();
          return;
        }

        loginSubmit.disabled = true;
        loginError.hidden = true;

        try {
          const res = await fetch("/api/login", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Accept: "application/json",
            },
            body: JSON.stringify({ passphrase }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            loginError.textContent = data.error || "Incorrect passphrase.";
            loginError.hidden = false;
            passphraseInput.select();
            passphraseInput.focus();
            return;
          }
          passphraseInput.value = "";
          showPanel();
          setBanner("", "");
          await fetchStatus();
        } catch (err) {
          loginError.textContent = "Network error: " + err.message;
          loginError.hidden = false;
        } finally {
          loginSubmit.disabled = false;
        }
      });

      logoutBtn.addEventListener("click", async () => {
        logoutBtn.disabled = true;
        try {
          await fetch("/api/logout", { method: "POST" });
        } finally {
          logoutBtn.disabled = false;
          machineList.replaceChildren();
          setBanner("", "");
          showLogin("");
        }
      });

      refreshBtn.addEventListener("click", () => fetchStatus());

      if (!panelView.hidden) {
        fetchStatus();
      }
    })();
  </script>
</body>
</html>`;
}