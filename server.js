'use strict';

const crypto = require('crypto');
const express = require('express');
const path = require('path');

// ── Auth (HTML form + session cookie; Basic Auth still accepted) ───────────
// Password-only gate for Basic Auth (username ignored), matching the previous
// check. Browser visitors get an HTML /login page + 30-day signed cookie so
// password managers can autofill; scripts keep using Authorization: Basic.
// When PASSWORD is unset/empty, auth is disabled.
const auth = {
  password: process.env.PASSWORD || '',
  username: process.env.USERNAME || '', // optional; when set, form login checks it
};

const SESSION_COOKIE = 'gmx_session';
const SESSION_MAX_AGE = 30 * 24 * 60 * 60; // 30 days

function sessionSigningKey() {
  // Prefer SESSION_SECRET; otherwise derive a stable key from PASSWORD so no
  // new env var is required.
  const explicit = process.env.SESSION_SECRET || '';
  if (explicit) {
    return crypto.createHash('sha256').update(explicit, 'utf8').digest();
  }
  return crypto
    .createHash('sha256')
    .update('gmx-tracker-session-v1\0', 'utf8')
    .update(auth.password, 'utf8')
    .digest();
}

function timingSafeEqualStr(left, right) {
  const a = Buffer.from(String(left || ''), 'utf8');
  const b = Buffer.from(String(right || ''), 'utf8');
  const len = Math.max(a.length, b.length, 1);
  const padA = Buffer.alloc(len);
  const padB = Buffer.alloc(len);
  a.copy(padA);
  b.copy(padB);
  const equal = crypto.timingSafeEqual(padA, padB);
  return equal && a.length === b.length;
}

function passwordOk(password) {
  if (!auth.password) return true;
  return timingSafeEqualStr(password, auth.password);
}

function usernameOk(username) {
  // When USERNAME env is unset, any username is accepted (same as the old
  // Basic Auth path, which discarded the username). When set, form login must
  // match — Basic Auth still only checks the password so existing scripts keep
  // working unchanged.
  if (!auth.username) return true;
  return timingSafeEqualStr(username, auth.username);
}

function checkBasicAuth(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Basic ')) return false;
  try {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const colon = decoded.indexOf(':');
    if (colon < 0) return false;
    const pw = decoded.slice(colon + 1);
    return passwordOk(pw);
  } catch {
    return false;
  }
}

function signSession(expiry) {
  const payload = String(Math.trunc(expiry));
  const sig = crypto
    .createHmac('sha256', sessionSigningKey())
    .update(payload, 'utf8')
    .digest('hex');
  return `${payload}.${sig}`;
}

function sessionValid(token) {
  if (!token || !token.includes('.')) return false;
  const lastDot = token.lastIndexOf('.');
  const payload = token.slice(0, lastDot);
  const sig = token.slice(lastDot + 1);
  const expected = crypto
    .createHmac('sha256', sessionSigningKey())
    .update(payload, 'utf8')
    .digest('hex');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return false;
  }
  const expiry = Number.parseInt(payload, 10);
  if (!Number.isFinite(expiry)) return false;
  return expiry >= Math.floor(Date.now() / 1000);
}

function parseCookies(req) {
  const header = req.headers.cookie;
  if (!header) return {};
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

function requestIsAuthenticated(req) {
  if (checkBasicAuth(req)) return true;
  const cookies = parseCookies(req);
  return sessionValid(cookies[SESSION_COOKIE] || '');
}

function wantsHtmlChallenge(req) {
  // Browser page loads → redirect to /login. API/JSON clients → 401 JSON.
  // Never send WWW-Authenticate: Basic (avoids the native browser popup).
  if (req.path.startsWith('/api/')) return false;
  const accept = String(req.headers.accept || '').toLowerCase();
  if (accept.includes('text/html')) return true;
  if (accept.includes('application/json')) return false;
  // Default for non-API routes (e.g. `/` with */*): treat as a page load.
  return true;
}

function safeNextPath(raw) {
  // Only allow same-origin relative paths (no open redirects).
  if (!raw || typeof raw !== 'string') return '/';
  const candidate = raw.trim();
  if (!candidate.startsWith('/') || candidate.startsWith('//')) return '/';
  if (
    candidate.includes('://') ||
    candidate.includes('\\') ||
    candidate.includes('\n') ||
    candidate.includes('\r')
  ) {
    return '/';
  }
  return candidate;
}

function cookieSecure(req) {
  if (req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  return proto === 'https';
}

function escapeHtmlAttr(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function renderLoginPage(nextPath = '/', error = null) {
  const errorHtml = error
    ? `<div class="error" role="alert">${escapeHtmlAttr(error)}</div>`
    : '';
  const safeNext = escapeHtmlAttr(nextPath);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sign in · GMX Tracker</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='6' fill='%232d42fc'/><text x='16' y='23' font-family='Arial Black,sans-serif' font-size='20' font-weight='900' text-anchor='middle' fill='white'>G</text></svg>">
<style>
  :root {
    --bg: #0d0f12; --surface: #161a1f; --border: rgba(255,255,255,0.07); --border2: rgba(255,255,255,0.13);
    --text: #e8eaed; --muted: #6b7280; --green: #10b981;
    --red: #ef4444; --red-dim: rgba(239,68,68,0.1); --blue: #3b82f6;
    --mono: 'SF Mono', 'Fira Code', Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: radial-gradient(ellipse 80% 60% at 50% -10%, #152036 0%, var(--bg) 55%);
    color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; padding: 24px;
  }
  .login {
    width: 100%; max-width: 420px; background: var(--surface);
    border: 1px solid var(--border); border-radius: 12px; padding: 36px 32px 32px;
  }
  .brand { font-size: 22px; font-weight: 600; margin-bottom: 6px; display: flex; align-items: center; gap: 10px; }
  .brand .mark {
    width: 28px; height: 28px; border-radius: 6px; display: inline-flex; align-items: center; justify-content: center;
    background: linear-gradient(135deg, #3b82f6, #8b5cf6); color: #fff; font-size: 13px; font-weight: 700;
  }
  .sub { color: var(--muted); font-size: 14px; margin-bottom: 28px; line-height: 1.45; }
  label { display: block; font-size: 13px; color: var(--muted); text-transform: uppercase;
    letter-spacing: 0.06em; margin-bottom: 8px; font-family: var(--mono); }
  input {
    width: 100%; background: var(--bg); border: 1px solid var(--border2); color: var(--text);
    font-family: var(--mono); font-size: 18px; padding: 14px 16px; border-radius: 8px;
    margin-bottom: 20px;
  }
  input:focus { outline: none; border-color: var(--blue); }
  button {
    width: 100%; background: var(--blue); color: #fff; border: none; font-family: var(--mono);
    font-size: 16px; font-weight: 600; padding: 14px 16px; border-radius: 8px; cursor: pointer;
  }
  button:hover { filter: brightness(1.08); }
  .error {
    background: var(--red-dim); border: 1px solid rgba(239,68,68,0.35); color: var(--red);
    border-radius: 8px; padding: 12px 14px; font-size: 14px; margin-bottom: 20px;
  }
</style>
</head>
<body>
  <div class="login">
    <div class="brand"><span class="mark">G</span> GMX Tracker</div>
    <div class="sub">Sign in to continue. Saved passwords autofill on this page.</div>
    ${errorHtml}
    <form method="POST" action="/login" autocomplete="on">
      <input type="hidden" name="next" value="${safeNext}">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" autocomplete="username"
             autocapitalize="off" autocorrect="off" spellcheck="false" required autofocus>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <button type="submit">Sign in</button>
    </form>
  </div>
</body>
</html>`;
}

function unauthorizedResponse(req, res) {
  if (wantsHtmlChallenge(req)) {
    const rawNext = req.originalUrl || req.url || req.path || '/';
    const nextPath = safeNextPath(rawNext);
    return res.redirect(302, `/login?next=${encodeURIComponent(nextPath)}`);
  }
  return res.status(401).json({ error: 'Unauthorized' });
}

function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(express.urlencoded({ extended: false }));

  app.get('/login', (req, res) => {
    const nextPath = safeNextPath(req.query.next);
    if (auth.password && requestIsAuthenticated(req)) {
      return res.redirect(302, nextPath);
    }
    res
      .status(200)
      .type('html')
      .send(renderLoginPage(nextPath));
  });

  app.post('/login', (req, res) => {
    const nextPath = safeNextPath(
      (req.body && req.body.next) || req.query.next
    );
    if (!auth.password) {
      return res.redirect(302, nextPath);
    }

    const username = (req.body && req.body.username) || '';
    const password = (req.body && req.body.password) || '';
    if (!(usernameOk(username) && passwordOk(password))) {
      return res
        .status(200)
        .type('html')
        .send(renderLoginPage(nextPath, 'Invalid username or password.'));
    }

    const expiry = Math.floor(Date.now() / 1000) + SESSION_MAX_AGE;
    const token = signSession(expiry);
    const parts = [
      `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
      'Path=/',
      `Max-Age=${SESSION_MAX_AGE}`,
      `Expires=${new Date(expiry * 1000).toUTCString()}`,
      'HttpOnly',
      'SameSite=Lax',
    ];
    if (cookieSecure(req)) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
    return res.redirect(302, nextPath);
  });

  app.use((req, res, next) => {
    if (!auth.password) return next();
    if (req.path === '/login') return next();
    if (requestIsAuthenticated(req)) return next();
    return unauthorizedResponse(req, res);
  });

  app.use(express.static(path.join(__dirname, 'public')));
  app.get('*', (_req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
  });

  return app;
}

const app = createApp();

if (require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`GMX tracker running on port ${port}`));
}

module.exports = {
  app,
  createApp,
  auth,
  SESSION_COOKIE,
  SESSION_MAX_AGE,
  sessionSigningKey,
  signSession,
  sessionValid,
  passwordOk,
  usernameOk,
  safeNextPath,
  checkBasicAuth,
  requestIsAuthenticated,
};
