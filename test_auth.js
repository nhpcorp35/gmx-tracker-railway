'use strict';

/**
 * Auth tests: HTML form login + session cookie, and Basic Auth compatibility.
 */

process.env.PASSWORD = 'test-password-secret';
delete process.env.SESSION_SECRET;
delete process.env.USERNAME;

const assert = require('assert/strict');
const crypto = require('crypto');
const http = require('http');
const { describe, it, before, beforeEach, after } = require('node:test');

const tracker = require('./server');

function basic(user, password) {
  const token = Buffer.from(`${user}:${password}`, 'utf8').toString('base64');
  return `Basic ${token}`;
}

function getSetCookies(res) {
  // Node may expose Set-Cookie as string or string[]
  const raw = res.headers['set-cookie'];
  if (!raw) return [];
  return Array.isArray(raw) ? raw : [raw];
}

function request(server, { method = 'GET', path = '/', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const addr = server.address();
    const opts = {
      hostname: '127.0.0.1',
      port: addr.port,
      path,
      method,
      headers: { ...headers },
    };
    const req = http.request(opts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        const text = buf.toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          /* not JSON */
        }
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          text,
          json,
          getSetCookies: () => getSetCookies(res),
        });
      });
    });
    req.on('error', reject);
    if (body != null) req.write(body);
    req.end();
  });
}

function formBody(fields) {
  return new URLSearchParams(fields).toString();
}

describe('auth', () => {
  let server;

  before(async () => {
    server = http.createServer(tracker.app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  });

  after(async () => {
    await new Promise((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  beforeEach(() => {
    tracker.auth.password = 'test-password-secret';
    tracker.auth.username = '';
    delete process.env.SESSION_SECRET;
  });

  it('login page has autofill fields', async () => {
    const resp = await request(server, { path: '/login' });
    assert.equal(resp.statusCode, 200);
    assert.match(resp.text, /name="username"/);
    assert.match(resp.text, /autocomplete="username"/);
    assert.match(resp.text, /name="password"/);
    assert.match(resp.text, /autocomplete="current-password"/);
    assert.match(resp.text, /type="password"/);
    assert.match(resp.text, /method="POST"/i);
    assert.match(resp.text, /action="\/login"/);
    assert.equal(resp.headers['www-authenticate'], undefined);
  });

  it('html request redirects to login without WWW-Authenticate', async () => {
    const resp = await request(server, {
      path: '/',
      headers: { Accept: 'text/html' },
    });
    assert.equal(resp.statusCode, 302);
    assert.ok(resp.headers.location.startsWith('/login?'));
    assert.match(resp.headers.location, /next=/);
    assert.equal(resp.headers['www-authenticate'], undefined);
  });

  it('api request returns JSON 401 without WWW-Authenticate', async () => {
    const resp = await request(server, {
      path: '/api/health',
      headers: { Accept: 'application/json' },
    });
    assert.equal(resp.statusCode, 401);
    assert.deepEqual(resp.json, { error: 'Unauthorized' });
    assert.equal(resp.headers['www-authenticate'], undefined);
  });

  it('basic auth still works on api (any username)', async () => {
    const resp = await request(server, {
      path: '/api/health',
      headers: { Authorization: basic('anyuser', 'test-password-secret') },
    });
    // No /api/health route — authenticated requests fall through to SPA index.
    assert.equal(resp.statusCode, 200);
    assert.match(resp.text, /GMX Position Tracker/);
  });

  it('basic auth with blank username works', async () => {
    const resp = await request(server, {
      path: '/',
      headers: {
        Authorization: basic('', 'test-password-secret'),
        Accept: 'text/html',
      },
    });
    assert.equal(resp.statusCode, 200);
    assert.match(resp.text, /GMX Position Tracker/);
  });

  it('basic auth wrong password rejected without WWW-Authenticate', async () => {
    const resp = await request(server, {
      path: '/api/health',
      headers: { Authorization: basic('anyuser', 'wrong') },
    });
    assert.equal(resp.statusCode, 401);
    assert.equal(resp.headers['www-authenticate'], undefined);
  });

  it('form login sets session cookie and redirects', async () => {
    const body = formBody({
      username: 'alice',
      password: 'test-password-secret',
      next: '/',
    });
    const resp = await request(server, {
      method: 'POST',
      path: '/login',
      headers: {
        Accept: 'text/html',
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
      },
      body,
    });
    assert.equal(resp.statusCode, 302);
    assert.equal(resp.headers.location, '/');
    const cookies = resp.getSetCookies();
    assert.ok(cookies.some((c) => c.startsWith(`${tracker.SESSION_COOKIE}=`)));
    const joined = cookies.join('; ');
    assert.match(joined, /HttpOnly/i);
    assert.match(joined, /SameSite=Lax/i);

    const sessionCookie = cookies.find((c) => c.startsWith(`${tracker.SESSION_COOKIE}=`));
    const cookiePair = sessionCookie.split(';')[0];
    const resp2 = await request(server, {
      path: '/',
      headers: { Accept: 'text/html', Cookie: cookiePair },
    });
    assert.equal(resp2.statusCode, 200);
    assert.match(resp2.text, /GMX Position Tracker/);
  });

  it('form login wrong password shows error', async () => {
    const body = formBody({ username: 'alice', password: 'nope', next: '/' });
    const resp = await request(server, {
      method: 'POST',
      path: '/login',
      headers: {
        Accept: 'text/html',
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
      },
      body,
    });
    assert.equal(resp.statusCode, 200);
    assert.match(resp.text, /Invalid username or password/);
    assert.ok(!resp.getSetCookies().some((c) => c.includes(tracker.SESSION_COOKIE)));
  });

  it('open redirect rejected', async () => {
    for (const next of ['https://evil.example/phish', '//evil.example/phish']) {
      const body = formBody({
        username: 'alice',
        password: 'test-password-secret',
        next,
      });
      const resp = await request(server, {
        method: 'POST',
        path: '/login',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Content-Length': Buffer.byteLength(body),
        },
        body,
      });
      assert.equal(resp.statusCode, 302);
      assert.equal(resp.headers.location, '/');
    }
  });

  it('session cookie max-age about 30 days and signature valid', async () => {
    const before = Math.floor(Date.now() / 1000);
    const body = formBody({
      username: 'alice',
      password: 'test-password-secret',
      next: '/',
    });
    const resp = await request(server, {
      method: 'POST',
      path: '/login',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
      },
      body,
    });
    const cookie = resp.getSetCookies().find((c) => c.includes(tracker.SESSION_COOKIE));
    assert.ok(cookie);
    const pair = cookie.split(';')[0];
    const eq = pair.indexOf('=');
    const value = pair.slice(eq + 1);
    const decoded = decodeURIComponent(value);
    const lastDot = decoded.lastIndexOf('.');
    const expiryStr = decoded.slice(0, lastDot);
    const sig = decoded.slice(lastDot + 1);
    const expiry = Number.parseInt(expiryStr, 10);
    assert.ok(expiry - before >= tracker.SESSION_MAX_AGE - 5);
    assert.ok(expiry - before <= tracker.SESSION_MAX_AGE + 5);
    const expected = crypto
      .createHmac('sha256', tracker.sessionSigningKey())
      .update(expiryStr, 'utf8')
      .digest('hex');
    assert.equal(sig, expected);
  });

  it('secure cookie when X-Forwarded-Proto is https', async () => {
    const body = formBody({
      username: 'alice',
      password: 'test-password-secret',
      next: '/',
    });
    const resp = await request(server, {
      method: 'POST',
      path: '/login',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
        'X-Forwarded-Proto': 'https',
      },
      body,
    });
    const cookie = resp.getSetCookies().find((c) => c.includes(tracker.SESSION_COOKIE));
    assert.match(cookie, /Secure/i);
  });

  it('optional USERNAME env enforced on form only', async () => {
    tracker.auth.username = 'expected-user';

    const wrongBody = formBody({
      username: 'wrong',
      password: 'test-password-secret',
      next: '/',
    });
    const wrong = await request(server, {
      method: 'POST',
      path: '/login',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(wrongBody),
      },
      body: wrongBody,
    });
    assert.equal(wrong.statusCode, 200);
    assert.match(wrong.text, /Invalid username or password/);

    const okBody = formBody({
      username: 'expected-user',
      password: 'test-password-secret',
      next: '/',
    });
    const ok = await request(server, {
      method: 'POST',
      path: '/login',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(okBody),
      },
      body: okBody,
    });
    assert.equal(ok.statusCode, 302);

    // Basic Auth still ignores username (scripts unchanged)
    const api = await request(server, {
      path: '/',
      headers: {
        Authorization: basic('totally-different', 'test-password-secret'),
        Accept: 'text/html',
      },
    });
    assert.equal(api.statusCode, 200);
  });

  it('auth disabled when no password', async () => {
    tracker.auth.password = '';
    const resp = await request(server, {
      path: '/',
      headers: { Accept: 'text/html' },
    });
    assert.equal(resp.statusCode, 200);
    assert.match(resp.text, /GMX Position Tracker/);
  });

  it('tampered cookie rejected', async () => {
    const body = formBody({
      username: 'alice',
      password: 'test-password-secret',
      next: '/',
    });
    const login = await request(server, {
      method: 'POST',
      path: '/login',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
      },
      body,
    });
    assert.equal(login.statusCode, 302);

    const resp = await request(server, {
      path: '/api/health',
      headers: {
        Cookie: `${tracker.SESSION_COOKIE}=9999999999.deadbeef`,
        Accept: 'application/json',
      },
    });
    assert.equal(resp.statusCode, 401);
    assert.deepEqual(resp.json, { error: 'Unauthorized' });
  });

  it('safeNextPath rejects absolute and protocol-relative URLs', () => {
    assert.equal(tracker.safeNextPath('https://evil.example/'), '/');
    assert.equal(tracker.safeNextPath('//evil.example/'), '/');
    assert.equal(tracker.safeNextPath('/dashboard'), '/dashboard');
    assert.equal(tracker.safeNextPath('/ok?x=1'), '/ok?x=1');
  });
});
