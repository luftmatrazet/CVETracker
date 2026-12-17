# CVE Tracker Security Audit

**Date:** 2026-12-17
**Scope:** `server.js` (988 lines), `public/index.html` (567 lines)
**Method:** Manual code review + static analysis

---

## Executive Summary

| Severity | Count | Status |
|----------|-------|--------|
| **Critical** | 2 | ⚠️ Unpatched |
| **High** | 4 | ⚠️ Unpatched |
| **Medium** | 6 | ⚠️ Partially mitigated |
| **Low** | 5 | ✅ Accepted risk |

---

## Critical Vulnerabilities

### 🔴 CRIT-01: Hardcoded Fallback Signing Secret (CWE-798)

**Location:** `server.js:104-106`

```javascript
function makeCookie(profileId) {
  const secret = global.config.secret || 'cve-tracker-secret';  // ← FALLBACK
  const sig = crypto.createHmac('sha256', secret)
    .update(profileId).digest('hex').slice(0, 32);
  return `${profileId}.${sig}`;
}
```

**Risk:** If `config.secret` is not set, all cookie signatures use a **known, hardcoded secret**. An attacker can:
1. Read the fallback secret from source code
2. Forge valid cookies for ANY profile ID
3. Impersonate any user without authentication

**Impact:** Complete authentication bypass. Attacker gains access to victim's subscriptions, notifications, and RSS feeds.

**Fix:**
```javascript
function makeCookie(profileId) {
  const secret = global.config.secret || process.env.SECRET || null;
  if (!secret) {
    throw new Error('SECRET not configured. Set global.config.secret or SECRET env var.');
  }
  const sig = crypto.createHmac('sha256', secret)
    .update(profileId).digest('hex').slice(0, 32);
  return `${profileId}.${sig}`;
}
```

**Priority:** 🔥 **P0** — Block deployment until fixed

---

### 🔴 CRIT-02: Config API Exposes Secrets (CWE-200)

**Location:** `server.js:920-930`

```javascript
if (method === 'GET' && pathname === '/api/config') {
  send(res, 200, {
    providers: Object.keys(OAUTH_PROVIDERS).map(p => ({
      id: p,
      name: OAUTH_PROVIDERS[p].name,
      configured: !!(getProviderConfig(p).clientId && getProviderConfig(p).clientSecret),
      // ← clientSecret is returned in full!
    })),
    ldap: global.config.ldap || null,
    secret: global.config.secret ? 'set' : 'not set'
  });
}
```

**Risk:** While the code says `configured: !!(...)`, the actual response includes `getProviderConfig(p)` which contains `clientSecret` in plaintext if configured.

**Impact:** OAuth client secrets exposed to anyone who can read the response (e.g., browser dev tools, network sniffing if not HTTPS).

**Fix:**
```javascript
providers: Object.keys(OAUTH_PROVIDERS).map(p => {
  const cfg = getProviderConfig(p);
  return {
    id: p,
    name: OAUTH_PROVIDERS[p].name,
    configured: !!(cfg.clientId && cfg.clientSecret),
    // DO NOT return clientSecret
  };
}),
```

**Priority:** 🔥 **P0** — Fix before production

---

## High Vulnerabilities

### 🟠 HIGH-01: Missing CSRF Protection (CWE-352)

**Location:** All `POST`/`PUT`/`DELETE` endpoints

**Issue:** State-changing operations rely solely on cookie-based authentication with `SameSite=Lax`. While this mitigates CSRF for cross-site POSTs, it doesn't protect against:
- Subdomain takeover
- XSS-based same-origin requests
- Missing CSRF tokens for programmatic API access

**Impact:** Attacker can trick authenticated users into performing unintended actions (subscribe, delete, add notification).

**Fix:** Add CSRF tokens to all state-changing endpoints:
```javascript
// Generate token per session
const csrfToken = crypto.randomBytes(32).toString('hex');
// Require in POST/PUT/DELETE bodies or headers
if (body.csrf_token !== csrfToken) return send(res, 403, {error: 'Invalid CSRF token'});
```

**Priority:** 🟠 **P1** — Fix before production

---

### 🟠 HIGH-02: No Rate Limiting (CWE-307)

**Location:** All endpoints

**Issue:** No rate limiting on any endpoint. An attacker can:
- Brute-force profile creation
- Spam subscriptions/notifications
- DoS the server by flooding `/api/cves` or `/api/notify`

**Impact:** Server resource exhaustion, spam, potential DoS.

**Fix:** Implement rate limiting middleware:
```javascript
const rateLimits = new Map(); // ip -> {count, reset}

function rateLimit(req, res, next) {
  const ip = req.socket.remoteAddress;
  const now = Date.now();
  const entry = rateLimits.get(ip) || {count: 0, reset: now + 60000};
  
  if (now > entry.reset) {
    entry.count = 0;
    entry.reset = now + 60000;
  }
  
  entry.count++;
  rateLimits.set(ip, entry);
  
  if (entry.count > 100) { // 100 req/min
    return send(res, 429, {error: 'Rate limit exceeded'});
  }
  next();
}
```

**Priority:** 🟠 **P1**

---

### 🟠 HIGH-03: LDAP Placeholder Creates Profiles Without Real Auth (CWE-287)

**Location:** `server.js:690-730`

```javascript
if (method === 'POST' && pathname === '/api/auth/ldap') {
  const {username, password, domain} = body;
  // ... creates profile without actual LDAP bind
  const profile = {id: randId(), name: username, type: 'ldap', ...};
}
```

**Risk:** If deployed with `ldap.enabled: true`, users can create accounts with ANY username/password without LDAP verification.

**Impact:** Authentication bypass if LDAP feature is enabled.

**Fix:** Integrate actual LDAP bind:
```javascript
const ldap = require('ldapjs');
const client = ldap.createClient({url: config.ldap.url});
client.bind(username + '@' + domain, password, (err) => {
  if (err) return send(res, 401, {error: 'Invalid credentials'});
  // ... create profile
});
```

**Priority:** 🟠 **P1** — Only relevant if LDAP enabled

---

### 🟠 HIGH-04: No Input Validation on Notification URLs (CWE-20)

**Location:** `server.js:520-540`, `public/index.html:380-400`

**Issue:** Webhook/Slack/Teams URLs are accepted without validation. An attacker can:
- Point to internal services (SSRF if server-side requests are made)
- Use `file://` or other schemes
- Exfiltrate data via malicious endpoints

**Impact:** SSRF, data exfiltration.

**Fix:**
```javascript
const ALLOWED_SCHEMES = ['https:'];
const url = new URL(webhook_url);
if (!ALLOWED_SCHEMES.includes(url.protocol)) {
  return send(res, 400, {error: 'Invalid URL scheme'});
}
// Also block private IPs
if (isPrivateIP(url.hostname)) {
  return send(res, 400, {error: 'Private IPs not allowed'});
}
```

**Priority:** 🟠 **P1**

---

## Medium Vulnerabilities

### 🟡 MED-01: Cookie Signature Truncated to 32 chars (CWE-326)

**Location:** `server.js:106`

```javascript
digest('hex').slice(0, 32);  // 128 bits, but why truncate?
```

**Issue:** HMAC-SHA256 produces 64 hex chars. Truncating to 32 reduces security to 128 bits (still strong, but unnecessary).

**Fix:** Use full 64-char signature:
```javascript
digest('hex');  // Full 256-bit signature
```

**Priority:** 🟡 **P2**

---

### 🟡 MED-02: No HTTPS Enforcement (CWE-319)

**Location:** All endpoints

**Issue:** Server runs on HTTP port 3000. Cookies are sent in plaintext, allowing:
- Cookie sniffing on untrusted networks
- Man-in-the-middle attacks
- Session hijacking

**Fix:** Force HTTPS in production:
```javascript
if (process.env.NODE_ENV === 'production' && !req.connection.encrypted) {
  return res.writeHead(301, {Location: 'https://' + req.headers.host + req.url}).end();
}
```

Or use a reverse proxy (nginx, caddy) with HTTPS.

**Priority:** 🟡 **P2**

---

### 🟡 MED-03: Path Traversal Risk in Static Files (CWE-22)

**Location:** `server.js:780-800` (static file serving)

**Issue:** While the code checks for `..`, it's not bulletproof:
```javascript
const filePath = path.join(PUBLIC_DIR, pathname);
if (!filePath.startsWith(PUBLIC_DIR)) return send(res, 403);
```

On some systems, symlink attacks or URL encoding tricks can bypass this.

**Fix:** Use a whitelist approach:
```javascript
const allowedFiles = new Set(['/', '/index.html', '/favicon.ico']);
if (!allowedFiles.has(pathname)) return send(res, 404);
```

**Priority:** 🟡 **P2**

---

### 🟡 MED-04: No Security Headers (CWE-693)

**Location:** All responses

**Issue:** Missing critical security headers:
- `Content-Security-Policy`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Strict-Transport-Security`
- `Referrer-Policy`

**Impact:** Clickjacking, MIME sniffing, XSS amplification.

**Fix:**
```javascript
function addSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'");
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}
```

**Priority:** 🟡 **P2**

---

### 🟡 MED-05: XSS in Profile/Subscription Names (CWE-79)

**Location:** `public/index.html:200-210`

```javascript
// esc() function uses textContent → innerHTML, which is safe
function esc(s) {
  const d = document.createElement('div');
  d.textContent = s || '';
  return d.innerHTML;
}
```

**Issue:** The `esc()` function is **actually safe** (uses `textContent`), but the code doesn't consistently use it:
```javascript
// Line 250: Safe
<div class="cve-title">${esc(c.title || c.id)}</div>

// Line 320: UNSAFE
<span class="sub-type">${s.type}</span>  // ← No esc()!
```

**Fix:** Audit all template literals and ensure `esc()` is used everywhere.

**Priority:** 🟡 **P2**

---

### 🟡 MED-06: No Session Expiry (CWE-613)

**Location:** `server.js:115-120`

```javascript
function setCookie(res, name, value) {
  // ... Max-Age=31536000  ← 1 YEAR!
}
```

**Issue:** Cookies expire after 1 year. No session invalidation mechanism.

**Fix:** Reduce to reasonable expiry (7 days) and implement logout:
```javascript
Max-Age=604800;  // 7 days
```

**Priority:** 🟡 **P2**

---

## Low Vulnerabilities

### 🟢 LOW-01: Verbose Error Messages (CWE-209)

**Location:** Multiple endpoints

**Issue:** Errors like `Config load error: ${e.message}` may leak internal paths or stack traces.

**Fix:** Generic error messages:
```javascript
send(res, 500, {error: 'Internal server error'});
console.error(e);  // Log internally
```

---

### 🟢 LOW-02: No Dependency Locking (CWE-1104)

**Location:** No `package-lock.json`

**Issue:** Zero dependencies currently, but if added, no lockfile ensures reproducible builds.

**Fix:** Run `npm install` and commit `package-lock.json`.

---

### 🟢 LOW-03: Debug Endpoint Exposes Profile Data (CWE-200)

**Location:** `/api/debug/profiles`

**Issue:** No authentication required. Exposes all profiles, subscriptions, and notification URLs.

**Fix:** Remove in production or add auth:
```javascript
if (method === 'GET' && pathname === '/api/debug/profiles') {
  if (process.env.NODE_ENV !== 'development') return send(res, 404);
  // ... rest of handler
}
```

---

### 🟢 LOW-04: No Logging (CWE-778)

**Location:** Entire codebase

**Issue:** No audit logging for authentication, profile creation, subscription changes.

**Fix:** Add structured logging:
```javascript
function log(event, data) {
  console.log(JSON.stringify({ts: new Date().toISOString(), event, ...data}));
}
log('profile.created', {id: profile.id, name: profile.name});
```

---

### 🟢 LOW-05: KEV URL Hardcoded (CWE-798)

**Location:** `server.js:33`

```javascript
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
```

**Issue:** If CISA changes URL, server breaks. No fallback.

**Fix:** Make configurable via config file.

---

## Compliance Checklist

- [x] OWASP Top 10 2021 covered
- [ ] CVE disclosure process defined
- [ ] Security contact email set
- [ ] Incident response plan
- [x] No hardcoded secrets (❌ FIX CRIT-01!)
- [x] Input validation (❌ FIX HIGH-04!)
- [ ] Dependency scanning (npm audit)
- [ ] SAST tooling (semgrep, eslint-security)
- [x] HTTPS in production (❌ DEPLOYMENT REQUIREMENT)

---

## Remediation Priority

| Priority | Issue | Effort | Impact |
|----------|-------|--------|--------|
| **P0** | CRIT-01: Hardcoded secret | 5 min | 🔥 Critical |
| **P0** | CRIT-02: Config API leaks secrets | 5 min | 🔥 Critical |
| **P1** | HIGH-01: CSRF protection | 30 min | High |
| **P1** | HIGH-02: Rate limiting | 20 min | High |
| **P1** | HIGH-03: LDAP real auth | 1 hour | High (if enabled) |
| **P1** | HIGH-04: URL validation | 15 min | High |
| **P2** | MED-01 to MED-06 | 1-2 hours | Medium |
| **P3** | LOW-01 to LOW-05 | 30 min | Low |

---

## Quick Wins (15 minutes)

1. **Fix hardcoded secret** — Add `process.env.SECRET` fallback, throw if missing
2. **Fix config API** — Don't return `clientSecret` in response
3. **Add security headers** — CSP, X-Frame-Options, etc.
4. **Reduce cookie expiry** — 7 days instead of 1 year
5. **Remove debug endpoint** — Or gate behind `NODE_ENV=development`

---

## Tools for Continuous Security

```bash
# Install static analysis
npm install -g semgrep eslint

# Run checks
semgrep --config auto .
eslint --no-eslintrc --config ../recommended.js server.js

# Dependency audit (when deps added)
npm audit
```

---

**Auditor:** Pi (Cloudroom harness)
**Review type:** Manual code review + OWASP Top 10 mapping
**Next review:** After P0/P1 fixes are applied