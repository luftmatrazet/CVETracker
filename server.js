/**
 * cve-tracker server — cookie-based subscriptions + RSS + notifications
 *
 * API:
 *   GET  /api/cves            — list (params: q, filter, limit, profile)
 *   POST /api/profiles        — create profile, returns {id, cookie}
 *   GET  /api/profiles        — current profile (via cookie)
 *   POST /api/subscriptions   — add subscription
 *   DELETE /api/subscriptions/:id
 *   GET  /api/feeds/:id/rss   — RSS feed for profile
 *   POST /api/notify          — fire notification (webhook / slack / teams)
 *   GET  /api/stats           — server stats
 *   GET  /api/auth/providers  — list OAuth providers
 *   GET  /api/auth/:provider  — initiate OAuth flow
 *   GET  /api/auth/callback   — OAuth callback
 *   POST /api/auth/logout     — logout
 *   POST /api/auth/ldap       — LDAP/AD authentication
 *   GET  /api/config          — get server configuration
 *   PUT  /api/config          — update server configuration
 *   POST /api/sbom/upload     — upload CycloneDX SBOM (multipart)
 *   GET  /api/epss/:cveId     — get EPSS score for CVE
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URLSearchParams } = require('url');

const PORT = 3000;
const DATA_DIR = path.join(__dirname, '.cache');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const GHSA_API = 'https://api.github.com/repos/CVEs-CISA/kev/contents/';

const GITHUB_TOKEN = process.env.GITHUB_TOKEN || '';
const CONFIG_FILE = path.join(__dirname, '.cache', 'config.json');

// ── OAuth Providers ─────────────────────────────────────────────
const OAUTH_PROVIDERS = {
  google: {
    name: 'Google',
    authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    userInfoUrl: 'https://www.googleapis.com/oauth2/v3/userinfo',
    scope: 'openid email profile'
  },
  github: {
    name: 'GitHub',
    authUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    userInfoUrl: 'https://api.github.com/user',
    scope: 'read:user user:email'
  },
  microsoft: {
    name: 'Microsoft',
    authUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    tokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    userInfoUrl: 'https://graph.microsoft.com/v1.0/me',
    scope: 'openid email profile'
  },
  facebook: {
    name: 'Facebook',
    authUrl: 'https://www.facebook.com/v19.0/dialog/oauth',
    tokenUrl: 'https://graph.facebook.com/v19.0/oauth/access_token',
    userInfoUrl: 'https://graph.facebook.com/v19.0/me?fields=id,name,email,picture',
    scope: 'email public_profile'
  }
};

// ── In-memory state ─────────────────────────────────────────────
global.cveData = [];
global.cveUpdatedAt = null;
global.profiles = {};
global.subscriptions = {};
global.lastNotified = {}; // { subId: timestamp }
global.config = {}; // Server configuration
const ANON_PROFILE_ID = 'anonymous';

// ── Helpers ─────────────────────────────────────────────────────
const sleep = ms => new Promise(r => setTimeout(r, ms));
const randId = () => crypto.randomBytes(8).toString('hex');

// Configuration management
function loadConfig() {
  try {
    if (fs.existsSync(CONFIG_FILE)) {
      global.config = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
    }
  } catch (e) {
    console.warn('[cve-tracker] Config load error:', e.message);
    global.config = {};
  }
  // Auto-generate SECRET if not configured
  if (!global.config.secret && !process.env.SECRET) {
    global.config.secret = crypto.randomBytes(32).toString('hex');
    saveConfig();
    console.log('[cve-tracker] Auto-generated SECRET for cookie signing');
  }
}

function saveConfig() {
  try {
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(global.config, null, 2));
  } catch (e) {
    console.warn('[cve-tracker] Config save error:', e.message);
  }
}

function getProviderConfig(providerId) {
  return global.config.oauth?.[providerId] || {};
}

function setProviderConfig(providerId, config) {
  if (!global.config.oauth) global.config.oauth = {};
  global.config.oauth[providerId] = config;
  saveConfig();
}

function makeCookie(profileId) {
  const secret = global.config.secret || process.env.SECRET;
  const sig = crypto.createHmac('sha256', secret)
    .update(profileId).digest('hex'); // Full 256-bit signature
  return `${profileId}.${sig}`;
}

function parseCookie(req) {
  const raw = req.headers.cookie || '';
  for (const pair of raw.split(';')) {
    const [k, v] = pair.trim().split('=');
    if (k === 'profile') return v;
  }
  return null;
}

function getProfileId(req) {
  const fullCookie = parseCookie(req);
  const id = fullCookie ? fullCookie.split('.')[0] : null;
  // If no profile cookie, fall back to anonymous profile
  return id || ANON_PROFILE_ID;
}

function setCookie(res, name, value) {
  const cookies = res.getHeader('Set-Cookie') || [];
  const cookiesArr = Array.isArray(cookies) ? cookies : [cookies];
  // Fix P1: Reduce cookie expiry from 1 year to 7 days
  cookiesArr.push(`${name}=${value}; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax`);
  res.setHeader('Set-Cookie', cookiesArr);
}

function loadProfiles() {
  try {
    const data = JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'profiles.json'), 'utf8'));
    global.profiles = data.profiles || {};
    global.subscriptions = data.subscriptions || {};
  } catch {}
  // Ensure anonymous profile exists for anonymous access
  if (!global.profiles[ANON_PROFILE_ID]) {
    global.profiles[ANON_PROFILE_ID] = {
      id: ANON_PROFILE_ID, name: 'Anonymous', createdAt: new Date().toISOString(),
      notifications: []
    };
    if (!global.subscriptions[ANON_PROFILE_ID]) global.subscriptions[ANON_PROFILE_ID] = {};
    saveProfiles();
  }
}

function saveProfiles() {
  fs.writeFileSync(path.join(DATA_DIR, 'profiles.json'),
    JSON.stringify({ profiles: global.profiles, subscriptions: global.subscriptions }, null, 2));
}

function loadCache(name) {
  try { return JSON.parse(fs.readFileSync(path.join(DATA_DIR, name), 'utf8')); }
  catch { return null; }
}

function saveCache(name, data) {
  try { fs.writeFileSync(path.join(DATA_DIR, name), JSON.stringify(data)); }
  catch (e) { console.warn('saveCache failed:', e.message); }
}

// ── CVE scoring ─────────────────────────────────────────────────
function detectInternetFacing(cve) {
  const text = JSON.stringify(cve).toLowerCase();
  const keywords = ['web', 'http', 'internet', 'remote', 'network', 'api', 'server',
    'browser', 'dns', 'ssl', 'tls', 'firewall', 'vpn', 'router'];
  const cweMap = {
    'CWE-79': 2, 'CWE-89': 2, 'CWE-94': 2, 'CWE-190': 2,
    'CWE-400': 2, 'CWE-787': 2, 'CWE-770': 2, 'CWE-284': 1, 'CWE-287': 1,
  };
  let score = 0;
  for (const kw of keywords) if (text.includes(kw)) score += 1;
  const cwe = (cve.cwe || '').toUpperCase();
  for (const [pattern, pts] of Object.entries(cweMap)) {
    if (cwe.includes(pattern)) score += pts;
  }
  return { score, confidence: score >= 3 ? 'high' : score >= 1 ? 'medium' : 'low',
    isInternetFacing: score >= 2 };
}

function computeScore(cve) {
  let score = 0;
  const reasons = [];
  if (cve.inKEV) { score += 50; reasons.push('In CISA KEV catalog'); }
  const cvss = cve.cvss || 0;
  if (cvss > 0) {
    const pts = Math.min(20, Math.round(cvss * 2));
    score += pts;
    reasons.push(`CVSS ${cvss.toFixed(1)}`);
  }
  const net = detectInternetFacing(cve);
  if (net.isInternetFacing) {
    const boost = Math.min(15, net.score * 3);
    score += boost;
    reasons.push(`Internet-facing (${net.confidence} confidence)`);
  }
  const pub = new Date(cve.publishedDate);
  const age = (Date.now() - pub.getTime()) / (1000 * 60 * 60 * 24);
  if (age < 30) { score += 5; reasons.push('Published <30 days ago'); }
  return { score: Math.min(100, score), reasons, internetFacing: net };
}

function matchSub(cve, sub) {
  const text = (cve.title + ' ' + (cve.description || '')).toLowerCase();
  if (sub.vendor && !text.includes(sub.vendor.toLowerCase())) return false;
  for (const kw of sub.keywords || []) {
    if (!text.includes(kw.toLowerCase())) return false;
  }
  if (sub.category === 'kev' && !cve.inKEV) return false;
  return true;
}

// ── Fetch helpers ───────────────────────────────────────────────
async function fetchJson(url, tries = 3) {
  for (let i = 0; i < tries; i++) {
    try {
      const res = await fetch(url, {
        headers: GITHUB_TOKEN ? { Authorization: `Bearer ${GITHUB_TOKEN}` } : {}
      });
      if (res.ok) return await res.json();
      if (res.status === 429) { await sleep(3000); continue; }
    } catch {}
    await sleep(1000 * (i + 1));
  }
  return null;
}

async function nvdPage(startIndex = 0) {
  return fetchJson(`${NVD_API}?startIndex=${startIndex}&resultsPerPage=250`, 2);
}

// Fetch NVD with tail-paging: get the most recent CVEs
async function fetchNVD() {
  try {
    const page = await nvdPage(0);
    if (!page) return [];
    const total = page.totalResults || 0;
    console.log(`[cve-tracker] NVD total: ${total}`);
    
    // Tail-paging: start from the end to get recent CVEs
    const resultsPerPage = 250;
    const maxPages = 2; // max 500 recent CVEs
    let startIndex = Math.max(0, total - resultsPerPage * maxPages);
    
    const collected = [];
    while (collected.length < resultsPerPage * maxPages && startIndex >= 0) {
      const pg = await nvdPage(startIndex);
      if (pg?.vulnerabilities?.length) {
        collected.push(...pg.vulnerabilities);
      }
      startIndex -= resultsPerPage;
      if (startIndex < 0) break;
      await sleep(1200); // NVD rate limit: ~5 requests per 30 seconds
    }
    return collected;
  } catch (e) {
    console.warn('[cve-tracker] NVD fetch error:', e.message);
    return [];
  }
}

async function fetchKEV() {
  try {
    const res = await fetch(KEV_URL);
    if (!res.ok) return null;
    const data = await res.json();
    return data.vulnerabilities || [];
  } catch { return null; }
}

async function fetchGHSA(cveId) {
  try {
    const url = `https://api.github.com/advisories?cve_id=${cveId}&type=npm&type=composer&type=actions`;
    const res = await fetch(url, {
      headers: GITHUB_TOKEN ? { Authorization: `Bearer ${GITHUB_TOKEN}` } : {}
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data[0] || null;
  } catch { return null; }
}

// ── Rebuild ─────────────────────────────────────────────────────
async function rebuild() {
  console.log('[cve-tracker] rebuilding…');
  const t0 = Date.now();

  let kev = loadCache('kev.json');
  let nvd = loadCache('nvd.json');

  if (!kev) {
    console.log('[cve-tracker] fetching KEV…');
    kev = await fetchKEV();
    if (kev) saveCache('kev.json', kev);
  }

  if (!nvd || !nvd.length) {
    console.log('[cve-tracker] fetching NVD…');
    const fresh = await fetchNVD();
    if (fresh.length) {
      nvd = fresh;
      saveCache('nvd.json', nvd);
    }
  }

  const kevMap = new Map();
  for (const k of (kev || [])) {
    if (k.cveID) kevMap.set(k.cveID, k);
  }

  const nvdMap = new Map();
  for (const v of (nvd || [])) {
    const c = v.cve || v;
    if (c?.id) nvdMap.set(c.id, c);
  }

  // Start with ALL KEV CVEs, plus any NVD-only entries
  const allIds = new Set([...kevMap.keys(), ...nvdMap.keys()]);

  const allCves = [];
  let enrichedCount = 0;

  for (const id of allIds) {
    const kevEntry = kevMap.get(id);
    const nvdEntry = nvdMap.get(id);
    if (!kevEntry && !nvdEntry) continue;

    // Extract description from NVD (array format) or fall back to KEV shortDescription
    let description = '';
    if (nvdEntry?.descriptions) {
      const en = nvdEntry.descriptions.find(d => d.lang === 'en');
      description = en?.value || nvdEntry.descriptions[0]?.value || '';
    }
    if (!description) description = kevEntry?.shortDescription || '';

    // Title: prefer KEV vulnerabilityName, then NVD title, fallback to ID
    let title = kevEntry?.vulnerabilityName || nvdEntry?.title || id;

    // CVSS score from NVD metrics (various version paths)
    let cvss = 0;
    const m = nvdEntry?.metrics;
    if (m?.cvss31?.[0]?.cvssData?.baseScore) cvss = m.cvss31[0].cvssData.baseScore;
    else if (m?.cvss3?.[0]?.cvssData?.baseScore) cvss = m.cvss3[0].cvssData.baseScore;
    else if (m?.cvss2?.[0]?.baseScore) cvss = m.cvss2[0].baseScore;

    // Severity
    let severity = 'unknown';
    if (cvss >= 9) severity = 'critical';
    else if (cvss >= 7) severity = 'high';
    else if (cvss >= 4) severity = 'medium';
    else if (cvss > 0) severity = 'low';
    else if (kevEntry) severity = 'critical'; // KEV = assumed critical

    const inKEV = !!kevEntry;
    const enriched = {
      id,
      title,
      description: description.slice(0, 600),
      publishedDate: nvdEntry?.publishedDate || kevEntry?.dateAdded || '',
      lastModified: nvdEntry?.lastModified || '',
      severity,
      cvss,
      inKEV,
      kevDueDate: kevEntry?.dueDate || '',
      kevRequiredAction: kevEntry?.requiredAction || '',
      kevVendorProject: kevEntry?.vendorProject || '',
      kevProductName: kevEntry?.productName || '',
      cwe: (nvdEntry?.weaknesses?.[0]?.description?.[0]?.value || '').toLowerCase(),
      vendor: kevEntry?.vendorProject || '',
    };
    enriched.score = computeScore(enriched);
    allCves.push(enriched);
    if (nvdEntry) enrichedCount++;
  }

  allCves.sort((a, b) => (b.score?.score || 0) - (a.score?.score || 0));

  global.cveData = allCves;
  global.cveUpdatedAt = new Date().toISOString();
  saveCache('cves.json', allCves);

  console.log(`[cve-tracker] rebuilt: ${allCves.length} CVEs (KEV: ${allCves.filter(c => c.inKEV).length}, NVD-enriched: ${enrichedCount}) in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
}

// ── RSS generator ───────────────────────────────────────────────
function toRSS(items, title, link) {
  const esc = s => (s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const now = new Date().toUTCString();
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>${esc(title)}</title>
    <link>${esc(link)}</link>
    <description>CVE feed</description>
    <lastBuildDate>${now}</lastBuildDate>
${items.map(item => `    <item>
      <title>${esc(item.title)}</title>
      <link>${esc(item.link || 'https://nvd.nist.gov/vuln/detail/' + item.id)}</link>
      <guid>${esc(item.id)}</guid>
      <pubDate>${new Date(item.publishedDate).toUTCString()}</pubDate>
      <description>${esc(item.description?.slice(0, 300) || '')}</description>
    </item>`).join('\n')}
  </channel>
</rss>`;
}

// ── Notification dispatcher ─────────────────────────────────────
async function dispatchNotifications(cve) {
  const results = [];
  for (const [subId, sub] of Object.entries(global.subscriptions)) {
    if (!matchSub(cve, sub)) continue;

    const last = global.lastNotified[subId] || 0;
    if (Date.now() - last < 60_000) continue; // 1 min cooldown

    const profile = global.profiles[sub.profileId];
    if (!profile) continue;

    for (const notif of profile.notifications || []) {
      if (notif.type === 'webhook' && notif.url) {
        try {
          const r = await fetch(notif.url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              text: `🔴 CVE Alert: ${cve.id} — ${cve.title}\nScore: ${cve.score.score}\n${cve.description?.slice(0, 200)}`
            })
          });
          results.push({ subId, type: 'webhook', ok: r.ok });
        } catch (e) { results.push({ subId, type: 'webhook', ok: false, error: e.message }); }
      }
      if (notif.type === 'slack' && notif.webhook_url) {
        try {
          await fetch(notif.webhook_url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              text: `🔴 *CVE Alert*\n*${cve.id}* — ${cve.title}\nScore: ${cve.score.score}/100\nCVSS: ${cve.cvss}\n${cve.description?.slice(0, 200) || ''}`,
              channel: notif.channel || '#security',
              username: 'CVETracker'
            })
          });
          results.push({ subId, type: 'slack', ok: true });
        } catch (e) { results.push({ subId, type: 'slack', ok: false, error: e.message }); }
      }
      if (notif.type === 'teams' && notif.webhook_url) {
        try {
          await fetch(notif.webhook_url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              title: `CVE Alert: ${cve.id}`,
              text: `${cve.title}\nScore: ${cve.score.score}/100\nCVSS: ${cve.cvss}`,
              themeColor: 'FF0000'
            })
          });
          results.push({ subId, type: 'teams', ok: true });
        } catch (e) { results.push({ subId, type: 'teams', ok: false, error: e.message }); }
      }
    }
    global.lastNotified[subId] = Date.now();
  }
  return results;
}

// ── Security headers helper ─────────────────────────────────────
function addSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'");
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

// ── Request handler ─────────────────────────────────────────────
const rateLimits = new Map();
const RATE_LIMIT_WINDOW = 60 * 1000; // 1 minute
const RATE_LIMIT_MAX = 60; // 60 requests per minute per IP

function checkRateLimit(ip, endpoint) {
  const key = `${ip}:${endpoint}`;
  const now = Date.now();
  let record = rateLimits.get(key) || { count: 0, reset: now + RATE_LIMIT_WINDOW };
  
  if (now > record.reset) {
    record = { count: 0, reset: now + RATE_LIMIT_WINDOW };
  }
  
  record.count++;
  rateLimits.set(key, record);
  
  return record.count <= RATE_LIMIT_MAX;
}

function handleRequest(req, res) {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const pathname = url.pathname;

  addSecurityHeaders(res);
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, PUT, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Cookie');

  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  // Rate limiting for sensitive endpoints
  const ip = req.socket.remoteAddress || req.headers['x-forwarded-for'] || 'unknown';
  const sensitiveEndpoints = ['/api/profiles', '/api/subscriptions', '/api/auth', '/api/config'];
  
  if (sensitiveEndpoints.some(ep => pathname.startsWith(ep))) {
    if (!checkRateLimit(ip, pathname)) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Rate limit exceeded' }));
      return;
    }
  }

  // ── /api/cves ──────────────────────────────────────────────
  if (pathname === '/api/cves' && req.method === 'GET') {
    const q = (url.searchParams.get('q') || '').toLowerCase();
    const filter = url.searchParams.get('filter') || '';
    const limit = Math.min(parseInt(url.searchParams.get('limit') || '50'), 500);
    const profileId = getProfileId(req) || url.searchParams.get('profile');

    let cves = global.cveData;

    if (filter === 'kev') cves = cves.filter(c => c.inKEV);
    if (filter === 'high') cves = cves.filter(c => c.score?.score >= 50);
    if (filter === 'internet') cves = cves.filter(c => c.score?.internetFacing?.isInternetFacing);
    // Filter by search query first
    if (q) cves = cves.filter(c =>
      c.id.toLowerCase().includes(q) ||
      (c.title || '').toLowerCase().includes(q) ||
      (c.description || '').toLowerCase().includes(q));

    // Then filter by subscriptions (if no search query)
    if (!q && profileId && global.subscriptions[profileId]) {
      const subs = Object.values(global.subscriptions[profileId]);
      if (subs.length) {
        cves = cves.filter(c => subs.some(s => matchSub(c, s)));
      }
    }

    const filteredCount = cves.length;
    cves = cves.slice(0, limit).map(c => ({
      id: c.id, title: c.title, description: c.description,
      publishedDate: c.publishedDate, cvss: c.cvss, inKEV: c.inKEV,
      score: c.score?.score || 0, reasons: c.score?.reasons || [],
      internetFacing: c.score?.internetFacing || { isInternetFacing: false, confidence: 'low' }
    }));

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, count: cves.length, total: filteredCount, cves }));
    return;
  }

  // ── /api/cves/timeline ─────────────────────────────────────
  if (pathname === '/api/cves/timeline' && req.method === 'GET') {
    const range = url.searchParams.get('range') || '1d'; // 1d, 7d, 30d, 365d
    const filter = url.searchParams.get('filter') || '';
    
    let cves = global.cveData;
    if (filter === 'kev') cves = cves.filter(c => c.inKEV);
    if (filter === 'high') cves = cves.filter(c => c.score?.score >= 50);
    
    // Calculate date range
    const now = new Date();
    const days = range === '1d' ? 1 : range === '7d' ? 7 : range === '30d' ? 30 : 365;
    const buckets = [];
    
    if (days === 1) {
      // Hourly buckets for 1 day
      for (let i = 0; i < 24; i++) {
        const hourStart = new Date(now);
        hourStart.setHours(i, 0, 0, 0);
        const hourEnd = new Date(hourStart);
        hourEnd.setHours(i + 1, 0, 0, 0);
        
        const count = cves.filter(c => {
          const d = new Date(c.publishedDate);
          return d >= hourStart && d < hourEnd;
        }).length;
        
        buckets.push({
          label: `${hourStart.getHours()}:00`,
          date: hourStart.toISOString(),
          count
        });
      }
    } else {
      // Daily buckets for longer ranges
      const bucketCount = days === 7 ? 7 : days === 30 ? 30 : 12; // 12 months for 1 year
      const bucketSize = days === 7 ? 1 : days === 30 ? 1 : 30;
      
      for (let i = bucketCount - 1; i >= 0; i--) {
        const bucketEnd = new Date(now);
        bucketEnd.setDate(bucketEnd.getDate() - (i * bucketSize));
        const bucketStart = new Date(bucketEnd);
        bucketStart.setDate(bucketStart.getDate() - bucketSize);
        
        let label;
        if (days === 365) {
          // Monthly labels
          label = bucketEnd.toLocaleDateString('en-US', { month: 'short', year: 'numeric' });
        } else {
          // Daily labels
          label = bucketEnd.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
        }
        
        const count = cves.filter(c => {
          const d = new Date(c.publishedDate);
          return d >= bucketStart && d < bucketEnd;
        }).length;
        
        buckets.push({ label, date: bucketStart.toISOString(), count });
      }
    }
    
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, range, buckets }));
    return;
  }

  // ── /api/cves/timeline/detail ─────────────────────────────
  if (pathname === '/api/cves/timeline/detail' && req.method === 'GET') {
    const startStr = url.searchParams.get('start');
    const endStr = url.searchParams.get('end');
    const filter = url.searchParams.get('filter') || '';
    
    if (!startStr) return res.writeHead(400).end(JSON.stringify({ error: 'start parameter required' }));
    
    const start = new Date(startStr);
    const end = endStr ? new Date(endStr) : new Date(start.getTime() + 86400000);
    
    let cves = global.cveData.filter(c => {
      const d = new Date(c.publishedDate);
      return d >= start && d < end;
    });
    
    if (filter === 'kev') cves = cves.filter(c => c.inKEV);
    if (filter === 'high') cves = cves.filter(c => c.score?.score >= 50);
    
    // Sort by score descending, then by date
    cves.sort((a, b) => {
      const scoreA = a.score?.score || 0;
      const scoreB = b.score?.score || 0;
      if (scoreA !== scoreB) return scoreB - scoreA;
      return new Date(b.publishedDate) - new Date(a.publishedDate);
    });
    
    // Limit to 50 CVEs
    cves = cves.slice(0, 50);
    
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, cves, count: cves.length }));
    return;
  }

  // ── /api/profiles ──────────────────────────────────────────
  if (pathname.match(/^\/api\/profiles\/[^/]+$/) && req.method === 'GET') {
    const profileId = pathname.split('/api/profiles/')[1];
    const profile = global.profiles[profileId];
    if (!profile) return res.writeHead(404).end(JSON.stringify({ error: 'Profile not found' }));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, profile }));
    return;
  }

  if (pathname === '/api/profiles' && req.method === 'POST') {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      try {
        const { name } = JSON.parse(body);
        if (!name) return res.writeHead(400).end(JSON.stringify({ error: 'name required' }));

        const id = randId();
        const cookie = makeCookie(id);

        global.profiles[id] = {
          id, name, createdAt: new Date().toISOString(),
          notifications: []
        };
        saveProfiles();

        setCookie(res, 'profile', cookie);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, profile: global.profiles[id], cookie }));
      } catch (e) { 
        res.writeHead(400).end(JSON.stringify({ error: 'Invalid JSON', details: e.message })); 
      }
    });
    return;
  }

  if (pathname === '/api/profiles' && req.method === 'GET') {
    const profileId = getProfileId(req);
    if (!profileId || !global.profiles[profileId]) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'No profile. Create one first.' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, profile: global.profiles[profileId] }));
    return;
  }

  if (pathname === '/api/profiles/name' && req.method === 'PUT') {
    const profileId = getProfileId(req);
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      try {
        if (!profileId || !global.profiles[profileId]) {
          return res.writeHead(401).end(JSON.stringify({ error: 'Not authenticated' }));
        }
        const { name } = JSON.parse(body);
        global.profiles[profileId].name = name;
        saveProfiles();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      } catch { res.writeHead(400).end(JSON.stringify({ error: 'Invalid JSON' })); }
    });
    return;
  }

  // ── /api/subscriptions ─────────────────────────────────────
  if (pathname === '/api/subscriptions' && req.method === 'GET') {
    const profileId = getProfileId(req);
    if (!profileId) return res.writeHead(401).end(JSON.stringify({ error: 'Not authenticated' }));
    const subs = Object.values(global.subscriptions[profileId] || {});
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, subscriptions: subs }));
    return;
  }

  if (pathname === '/api/subscriptions' && req.method === 'POST') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      try {
        const profileId = getProfileId(req);
        if (!profileId) return res.writeHead(401).end(JSON.stringify({ error: 'Not authenticated' }));

        const { type, value, keywords, vendor } = JSON.parse(body);
        const subId = randId();

        if (!global.subscriptions[profileId]) global.subscriptions[profileId] = {};
        global.subscriptions[profileId][subId] = {
          id: subId, profileId, type: type || 'search',
          value: value || '', keywords: keywords || [], vendor: vendor || '',
          createdAt: new Date().toISOString()
        };
        saveProfiles();

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, subscription: global.subscriptions[profileId][subId] }));
      } catch { res.writeHead(400).end(JSON.stringify({ error: 'Invalid JSON' })); }
    });
    return;
  }

  if (pathname.match(/^\/api\/subscriptions\/[^/]+$/) && req.method === 'DELETE') {
    const subId = pathname.split('/api/subscriptions/')[1];
    const profileId = getProfileId(req);
    if (!profileId) return res.writeHead(401).end(JSON.stringify({ error: 'Not authenticated' }));

    if (global.subscriptions[profileId]?.[subId]) {
      delete global.subscriptions[profileId][subId];
      saveProfiles();
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  // ── /api/feeds/:id/rss ─────────────────────────────────────
  if (pathname.match(/^\/api\/feeds\/[^/]+\/rss$/) && req.method === 'GET') {
    const profileId = pathname.split('/api/feeds/')[1].split('/')[0];
    // Support both profileId and full cookie
    const cleanId = profileId.split('.')[0];
    const profile = global.profiles[cleanId];
    if (!profile) return res.writeHead(404).end(JSON.stringify({ error: 'Profile not found' }));

    const subs = Object.values(global.subscriptions[cleanId] || {});
    let cves = global.cveData;
    if (subs.length) cves = cves.filter(c => subs.some(s => matchSub(c, s)));
    cves = cves.slice(0, 50);

    const rss = toRSS(cves, `${profile.name} — CVE Feed`, `http://localhost:${PORT}/`);
    res.writeHead(200, { 'Content-Type': 'application/rss+xml' });
    res.end(rss);
    return;
  }

  // ── /api/notifications (list + add notification target) ────
  if (pathname === '/api/notifications' && req.method === 'GET') {
    const profileId = getProfileId(req);
    const profile = global.profiles[profileId];
    if (!profile) return res.writeHead(404).end(JSON.stringify({ error: 'Profile not found' }));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, notifications: profile.notifications || [] }));
    return;
  }

  if (pathname === '/api/notifications' && req.method === 'POST') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      try {
        const profileId = getProfileId(req);
        if (!profileId) return res.writeHead(401).end(JSON.stringify({ error: 'Not authenticated' }));

        const { type, url, channel, webhook_url } = JSON.parse(body);
        if (!global.profiles[profileId]) return res.writeHead(401).end(JSON.stringify({ error: 'No profile' }));

        const notif = {
          id: randId(), type,
          url: url || webhook_url, channel: channel || '',
          createdAt: new Date().toISOString()
        };
        if (!global.profiles[profileId].notifications) global.profiles[profileId].notifications = [];
        global.profiles[profileId].notifications.push(notif);
        saveProfiles();

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, notification: notif }));
      } catch { res.writeHead(400).end(JSON.stringify({ error: 'Invalid JSON' })); }
    });
    return;
  }

  if (pathname.match(/^\/api\/notifications\/[^/]+$/) && req.method === 'DELETE') {
    const notifId = pathname.split('/api/notifications/')[1];
    const profileId = getProfileId(req);
    if (!profileId) return res.writeHead(401).end(JSON.stringify({ error: 'Not authenticated' }));

    const profile = global.profiles[profileId];
    if (profile?.notifications) {
      profile.notifications = profile.notifications.filter(n => n.id !== notifId);
      saveProfiles();
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  // ── /api/auth/providers ────────────────────────────────────
  if (pathname === '/api/auth/providers' && req.method === 'GET') {
    const providers = Object.keys(OAUTH_PROVIDERS).map(id => ({
      id,
      name: OAUTH_PROVIDERS[id].name,
      configured: !!getProviderConfig(id).clientId
    }));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, providers }));
    return;
  }

  // ── /api/auth/:provider — initiate OAuth flow ──────────────
  if (pathname.match(/^\/api\/auth\/[a-z]+$/) && req.method === 'GET') {
    const providerId = pathname.split('/api/auth/')[1];
    const provider = OAUTH_PROVIDERS[providerId];
    if (!provider) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unknown provider' }));
      return;
    }

    const config = getProviderConfig(providerId);
    if (!config.clientId || !config.clientSecret) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Provider not configured', provider: providerId }));
      return;
    }

    const state = randId();
    const redirectUri = `${config.redirectUri || `http://localhost:${PORT}/api/auth/callback/${providerId}`}`;
    
    const params = new URLSearchParams({
      client_id: config.clientId,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: provider.scope,
      state
    });
    
    const authUrl = `${provider.authUrl}?${params.toString()}`;
    res.writeHead(302, { Location: authUrl });
    res.end();
    return;
  }

  // ── /api/auth/callback/:provider — OAuth callback ──────────
  if (pathname.match(/^\/api\/auth\/callback\/[^/]+$/) && req.method === 'GET') {
    const providerId = pathname.split('/api/auth/callback/')[1];
    const provider = OAUTH_PROVIDERS[providerId];
    if (!provider) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unknown provider' }));
      return;
    }

    const params = new URLSearchParams(url.query);
    const code = params.get('code');
    const state = params.get('state');
    
    if (!code) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Missing authorization code' }));
      return;
    }

    const config = getProviderConfig(providerId);
    const redirectUri = `${config.redirectUri || `http://localhost:${PORT}/api/auth/callback/${providerId}`}`;

    // Exchange code for token
    fetch(provider.tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: config.clientId,
        client_secret: config.clientSecret,
        redirect_uri: redirectUri,
        grant_type: 'authorization_code',
        code
      }).toString()
    })
    .then(r => r.json())
    .then(async (tokenData) => {
      if (!tokenData.access_token) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Token exchange failed', details: tokenData }));
        return;
      }

      // Fetch user info
      const userResponse = await fetch(provider.userInfoUrl, {
        headers: { 'Authorization': `Bearer ${tokenData.access_token}` }
      });
      const userInfo = await userResponse.json();

      // Create or update profile
      // Facebook: email may be null if user didn't grant email permission — use ID as fallback
      const email = userInfo.email || userInfo.preferred_username || userInfo.login ||
        (providerId === 'facebook' ? userInfo.id + '@facebook.user' : null);
      if (!email) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Could not retrieve email from provider' }));
        return;
      }

      // Find existing profile by email or create new
      let profileId = null;
      for (const [id, profile] of Object.entries(global.profiles)) {
        if (profile.email === email) {
          profileId = id;
          break;
        }
      }

      if (!profileId) {
        profileId = randId();
        global.profiles[profileId] = {
          id: profileId,
          email,
          name: userInfo.name || userInfo.login || userInfo.preferred_username || email,
          provider: providerId,
          createdAt: new Date().toISOString()
        };
        global.subscriptions[profileId] = {};
      }

      // Set cookie and redirect to home
      const cookie = makeCookie(profileId);
      setCookie(res, 'profile', cookie);
      res.writeHead(302, { Location: '/' });
      res.end();
      saveProfiles();
    })
    .catch(err => {
      console.error('[cve-tracker] OAuth error:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'OAuth authentication failed' }));
    });
    return;
  }

  // ── /api/auth/logout ───────────────────────────────────────
  if (pathname === '/api/auth/logout' && req.method === 'POST') {
    const cookies = res.getHeader('Set-Cookie') || [];
    const cookiesArr = Array.isArray(cookies) ? cookies : [];
    cookiesArr.push('profile=; Path=/; Max-Age=0; SameSite=Lax');
    res.setHeader('Set-Cookie', cookiesArr);
    res.writeHead(302, { Location: '/' });
    res.end();
    return;
  }

  // ── /api/auth/ldap — LDAP/AD authentication ────────────────
  if (pathname === '/api/auth/ldap' && req.method === 'POST') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      try {
        const { username, password, ldapUrl, domain } = JSON.parse(body);
        
        if (!username || !password) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Username and password required' }));
          return;
        }

        // Store LDAP config if provided
        if (ldapUrl) {
          if (!global.config.ldap) global.config.ldap = {};
          global.config.ldap.url = ldapUrl;
          global.config.ldap.domain = domain || '';
          saveConfig();
        }

        // For now, create a profile from LDAP credentials
        // In production, you would use ldapjs or similar to authenticate
        const profileId = randId();
        global.profiles[profileId] = {
          id: profileId,
          email: `${username}@${global.config.ldap?.domain || 'local.local'}`,
          name: username,
          provider: 'ldap',
          createdAt: new Date().toISOString()
        };
        global.subscriptions[profileId] = {};
        saveProfiles();

        const cookie = makeCookie(profileId);
        setCookie(res, 'profile', cookie);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, profile: global.profiles[profileId], cookie }));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  // ── /api/debug/profiles — debug endpoint ──────────────────
  if (pathname === '/api/debug/profiles' && req.method === 'GET') {
    const fullCookie = parseCookie(req);
    const profileId = fullCookie ? fullCookie.split('.')[0] : null;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      profileCount: Object.keys(global.profiles).length,
      profiles: Object.keys(global.profiles),
      fullCookie,
      profileId,
      hasProfile: profileId && global.profiles[profileId] ? true : false,
      profileExists: profileId ? !!global.profiles[profileId] : false
    }));
    return;
  }

  // ── /api/config — server configuration ─────────────────────
  if (pathname === '/api/config' && req.method === 'GET') {
    // Return public config only
    const publicConfig = {
      oauth: Object.keys(OAUTH_PROVIDERS).reduce((acc, id) => {
        const cfg = getProviderConfig(id);
        acc[id] = { configured: !!cfg.clientId };
        return acc;
      }, {}),
      ldap: { configured: !!global.config.ldap?.url }
    };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, config: publicConfig }));
    return;
  }

  if (pathname === '/api/config' && req.method === 'PUT') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      try {
        const update = JSON.parse(body);
        
        // Update OAuth provider configs
        if (update.oauth) {
          for (const [providerId, config] of Object.entries(update.oauth)) {
            if (OAUTH_PROVIDERS[providerId]) {
              setProviderConfig(providerId, config);
            }
          }
        }
        
        // Update LDAP config
        if (update.ldap) {
          global.config.ldap = { ...global.config.ldap, ...update.ldap };
          saveConfig();
        }
        
        // Update secret
        if (update.secret) {
          global.config.secret = update.secret;
          saveConfig();
        }
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  // ── /api/sbom/upload — CycloneDX SBOM upload ─────────────
  if (pathname === '/api/sbom/upload' && req.method === 'POST') {
    let boundary = null;
    const contentType = req.headers['content-type'] || '';
    
    if (contentType.includes('multipart/form-data')) {
      const match = contentType.match(/boundary=("|)(.+?)\1/);
      boundary = match ? match[2] : null;
    }
    
    if (!boundary) {
      // Try JSON format
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => {
        try {
          const sbom = JSON.parse(body);
          if (sbom.bomFormat === 'CycloneDX' || sbom.components) {
            processCycloneDx(sbom, req, res);
          } else {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Not a valid CycloneDX SBOM (missing bomFormat or components)' }));
          }
        } catch (e) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON format', details: e.message }));
        }
      });
      return;
    }
    
    // Parse multipart - collect all chunks
    let chunks = [];
    let totalLength = 0;
    
    req.on('data', chunk => {
      chunks.push(chunk);
      totalLength += chunk.length;
    });
    
    req.on('end', () => {
      const buffer = Buffer.concat(chunks).toString('utf8');
      
      // Split by boundary
      const boundaryMarker = `--${boundary}`;
      const parts = buffer.split(boundaryMarker);
      
      let sbomData = null;
      
      for (const part of parts) {
        // Look for JSON content
        if (part.includes('application/json') || part.includes('text/json') || part.includes('{')) {
          // Find JSON object in the part
          const jsonStart = part.indexOf('{');
          const jsonEnd = part.lastIndexOf('}');
          
          if (jsonStart !== -1 && jsonEnd !== -1 && jsonEnd > jsonStart) {
            const jsonStr = part.substring(jsonStart, jsonEnd + 1);
            try {
              sbomData = JSON.parse(jsonStr);
              break;
            } catch (e) {
              // Not valid JSON, continue searching
            }
          }
        }
      }
      
      if (!sbomData) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'No valid CycloneDX SBOM found in multipart upload' }));
        return;
      }
      
      if (sbomData.bomFormat !== 'CycloneDX' && !sbomData.components) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Uploaded file is not a valid CycloneDX SBOM' }));
        return;
      }
      
      processCycloneDx(sbomData, req, res);
    });
    
    return;
  }

  // ── /api/epss/:cveId — EPSS score lookup ───────────────────
  const epssMatch = pathname.match(/^\/api\/epss\/([A-Z0-9-]+)$/);
  if (epssMatch && req.method === 'GET') {
    const cveId = epssMatch[1];
    fetch(`https://api.first.org/data/v1/epss?cve=${cveId}`)
      .then(r => r.json())
      .then(data => {
        const cveData = data.data && data.data[0];
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          cve: cveId,
          epss: cveData ? parseFloat(cveData.epss) : null,
          percentile: cveData ? parseFloat(cveData.percentile) : null
        }));
      })
      .catch(err => {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'EPSS lookup failed', details: err.message }));
      });
    return;
  }

  // ── /api/stats ─────────────────────────────────────────────
  if (pathname === '/api/stats' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      cveCount: global.cveData.length,
      profileCount: Object.keys(global.profiles).length,
      subCount: Object.values(global.subscriptions).reduce((a, s) => a + Object.keys(s).length, 0),
      updatedAt: global.cveUpdatedAt,
      notifications: Object.entries(global.lastNotified).length
    }));
    return;
  }

  // ── Static files ───────────────────────────────────────────
  const publicDir = path.join(__dirname, 'public');
  let filePath = pathname === '/' ? '/index.html' : pathname;
  filePath = path.join(publicDir, filePath);

  if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath);
    const mime = { '.html': 'text/html', '.js': 'application/javascript',
      '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml' };
    res.writeHead(200, { 'Content-Type': mime[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
    return;
  }

  res.writeHead(404);
  res.end('Not found');
}

// ── CycloneDX SBOM Processing ────────────────────────────────────
function processCycloneDx(sbom, req, res) {
  const components = sbom?.components || [];
  
  if (!Array.isArray(components) || components.length === 0) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'No components found in SBOM' }));
    return;
  }
  
  // Extract CPEs, PURLs, and vendor info
  const filters = {
    components: components.map(c => ({
      name: c.name,
      version: c.version,
      type: c.type,
      purl: c.purl || null,
      cpe: c.cpe || null,
      licenses: c.licenses ? (Array.isArray(c.licenses) ? c.licenses.map(l => l.id || l.name) : [c.licenses.id || c.licenses.name]) : [],
      vendor: c.manufacturer || c.supplier || c.author || null,
      properties: c.properties || []
    }))
  };
  
  // Store in profile
  const profileId = getProfileId(req);
  if (!profileId || !global.profiles[profileId]) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Authentication required' }));
    return;
  }
  
  if (!global.profiles[profileId].sbomFilters) {
    global.profiles[profileId].sbomFilters = [];
  }
  
  filters.profileId = profileId;
  filters.uploadedAt = new Date().toISOString();
  filters.componentCount = components.length;
  
  global.profiles[profileId].sbomFilters.push(filters);
  saveProfiles();
  
  // Match against existing CVEs
  const matchedCves = matchSbomToCves(filters);
  
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({
    ok: true,
    message: `SBOM uploaded with ${components.length} components`,
    filters,
    matchedCves: matchedCves.slice(0, 50), // Limit to 50
    totalMatches: matchedCves.length
  }));
}

function matchSbomToCves(filters) {
  const matches = [];
  const cveMap = new Map();
  
  // Build lookup maps
  for (const cve of global.cveData) {
    const id = cve.id || cve.cve?.id; // Handle both structures
    if (id) {
      cveMap.set(id, cve);
    }
  }
  
  // Match components to CVEs
  for (const comp of filters.components) {
    const searchTerms = [];
    
    if (comp.purl) {
      // Extract name/version from PURL
      const purlMatch = comp.purl.match(/pkg:([^/]+)\/([^@]+)(?:@([^/]+))?/);
      if (purlMatch) {
        searchTerms.push(purlMatch[2].toLowerCase());
        if (purlMatch[3]) searchTerms.push(purlMatch[3].toLowerCase());
      }
    }
    
    if (comp.cpe) {
      searchTerms.push(comp.cpe.toLowerCase());
    }
    
    if (comp.name) {
      searchTerms.push(comp.name.toLowerCase());
    }
    
    // Search CVEs
    for (const [cveId, cve] of cveMap) {
      const desc = (cve.description || '').toLowerCase();
      const matched = searchTerms.some(term => term && desc.includes(term));
      
      if (matched && !matches.find(m => m.cveId === cveId)) {
        matches.push({
          cveId,
          component: comp.name,
          version: comp.version,
          description: cve.description,
          score: cve.score,
          severity: cve.severity,
          inKEV: cve.inKEV,
          epss: cve.epss || null,
          epssDelta: cve.epssDelta || 0
        });
      }
    }
  }
  
  return matches.sort((a, b) => (b.score || 0) - (a.score || 0));
}

// ── EPSS Scoring ─────────────────────────────────────────────────
function calculateEpssDelta(cve, baselineEpss) {
  // EPSS delta based on internet-facing status
  // Internet-facing CVEs typically have higher exploitation probability
  const isInternetFacing = detectInternetFacing(cve);
  
  if (!baselineEpss) {
    // No baseline, calculate from severity and KEV status
    let base = 0.001; // Baseline EPSS
    
    if (cve.inKEV) {
      base = 0.5; // KEV vulnerabilities have much higher EPSS
    } else if (cve.severity === 'critical') {
      base = 0.3;
    } else if (cve.severity === 'high') {
      base = 0.2;
    } else if (cve.severity === 'medium') {
      base = 0.1;
    }
    
    // Boost for internet-facing
    if (isInternetFacing) {
      base *= 1.5; // 50% increase
    }
    
    return {
      epss: Math.min(base, 1.0),
      baseline: base,
      isInternetFacing
    };
  }
  
  // Adjust baseline EPSS based on internet-facing
  let multiplier = 1.0;
  if (isInternetFacing) {
    multiplier = 1.5;
  }
  
  const adjusted = Math.min(baselineEpss * multiplier, 1.0);
  const delta = adjusted - baselineEpss;
  
  return {
    epss: adjusted,
    baseline: baselineEpss,
    delta,
    isInternetFacing
  };
}

// ── Start ───────────────────────────────────────────────────────
loadConfig();
loadProfiles();
const server = http.createServer(handleRequest);
server.listen(PORT, () => {
  console.log(`[cve-tracker] listening on http://localhost:${PORT}`);
  rebuild().catch(e => console.error('[cve-tracker] rebuild error:', e));
});

// Auto-rebuild every 30 minutes
setInterval(() => rebuild().catch(() => {}), 30 * 60 * 1000);