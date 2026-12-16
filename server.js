const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = 3000;
const CACHE_DIR = path.join(__dirname, '.cache');
const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const GHSA_URL = 'https://api.github.com/advisories';

// Ensure cache dir exists
if (!fs.existsSync(CACHE_DIR)) fs.mkdirSync(CACHE_DIR, { recursive: true });

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function fetchRaw(url) {
  const res = await fetch(url);
  return { statusCode: res.status, body: await res.text() };
}

// NVD API with rate-limit handling
async function getNVD(params) {
  const qs = new URLSearchParams(params);
  const res = await fetch(`${NVD_API}?${qs}`);
  if (!res.ok) {
    if (res.status === 429 || res.status === 403) {
      console.log(`[NVD] Rate limited (${res.status})`);
      return null;
    }
    throw new Error(`NVD ${res.status}`);
  }
  return res.json();
}

// GitHub Security Advisories enrichment
async function getGHSA(cveId) {
  try {
    const res = await fetch(`${GHSA_URL}?cve_id=${cveId}`);
    if (!res.ok) return null;
    const data = await res.json();
    if (data.length > 0) return data[0];
    return null;
  } catch (e) {
    return null;
  }
}

// Enrichment cache (in-memory, survives between requests)
const enrichCache = new Map();
const MAX_GHSA_LOOKUPS = 50; // Limit to top 50 KEV entries to avoid rate limit

async function enrichWithGHSA(cveId) {
  if (enrichCache.has(cveId)) return enrichCache.get(cveId);
  
  await sleep(1000); // GitHub API rate limit: ~60/min
  const data = await getGHSA(cveId);
  
  if (data) {
    const result = {
      cvss: data.cvss?.score || null,
      severity: data.severity || null,
      cves: data.cwes?.map(c => c.cwe_id) || [],
      ghsa: data.ghsa_id
    };
    enrichCache.set(cveId, result);
    return result;
  }
  
  enrichCache.set(cveId, null);
  return null;
}

function loadCache(name) {
  const file = path.join(CACHE_DIR, `${name}.json`);
  if (fs.existsSync(file)) {
    try {
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
      console.log(`[cache] Failed to load ${name}:`, e.message);
    }
  }
  return null;
}

function saveCache(name, data) {
  try {
    fs.writeFileSync(path.join(CACHE_DIR, `${name}.json`), JSON.stringify(data));
  } catch (e) {
    console.log(`[cache] Failed to save ${name}:`, e.message);
  }
}

function toCve(entry, kevEntry = null) {
  const cve = entry.cve || entry;
  const id = cve.id || cve.cveID;
  const published = cve.published || cve.dateAdded || '';
  const lastModified = cve.lastModified || '';
  const desc = cve.descriptions?.[0]?.value || cve.vulnerabilityName || '';
  
  let cvss = null;
  let severity = 'N/A';
  
  const metrics = cve.metrics || {};
  for (const key of ['cvss31', 'cvss30', 'cvss2']) {
    const m = metrics[key]?.[0];
    if (m?.cvssData?.baseScore) {
      cvss = m.cvssData.baseScore;
      severity = m.cvssData.baseSeverity || '';
      break;
    }
  }
  
  return {
    id,
    published,
    lastModified,
    description: desc.slice(0, 300),
    cvss,
    severity,
    exploited: !!kevEntry,
    kevEntry: kevEntry || null,
    score: 0
  };
}

function computeScore(cve, kevMap) {
  let score = 0;
  
  // KEV presence = +50
  if (kevMap.has(cve.id)) score += 50;
  
  // CVSS base score = up to +20
  if (cve.cvss) {
    score += Math.round((cve.cvss / 10) * 20);
  }
  
  // Recency (90 days) = up to +5
  const pubDate = new Date(cve.published);
  const daysSince = (Date.now() - pubDate.getTime()) / (1000 * 60 * 60 * 24);
  if (daysSince <= 90) {
    score += Math.round(5 * (1 - daysSince / 90));
  }
  
  cve.score = Math.min(score, 100);
  return cve;
}

async function rebuild() {
  console.log('[cve-tracker] rebuilding...');
  
  // Load cached data
  let kev = loadCache('kev');
  let nvd = loadCache('nvd');
  
  // Try to fetch fresh KEV
  try {
    const freshKev = await fetchJson(KEV_URL);
    if (freshKev.vulnerabilities) {
      kev = freshKev.vulnerabilities;
      saveCache('kev', kev);
      console.log(`[cve-tracker] KEV: ${kev.length} entries`);
    }
  } catch (e) {
    console.log('[cve-tracker] KEV fetch failed:', e.message);
  }
  
  if (!kev || kev.length === 0) {
    console.log('[cve-tracker] No KEV data available');
    return;
  }
  
  // Try to fetch fresh NVD (tail-paging)
  try {
    const firstPage = await getNVD({ resultsPerPage: 1 });
    if (firstPage && firstPage.totalResults) {
      const total = firstPage.totalResults;
      const perPage = 100;
      const pages = 3;
      const startPage = Math.max(1, Math.floor((total - perPage * pages) / perPage) + 1);
      
      const allNvd = [];
      for (let i = 0; i < pages; i++) {
        const page = startPage + i;
        await sleep(2500);
        const result = await getNVD({ resultsPerPage: perPage, startIndex: (page - 1) * perPage });
        if (result?.vulnerabilities) {
          allNvd.push(...result.vulnerabilities);
        }
      }
      
      if (allNvd.length > 0) {
        nvd = allNvd;
        saveCache('nvd', nvd);
        console.log(`[cve-tracker] NVD: fetched ${nvd.length} recent CVEs`);
      }
    }
  } catch (e) {
    console.log('[cve-tracker] NVD fetch failed:', e.message);
  }
  
  if (!nvd || nvd.length === 0) {
    console.log('[cve-tracker] No NVD data available');
    return;
  }
  
  // Build KEV map
  const kevMap = new Map();
  for (const k of kev) {
    kevMap.set(k.cveID, k);
  }
  
  // Build NVD map
  const nvdMap = new Map();
  for (const v of nvd) {
    nvdMap.set(v.cve.id, v);
  }
  
  // Score all CVEs
  const scored = [];
  const seen = new Set();
  
  // Add NVD CVEs
  for (const v of nvd) {
    if (seen.has(v.cve.id)) continue;
    seen.add(v.cve.id);
    const cve = toCve(v, kevMap.get(v.cve.id));
    scored.push(computeScore(cve, kevMap));
  }
  
  // Add KEV entries not in NVD
  for (const k of kev) {
    if (seen.has(k.cveID)) continue;
    seen.add(k.cveID);
    const cve = toCve({ cve: { id: k.cveID, published: k.dateAdded, descriptions: [{ value: k.vulnerabilityName }] } }, k);
    scored.push(computeScore(cve, kevMap));
  }
  
  // Enrich top KEV entries with GitHub Advisories (limit to top 50 to avoid rate limit)
  console.log(`[cve-tracker] Enriching top ${Math.min(50, kev.length)} KEV entries with GitHub Advisories...`);
  const topKevIds = kev.map(k => k.cveID).slice(0, MAX_GHSA_LOOKUPS);
  let enriched = 0;
  for (const cveId of topKevIds) {
    const ghsa = await enrichWithGHSA(cveId);
    if (ghsa && ghsa.cvss) {
      // Find the CVE in our scored list
      const cve = scored.find(c => c.id === cveId);
      if (cve && !cve.cvss) {
        cve.cvss = ghsa.cvss;
        cve.severity = ghsa.severity;
        cve.cwes = ghsa.cves;
        // Recalculate score
        cve.score = computeScore(cve, kevMap).score;
        enriched++;
      }
    }
  }
  console.log(`[cve-tracker] Enriched ${enriched} entries with CVSS from GitHub`);
  
  // Sort by score
  scored.sort((a, b) => b.score - a.score);
  
  // Store in global for API
  global.cveData = scored;
  global.cveUpdatedAt = new Date().toISOString();
  
  console.log(`[cve-tracker] rebuilt: ${scored.length} CVEs (${kevMap.size} KEV, ${enrichCache.size} enriched)`);
}

async function handleRequest(req, res) {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const pathname = url.pathname;
  
  // CORS
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  
  if (req.method === 'OPTIONS') {
    res.writeHead(200);
    res.end();
    return;
  }
  
  // API: /api/cves
  if (pathname === '/api/cves') {
    const limit = parseInt(url.searchParams.get('limit') || '50');
    const q = url.searchParams.get('q') || '';
    const filter = url.searchParams.get('filter') || '';
    
    let cves = global.cveData || [];
    
    // Search filter
    if (q) {
      const qLower = q.toLowerCase();
      cves = cves.filter(c => 
        c.id.toLowerCase().includes(qLower) || 
        c.description.toLowerCase().includes(qLower)
      );
    }
    
    // Filter: KEV only
    if (filter === 'kev') {
      cves = cves.filter(c => c.exploited);
    }
    
    // Limit
    cves = cves.slice(0, limit);
    
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      count: cves.length,
      updatedAt: global.cveUpdatedAt,
      cves
    }));
    return;
  }
  
  // API: /api/subscribe
  if (pathname === '/api/subscribe' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      try {
        const { email } = JSON.parse(body);
        if (!email || !email.includes('@')) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid email' }));
          return;
        }
        
        // Store subscribers (in production, use a database)
        if (!global.subscribers) global.subscribers = [];
        if (!global.subscribers.includes(email)) {
          global.subscribers.push(email);
          console.log(`[cve-tracker] New subscriber: ${email}`);
        }
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, message: 'Subscribed' }));
      } catch (e) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }
  
  // Static files
  const publicDir = path.join(__dirname, 'public');
  let filePath = pathname === '/' ? '/index.html' : pathname;
  filePath = path.join(publicDir, filePath);
  
  if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath);
    const mimeTypes = {
      '.html': 'text/html',
      '.js': 'application/javascript',
      '.css': 'text/css',
      '.json': 'application/json',
      '.png': 'image/png',
      '.jpg': 'image/jpeg',
      '.svg': 'image/svg+xml'
    };
    
    res.writeHead(200, { 'Content-Type': mimeTypes[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
    return;
  }
  
  res.writeHead(404);
  res.end('Not found');
}

const server = http.createServer(handleRequest);
server.listen(PORT, () => {
  console.log(`[cve-tracker] listening on http://localhost:${PORT}`);
  rebuild().catch(e => console.error('[cve-tracker] rebuild error:', e));
});