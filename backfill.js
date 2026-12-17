#!/usr/bin/env node
/**
 * Backfill CVEs for a date range
 * Usage: node backfill.js [days] [filter]
 * Example: node backfill.js 30        — last 30 days
 *          node backfill.js 30 kev    — only KEV CVEs
 */

const fs = require('fs');
const path = require('path');

const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const CACHE_DIR = path.join(__dirname, '.cache');

const DAYS = parseInt(process.argv[2]) || 30;
const FILTER = process.argv[3] || ''; // 'kev' to filter by KEV

if (!fs.existsSync(CACHE_DIR)) fs.mkdirSync(CACHE_DIR, { recursive: true });

const sleep = ms => new Promise(r => setTimeout(r, ms));

// ── NVD fetch with date range ─────────────────────────────────────
async function nvdPage(startIndex, resultsPerPage = 250, startDate = null, endDate = null) {
  const params = new URLSearchParams({
    startIndex: startIndex.toString(),
    resultsPerPage: resultsPerPage.toString()
  });
  
  if (startDate) params.set('modStartDate', startDate);
  if (endDate) params.set('modEndDate', endDate);
  
  try {
    const res = await fetch(`${NVD_API}?${params}`);
    if (!res.ok) {
      console.error(`NVD API error: ${res.status} ${res.statusText}`);
      return null;
    }
    return await res.json();
  } catch (e) {
    console.error(`NVD fetch error:`, e.message);
    return null;
  }
}

// ── Fetch KEV database ────────────────────────────────────────────
async function fetchKEV() {
  try {
    console.log('Fetching KEV database…');
    const res = await fetch(KEV_URL);
    if (!res.ok) throw new Error(`KEV API error: ${res.status}`);
    const data = await res.json();
    console.log(`  ✓ ${data.vulnerabilities.length} KEV entries`);
    return data.vulnerabilities;
  } catch (e) {
    console.error('KEV fetch error:', e.message);
    return null;
  }
}

// ── Fetch CVEs by date range ──────────────────────────────────────
async function fetchCvesByDate(startDate, endDate) {
  console.log(`\nFetching NVD CVEs from ${startDate} to ${endDate}…`);
  
  const allCves = [];
  let startIndex = 0;
  let total = null;
  
  while (true) {
    const page = await nvdPage(startIndex, 250, startDate, endDate);
    if (!page) break;
    
    if (total === null) {
      total = page.totalResults || 0;
      console.log(`  Total: ${total} CVEs`);
    }
    
    if (page.vulnerabilities) {
      allCves.push(...page.vulnerabilities);
      console.log(`  Fetched ${allCves.length}/${total}…`);
    }
    
    startIndex += 250;
    
    if (allCves.length >= total) break;
    if (startIndex >= total) break;
    
    await sleep(1200); // NVD rate limit
  }
  
  return allCves;
}

// ── Merge CVEs ────────────────────────────────────────────────────
function mergeCves(existing, fresh) {
  const map = new Map();
  
  // Add existing
  for (const c of existing) {
    map.set(c.id, c);
  }
  
  // Add/merge fresh
  let added = 0, updated = 0;
  for (const c of fresh) {
    const id = c.cve?.id;
    if (!id) continue;
    
    if (map.has(id)) {
      // Update existing
      updated++;
    } else {
      // New CVE
      added++;
    }
    map.set(id, c);
  }
  
  console.log(`\nMerge results:`);
  console.log(`  Added: ${added}`);
  console.log(`  Updated: ${updated}`);
  console.log(`  Total: ${map.size}`);
  
  return Array.from(map.values());
}

// ── Main ──────────────────────────────────────────────────────────
async function main() {
  console.log(`Backfilling last ${DAYS} days of CVEs${FILTER ? ` (filter: ${FILTER})` : ''}…\n`);
  
  // Load existing data
  const nvdCachePath = path.join(CACHE_DIR, 'nvd.json');
  const kevCachePath = path.join(CACHE_DIR, 'kev.json');
  
  let existing = [];
  let kev = [];
  
  if (fs.existsSync(nvdCachePath)) {
    try {
      existing = JSON.parse(fs.readFileSync(nvdCachePath, 'utf8'));
      console.log(`Loaded ${existing.length} existing CVEs`);
    } catch (e) {
      console.warn('Failed to load existing NVD cache:', e.message);
    }
  }
  
  if (fs.existsSync(kevCachePath)) {
    try {
      kev = JSON.parse(fs.readFileSync(kevCachePath, 'utf8'));
      console.log(`Loaded ${kev.length} KEV entries`);
    } catch (e) {
      console.warn('Failed to load KEV cache:', e.message);
    }
  }
  
  // Fetch fresh KEV
  if (!kev.length) {
    kev = await fetchKEV();
  }
  
  // Calculate date range
  const endDate = new Date();
  const startDate = new Date(endDate);
  startDate.setDate(startDate.getDate() - DAYS);
  
  const startDateISO = startDate.toISOString().split('T')[0]; // YYYY-MM-DD
  const endDateISO = endDate.toISOString().split('T')[0];
  
  // Fetch fresh CVEs
  const fresh = await fetchCvesByDate(startDateISO, endDateISO);
  
  // Merge
  const merged = mergeCves(existing, fresh);
  
  // Save to cache
  fs.writeFileSync(nvdCachePath, JSON.stringify(merged, null, 0));
  if (kev.length) fs.writeFileSync(kevCachePath, JSON.stringify(kev, null, 0));
  
  console.log(`\n✓ Saved ${merged.length} CVEs to ${nvdCachePath}`);
  console.log('✓ Restart the server to load the new data:');
  console.log('  node server.js');
}

main().catch(e => {
  console.error('Backfill failed:', e);
  process.exit(1);
});