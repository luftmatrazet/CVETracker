# CVE Tracker

A lightweight, self-hosted web app that tracks current CVEs and scores each one for
**exploitability in the wild**.

## What it does

- Pulls live data from the **NVD CVE 2.0 API** and the **CISA KEV** catalog (Known
  Exploited Vulnerabilities). No API key needed.
- Scores every CVE 0–100 based on:
  - +50 if listed in CISA KEV (actively exploited)
  - +0–20 for CVSS base severity
  - +0–5 for recent disclosure (last 90 days)
- Sorts by exploitability so the most dangerous, in-the-wild bugs surface first.
- Web UI with live search (by CVE ID, vendor, keyword) and filters
  ("Exploited in the wild", "High score").
- Email subscription with a minimum-score threshold.

## Run it

```bash
cd cve-tracker
node server.js
# open http://localhost:3000
```

Data is cached in `.cache/` (refreshes hourly) and subscriptions are stored in
`subscriptions.json`.

## Keep it running (macOS)

Use the provided launchd plist or just run it in the background:

```bash
nohup node server.js > cve-tracker.log 2>&1 &
```

## Files

- `server.js` — Node HTTP server, data fetching, scoring, search, subscribe API
- `public/index.html` — dark dashboard UI
- `.cache/` — cached upstream feeds (gitignored)
- `subscriptions.json` — stored subscriptions (gitignored)

Built with [Cloudroom](https://cloudroom.dev).