# CVE Tracker

A lightweight, self-hosted web app that tracks current CVEs and scores each one for
**exploitability in the wild**.

## What it does

- Pulls live data from the **NVD CVE 2.0 API** and the **CISA KEV** catalog (Known
  Exploited Vulnerabilities). No API key needed.
- Scores every CVE 0–100 based on:
  - +50 if listed in CISA KEV (actively exploited)
  - +0–20 for CVSS base severity
  - +0–15 for internet-facing components
  - +0–5 for recent disclosure (last 90 days)
- Sorts by exploitability so the most dangerous, in-the-wild bugs surface first.
- Web UI with live search (by CVE ID, vendor, keyword) and filters
  ("Exploited in the wild", "High score", "Internet-facing").
- Cookie-based subscriptions with vendor, keyword, and score threshold filters.
- RSS feed generation per profile.
- Notifications via webhook, Slack, Microsoft Teams, Elastic, Kafka.
- **Social login** with Google, GitHub, and Microsoft OAuth2.
- **Active Directory (LDAP) federation** for enterprise SSO.
- **Persistent configuration** stored in `.cache/config.json`.

## Run it

```bash
cd cve-tracker
node server.js
# open http://localhost:3000
```

Data is cached in `.cache/` (refreshes every 30 minutes). Profiles and subscriptions
are stored in `.cache/profiles.json`.

## Backfill Historical Data

By default, the server fetches only the 500 most recent NVD CVEs on first run. To
backfill your database with recent vulnerabilities (e.g. the last 30 days), use the
included `backfill.js` script.

### Quick start

```bash
# Fetch ~10,000 recent CVEs from the NVD API
node backfill.js

# Then restart the server to load the data
node server.js
```

### How it works

The script tail-pages through the NVD CVE API from the newest entries backwards:

1. Queries the NVD API to find the total number of CVEs
2. Starts at the highest `startIndex` and works backwards (1,000 per page)
3. Stops after fetching a configured number of pages (default: 40 = 10,000 CVEs)
4. Filters out any CVEs older than your cutoff date (default: 30 days ago)
5. Saves to `.cache/nvd.json` for the server to pick up

The NVD API doesn't support date-range filtering, so the script uses tail-paging to
get the most recent CVEs. With ~450,000 total CVEs in the NVD, fetching 40 pages of
250 each gives you CVEs from roughly the last 2 months.

### Script configuration

Edit the constants at the top of `backfill.js` to adjust:

| Constant | Default | Description |
|----------|---------|-------------|
| `PAGES` | 40 | Number of API pages to fetch (×250 CVEs per page) |
| `SLEEP_MS` | 1200 | Delay between requests (ms) — respects NVD rate limits |
| `DAYS` | 30 | Only keep CVEs published within this many days |

### Rate limiting

The NVD API allows ~5 requests per 30 seconds. The script waits 1.2 seconds between
requests and automatically retries on rate-limit responses (HTTP 429).

## Configuration

Configuration is stored in `.cache/config.json`. Copy `.cache/config.example.json`
to `.cache/config.json` and fill in your credentials:

```json
{
  "oauth": {
    "google": {
      "clientId": "YOUR_GOOGLE_CLIENT_ID",
      "clientSecret": "YOUR_GOOGLE_CLIENT_SECRET",
      "redirectUri": "http://localhost:3000/api/auth/callback/google"
    },
    "github": {
      "clientId": "YOUR_GITHUB_CLIENT_ID",
      "clientSecret": "YOUR_GITHUB_CLIENT_SECRET",
      "redirectUri": "http://localhost:3000/api/auth/callback/github"
    },
    "microsoft": {
      "clientId": "YOUR_MICROSOFT_CLIENT_ID",
      "clientSecret": "YOUR_MICROSOFT_CLIENT_SECRET",
      "redirectUri": "http://localhost:3000/api/auth/callback/microsoft"
    }
  },
  "ldap": {
    "url": "ldap://your-ad-server.com",
    "domain": "yourdomain.com"
  },
  "secret": "change-this-secret-in-production"
}
```

### Setting up OAuth providers

1. **Google**: Go to [Google Cloud Console](https://console.cloud.google.com/apis/credentials), create an OAuth 2.0 client, and add `http://localhost:3000/api/auth/callback/google` to authorized redirect URIs.
2. **GitHub**: Go to [GitHub Developer Settings](https://github.com/settings/developers), create an OAuth App, and set the callback URL to `http://localhost:3000/api/auth/callback/github`.
3. **Microsoft**: Go to [Azure Portal](https://portal.azure.com), register an app, and add `http://localhost:3000/api/auth/callback/microsoft` as a redirect URI.

### Active Directory Federation

For LDAP/AD authentication, set the `ldap.url` and `ldap.domain` in the config. The server will create a profile based on the LDAP username. In production, you should use a proper LDAP library like `ldapjs` for authentication.

## API Endpoints

### Public
- `GET /api/cves` — List CVEs (params: `q`, `filter`, `limit`)
- `GET /api/cves/timeline` — Timeline bucketed data for charting (params: `days`, `tz`)
- `GET /api/cves/timeline/detail` — CVEs in a date range (params: `start`, `end`, `filter`)
- `GET /api/stats` — Server statistics
- `GET /api/auth/providers` — List available OAuth providers

### Profile & subscriptions
- `GET /api/profiles` — List all profiles
- `GET /api/profiles/:id` — Get a specific profile
- `POST /api/profiles` — Create profile (auto-creates if missing)
- `PUT /api/profiles/name` — Update profile name
- `GET /api/subscriptions` — List subscriptions
- `POST /api/subscriptions` — Add subscription
- `DELETE /api/subscriptions/:id` — Remove subscription
- `GET /api/notifications` — List notification targets
- `POST /api/notifications` — Add notification target
- `DELETE /api/notifications/:id` — Remove notification target
- `GET /api/feeds/:id/rss` — Generate RSS feed for profile

### OAuth
- `GET /api/auth/:provider` — Initiate OAuth flow (google, github, microsoft)
- `GET /api/auth/callback/:provider` — OAuth callback
- `POST /api/auth/logout` — Logout
- `POST /api/auth/ldap` — LDAP/AD authentication

### Configuration (admin)
- `GET /api/config` — Get public configuration
- `PUT /api/config` — Update configuration

## Files

- `server.js` — Node HTTP server, data fetching, scoring, search, timeline API
- `public/index.html` — dark dashboard UI with timeline chart
- `public/profile.html` — profile settings, subscriptions, notifications, RSS feed
- `backfill.js` — backfill script for historical NVD data
- `.cache/` — cached upstream feeds, profiles, and configuration (gitignored)
- `.cache/config.example.json` — configuration template

## Dashboard Features

### CVE Timeline Chart
- SVG bar chart showing CVE publication counts over time
- Range selector: **1 Day**, **7 Days**, **30 Days**, **3 Months**, **6 Months**, **1 Year**, **All**
- Bars colored by intensity: green → yellow → orange → red
- Click any bar to see the CVEs from that time period listed below
- Detail view shows CVE ID, title, CVSS score, severity badge, publish date, and KEV status

Built with [Cloudroom](https://cloudroom.dev).