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
- `GET /api/stats` — Server statistics
- `GET /api/auth/providers` — List available OAuth providers

### Authenticated (cookie-based)
- `GET /api/profiles` — Get current profile
- `PUT /api/profiles/name` — Update profile name
- `GET /api/subscriptions` — List subscriptions
- `POST /api/subscriptions` — Add subscription
- `DELETE /api/subscriptions/:id` — Remove subscription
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

- `server.js` — Node HTTP server, data fetching, scoring, search, subscribe API
- `public/index.html` — dark dashboard UI
- `.cache/` — cached upstream feeds, profiles, and configuration (gitignored)
- `.cache/config.example.json` — configuration template

Built with [Cloudroom](https://cloudroom.dev).