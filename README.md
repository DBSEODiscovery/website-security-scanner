# Website Security Scanner

Passive website security scanner built with **React + Vite + Tailwind** (`client/`) and **Node.js + Express + Cheerio** (`server/`). No database is required.

> **Important disclaimer:** External passive scans cannot inspect server-side source files or database contents. A clean result means **"No issues found in the checks we ran"**, never "100% safe".

## What it checks
- URL safety and SSRF protection
- HTTPS, TLS certificate, and security headers
- Passive HTML/JS heuristics, exposed `debug.log`, and directory listings
- Browser vs Googlebot cloaking comparison
- WordPress core/plugin/theme detection, including subdirectory installs such as `/blog/`, plus WPVulnerability matching
- Public WordPress RSS feed and recent posts, to catch spam injected into articles
- VirusTotal API v3 URL reputation (server-side key, queue, cache, 429 handling)

## Local Setup

### Requirements
- Node.js >= 20 (tested on Node 24)

### Install dependencies
```powershell
cd D:\website-security-scanner\server
npm install

cd D:\website-security-scanner\client
npm install
```

### Environment variables
Copy example files before running:
```powershell
copy server\.env.example server\.env
copy client\.env.example client\.env
```

Never commit `.env` files to Git.

| Variable | Side | Description |
| --- | --- | --- |
| `PORT` | server | API server port (default `5000`) |
| `NODE_ENV` | server | `development` or `production` |
| `CLIENT_ORIGINS` | server | Comma-separated allowed frontend origins for CORS |
| `VT_API_KEY` | server | VirusTotal API v3 key (server side only) |
| `VT_REQUESTS_PER_MINUTE` | server | VirusTotal free-tier minute quota (default `4`) |
| `VT_REQUESTS_PER_DAY` | server | VirusTotal free-tier daily quota (default `500`) |
| `WPSCAN_API_TOKEN` | server | Optional WPScan token; leave empty to use WPVulnerability only |
| `REQUEST_TIMEOUT_MS` | server | Timeout per outbound HTTP request (default `10000`) |
| `MAX_RESPONSE_BYTES` | server | Max response body size in bytes (default `2097152`) |
| `MAX_REDIRECTS` | server | Max redirects followed per request (default `5`) |
| `RATE_LIMIT_WINDOW_MS` | server | Rate limit window in ms (default `60000`) |
| `RATE_LIMIT_MAX_REQUESTS` | server | Max API requests per IP per window (default `30`) |
| `VITE_API_BASE_URL` | client | Backend API base URL (empty in dev to use Vite proxy; empty in production when the same server hosts the UI) |

### Run locally
```powershell
# Terminal 1 (backend)
cd D:\website-security-scanner\server
npm run dev

# Terminal 2 (frontend)
cd D:\website-security-scanner\client
npm run dev
```

### Run tests
```powershell
cd D:\website-security-scanner\server
npm test
```

## Production (Render)
The Express server can host both the API and the built React UI.

```powershell
npm install --prefix server
npm install --prefix client --include=dev
npm run build --prefix client
$env:NODE_ENV="production"
npm start --prefix server
```

On Render, use [`render.yaml`](render.yaml). Set `VT_API_KEY` in the Render dashboard. Do not put secrets in Git.

## Security Controls
- Allows only `http://` and `https://` on ports `80` and `443`
- Rejects embedded credentials (`user:pass@host`) and backslashes in URL authority
- Blocks `localhost`, `.local`, `.internal`, single-label hostnames, and cloud metadata hostnames
- Blocks non-global IPv4 and IPv6 ranges (private, loopback, link-local, CGNAT, multicast, reserved, documentation, 6to4, Teredo, NAT64, IPv4-mapped IPv6, AWS/Alibaba metadata IPs)
- Connection-time DNS resolution check inside `safeFetch` (prevents DNS rebinding / TOCTOU)
- Manual redirect loop with full re-validation on every hop
- Strict per-request timeout and raw/decompressed byte limits
- Per-IP rate limiting, strict CORS allowlist, and `.env` ignored by Git
- VirusTotal and optional WPScan keys stay on the server

## Known Limitations
- External passive scanning only (GET requests); cannot verify internal server files or authenticated areas.
- DNS-based checks rely on the host's DNS resolver.
- WordPress version detection depends on public files such as `readme.txt` and `style.css`.
- VirusTotal free tier is limited to 4 requests/minute and 500 requests/day.
