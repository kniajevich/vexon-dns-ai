# VEXON DNS AI

Free-tier personal DNS-over-HTTPS (DoH) resolver running on Cloudflare Workers with D1 suffix caching, heuristic threat detection, and background Workers AI batch classification.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/kniajevich/vexon-dns-ai)

## Features

- **RFC 8484 DoH endpoint** (`/dns-query`) supporting both `GET` (base64url) and `POST` wire-format DNS queries.
- **Subdomain & suffix matching** for static allow/block lists and D1 `domains_cache` entries.
- **Heuristic pre-filtering** (punycode, suspicious keywords, Shannon entropy) to queue unknown domains in `pending_domains`.
- **Background AI classification** via Cron Trigger (`*/15 * * * *`) using Workers AI (`@cf/meta/llama-3.1-8b-instruct-fp8`).
- **Operating modes:** `monitor` (log only), `balanced` (block confirmed threats), and `strict` (also block suspicious/queued domains).
- **Pass-through fallback:** if the D1 binding is missing or uninitialized, DoH queries safely forward to the upstream resolver.
- **Built-in Web Dashboard** (`/`) with XSS-escaped tables, mode switcher, manual domain overrides, and on-demand AI batch trigger.

## Endpoints

- `GET /` — Web dashboard & rule manager
- `GET | POST /dns-query` — RFC 8484 DoH endpoint
- `GET /api/stats` — JSON status, mode, and cache/queue counters
- `POST /api/mode` — Set mode (`monitor` | `balanced` | `strict`) *(admin token required if configured)*
- `POST /api/override` — Manually allow, block, or mark a domain as suspicious *(admin token required if configured)*
- `POST /api/analyze` — Trigger a Workers AI classification batch immediately *(admin token required if configured)*

## Setup & Deployment

### 1. Create and initialize the D1 database

```bash
npm install
npm run cf:create-db
```

Copy the generated `database_id` into `wrangler.jsonc` under `d1_databases`, then apply the schema:

```bash
npm run db:init
```

### 2. Configure Secrets

Set an admin token for the Worker so `POST /api/*` routes are protected:

```bash
npx wrangler secret put ADMIN_TOKEN
```

For automated deployment via GitHub Actions (`.github/workflows/deploy.yml`), add these repository secrets in **GitHub → Settings → Secrets and variables → Actions**:

- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`

### 3. Deploy

Deploy manually with Wrangler:

```bash
npx wrangler deploy
```

Or push to `main` to trigger the GitHub Actions workflow, or use the **Deploy to Cloudflare** button above.

## Environment Variables & Bindings

| Name | Type | Description |
| --- | --- | --- |
| `DB` | D1 Binding | Stores `meta_config`, `domains_cache`, and `pending_domains` |
| `AI` | Workers AI Binding | Runs batch threat classification |
| `UPSTREAM_DOH` | Variable (optional) | Upstream DoH URL (default: `https://1.1.1.1/dns-query`) |
| `DNS_MODE` | Variable (optional) | Default mode when DB is empty (default: `balanced`) |
| `AI_MODEL` | Variable (optional) | Model override (default: `@cf/meta/llama-3.1-8b-instruct-fp8`) |
| `ADMIN_TOKEN` | Secret (recommended) | Protects `POST /api/*` via `X-Admin-Token` or `Authorization: Bearer` |

## Quick Verification

1. Open `https://<your-worker>.workers.dev/` and confirm the D1 warning banner is gone.
2. Check stats:
   ```bash
   curl https://<your-worker>.workers.dev/api/stats
   ```
   Expect `"db_ready": true`.
3. Configure your browser, router, or DoH client to use:
   ```
   https://<your-worker>.workers.dev/dns-query
   ```
4. Trigger a manual AI batch from the dashboard or via API:
   ```bash
   curl -X POST https://<your-worker>.workers.dev/api/analyze \
     -H "X-Admin-Token: <your-token>"
   ```
