# vexon-dns-ai

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/kniajevich/vexon-dns-ai)

Zero-VPS DNS-over-HTTPS (DoH) resolver on Cloudflare Workers with:

- **Daily ad/tracker blocklist** (HaGeZi Multi LIGHT + OISD Small) compiled by GitHub Actions into a compact binary Bloom filter served via Workers Static Assets (0 AI neurons, 0 D1 reads).
- **CNAME cloaking detection** on upstream DNS responses.
- **D1 decision cache & in-memory isolate caching** with batched hit counters.
- **Workers AI tail classifier** (compact JSON mode, automatic fallback model, cron processing, daily UTC budget guard).
- **Protected web dashboard** secured by `ADMIN_TOKEN`.

## One-Click Deploy

1. Click **Deploy to Cloudflare** above.
2. Cloudflare clones this repository into your GitHub account, provisions a D1 database, attaches Workers AI, cron triggers, and static assets, and prompts you for `ADMIN_TOKEN`.
3. The deploy script runs `wrangler d1 execute DB --remote --file=./schema.sql` automatically before deploying.
4. Open your Worker URL and enter your `ADMIN_TOKEN` to unlock the dashboard, then switch mode from `monitor` (if desired) to `balanced`.

Your DoH endpoint:

```text
https://<your-worker-name>.<your-subdomain>.workers.dev/dns-query
```

## Enable Daily Blocklist Updates

After deploying your copy, open your cloned repository on GitHub:

1. Go to **Settings -> Actions -> General -> Workflow permissions** and enable **Read and write permissions**.
2. Go to **Actions -> Update DNS Blocklist -> Run workflow** to build the initial `public/blocklist.bin`.
3. Future updates run automatically every day at `04:17 UTC` and trigger redeployment.

## Modes

- `monitor` — logs heuristic candidates without blocking DNS queries.
- `balanced` — blocks static lists, Bloom blocklist, cached/AI `block` verdicts, and matching CNAME targets.
- `strict` — additionally blocks `suspicious` verdicts and heuristic matches immediately.

## Manual / GitHub Actions Setup

If you deploy via the included workflow instead of the button, add these repository secrets:

- `CLOUDFLARE_API_TOKEN` (Workers Scripts Edit, D1 Read/Edit, Workers AI Read/Edit, Account Settings Read)
- `CLOUDFLARE_ACCOUNT_ID`

Set `ADMIN_TOKEN` as a Worker secret (`wrangler secret put ADMIN_TOKEN` or in Cloudflare Dashboard -> **Settings -> Runtime variables and secrets**).
