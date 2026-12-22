# vexon-dns-ai

Cloudflare Worker DNS-over-HTTPS (DoH) resolver with suffix matching, D1 caching, heuristic checks, and background Workers AI threat classification.

## GitHub Actions Setup

Add the following repository secrets:
- `CLOUDFLARE_API_TOKEN` (Workers Scripts Edit, D1 Read/Edit, Workers AI Read/Edit, Account Settings Read)
- `CLOUDFLARE_ACCOUNT_ID`

The workflow automatically creates or resolves the `vexon-dns-db` D1 database and injects its `database_id` before running `wrangler deploy`.
