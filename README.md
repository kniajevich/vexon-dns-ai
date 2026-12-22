# VEXON DNS AI

Free personal DoH resolver with Cloudflare D1 cache and background Workers AI batch classification.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/kniajevich/vexon-dns-ai)

## Endpoints
- `GET /` — dashboard
- `GET|POST /dns-query` — RFC 8484 DoH
- `GET /api/stats` — counters