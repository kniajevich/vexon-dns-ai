const STATIC_BLOCK = new Set([
  "metrics.icloud.com",
  "app-measurement.com",
  "firebaseinstallations.googleapis.com",
  "doubleclick.net",
  "googlesyndication.com",
  "adservice.google.com"
]);

const STATIC_ALLOW = new Set([
  "cloudflare.com",
  "workers.dev",
  "github.com",
  "githubusercontent.com",
  "one.one.one.one",
  "dns.google"
]);

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Token",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    }
  });
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function hasDb(env) {
  return Boolean(env && env.DB && typeof env.DB.prepare === "function");
}

function isAuthorizedAdmin(request, env) {
  if (!env.ADMIN_TOKEN) return true;
  const auth = request.headers.get("Authorization") || "";
  const headerToken = request.headers.get("X-Admin-Token") || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  return headerToken === env.ADMIN_TOKEN || bearer === env.ADMIN_TOKEN;
}

function matchesDomainSet(domain, set) {
  if (!domain) return false;
  const labels = domain.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const candidate = labels.slice(i).join(".");
    if (set.has(candidate)) return true;
  }
  return set.has(domain);
}

function decodeBase64Url(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function parseDnsQname(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 17) return null;
  let offset = 12;
  const labels = [];
  while (offset < bytes.length) {
    const len = bytes[offset++];
    if (len === 0) break;
    if ((len & 0xc0) === 0xc0) return null;
    if (offset + len > bytes.length) return null;
    labels.push(new TextDecoder().decode(bytes.subarray(offset, offset + len)));
    offset += len;
  }
  return labels.length ? labels.join(".").toLowerCase() : null;
}

function buildBlockedDnsResponse(queryBytes) {
  const out = new Uint8Array(queryBytes.length);
  out.set(queryBytes);
  out[2] = (queryBytes[2] & 0x01) | 0x80;
  out[3] = 0x83;
  return new Response(out, {
    status: 200,
    headers: {
      "Content-Type": "application/dns-message",
      "Cache-Control": "public, max-age=300",
      "X-Vexon-DNS": "blocked"
    }
  });
}

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let ent = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function heuristicCheck(domain) {
  const parts = domain.split(".");
  const sld = parts.length >= 2 ? parts[parts.length - 2] : domain;
  const isPunycode = domain.includes("xn--") || parts.some((p) => p.startsWith("xn--"));
  const entropy = shannonEntropy(sld.replace(/[^a-z0-9]/g, ""));
  const suspiciousWords = /(login|verify|wallet|claim|auth|secure|update|bonus|airdrop|support)-/i.test(domain);
  if (isPunycode || suspiciousWords || (sld.length >= 16 && entropy > 3.8)) {
    return { suspicious: true, entropy: Number(entropy.toFixed(2)) };
  }
  return { suspicious: false, entropy: Number(entropy.toFixed(2)) };
}

function safeWaitUntil(ctx, promise) {
  if (!ctx || typeof ctx.waitUntil !== "function") return;
  ctx.waitUntil(Promise.resolve(promise).catch(() => {}));
}

async function getMode(env) {
  if (!hasDb(env)) return env.DNS_MODE || "balanced";
  try {
    const row = await env.DB.prepare("SELECT value FROM meta_config WHERE key = 'mode'").first();
    return row?.value || env.DNS_MODE || "balanced";
  } catch (_) {
    return env.DNS_MODE || "balanced";
  }
}

async function forwardUpstream(request, upstreamUrl, wireBody, tag) {
  const init = request.method === "POST"
    ? {
        method: "POST",
        headers: {
          "Content-Type": "application/dns-message",
          "Accept": "application/dns-message"
        },
        body: wireBody
      }
    : {
        method: "GET",
        headers: { "Accept": "application/dns-message" }
      };

  const resp = await fetch(upstreamUrl.toString(), init);
  const headers = new Headers(resp.headers);
  headers.set("X-Vexon-DNS", tag);
  return new Response(resp.body, { status: resp.status, headers });
}

async function lookupCacheWithSuffix(db, domain) {
  const exact = await db.prepare(
    "SELECT domain, verdict FROM domains_cache WHERE domain = ?"
  ).bind(domain).first();
  if (exact) return exact;

  const labels = domain.split(".");
  for (let i = 1; i < labels.length - 1; i++) {
    const suffix = labels.slice(i).join(".");
    const row = await db.prepare(
      "SELECT domain, verdict FROM domains_cache WHERE domain = ?"
    ).bind(suffix).first();
    if (row) return row;
  }
  return null;
}

async function handleDoh(request, env, ctx) {
  let qname = null;
  let wireBody = null;
  const upstreamUrl = new URL(env.UPSTREAM_DOH || "https://1.1.1.1/dns-query");

  try {
    if (request.method === "GET") {
      const u = new URL(request.url);
      const dnsParam = u.searchParams.get("dns");
      if (!dnsParam) return jsonResp({ error: "Missing dns param" }, 400);
      wireBody = decodeBase64Url(dnsParam);
      qname = parseDnsQname(wireBody);
      upstreamUrl.searchParams.set("dns", dnsParam);
    } else if (request.method === "POST") {
      const buf = await request.arrayBuffer();
      wireBody = new Uint8Array(buf);
      if (wireBody.length < 12) return jsonResp({ error: "Invalid DNS packet" }, 400);
      qname = parseDnsQname(wireBody);
    } else {
      return new Response("Method Not Allowed", { status: 405 });
    }
  } catch (_) {
    return jsonResp({ error: "Malformed DoH request" }, 400);
  }

  const mode = await getMode(env);
  const ts = nowSec();

  if (qname) {
    if (matchesDomainSet(qname, STATIC_ALLOW)) {
      return forwardUpstream(request, upstreamUrl, wireBody, "allow-static");
    }
    if (mode !== "monitor" && matchesDomainSet(qname, STATIC_BLOCK)) {
      return buildBlockedDnsResponse(wireBody);
    }

    if (hasDb(env)) {
      try {
        const cached = await lookupCacheWithSuffix(env.DB, qname);

        if (cached) {
          safeWaitUntil(
            ctx,
            env.DB.prepare("UPDATE domains_cache SET hits = hits + 1 WHERE domain = ?").bind(cached.domain).run()
          );
          if (cached.verdict === "block" && mode !== "monitor") {
            return buildBlockedDnsResponse(wireBody);
          }
          if (cached.verdict === "suspicious" && mode === "strict") {
            return buildBlockedDnsResponse(wireBody);
          }
          return forwardUpstream(request, upstreamUrl, wireBody, `cache-${cached.verdict}`);
        }

        const h = heuristicCheck(qname);
        if (h.suspicious) {
          safeWaitUntil(
            ctx,
            env.DB.prepare(
              `INSERT INTO pending_domains (domain, hits, first_seen, last_seen)
               VALUES (?, 1, ?, ?)
               ON CONFLICT(domain) DO UPDATE SET hits = hits + 1, last_seen = excluded.last_seen`
            ).bind(qname, ts, ts).run()
          );
          if (mode === "strict") {
            return buildBlockedDnsResponse(wireBody);
          }
        }
      } catch (_) {
        return forwardUpstream(request, upstreamUrl, wireBody, "db-fallback");
      }
    }
  }

  return forwardUpstream(request, upstreamUrl, wireBody, "upstream");
}

async function runAiBatch(env) {
  if (!hasDb(env) || !env.AI) return { analyzed: 0, reason: "missing-bindings" };
  const rows = await env.DB.prepare(
    "SELECT domain, hits FROM pending_domains ORDER BY hits DESC, last_seen DESC LIMIT 25"
  ).all();
  const batch = rows.results || [];
  if (!batch.length) return { analyzed: 0 };

  const domains = batch.map((r) => r.domain);
  const hitsByDomain = new Map(batch.map((r) => [r.domain, Number(r.hits) || 1]));
  const prompt = [
    "Classify these domains for security/tracking risk.",
    "Return STRICT JSON array of objects: [{\"domain\":\"...\",\"verdict\":\"allow|block|suspicious\",\"score\":0.0-1.0,\"reason\":\"short\"}].",
    "Domains: " + JSON.stringify(domains)
  ].join("\n");

  const aiRes = await env.AI.run(env.AI_MODEL || "@cf/meta/llama-3.1-8b-instruct-fp8", {
    messages: [
      { role: "system", content: "You are a concise DNS threat classifier. Output JSON only." },
      { role: "user", content: prompt }
    ],
    max_tokens: 700
  });

  const rawText = typeof aiRes?.response === "string" ? aiRes.response : JSON.stringify(aiRes);
  const match = rawText.match(/\[[\s\S]*\]/);
  let parsed = [];
  if (match) {
    try { parsed = JSON.parse(match[0]); } catch (_) { parsed = []; }
  }

  const byDomain = new Map();
  for (const item of parsed) {
    if (item && typeof item.domain === "string") {
      const verdict = ["allow", "block", "suspicious"].includes(item.verdict) ? item.verdict : "suspicious";
      const score = Math.max(0, Math.min(1, Number(item.score) || 0.5));
      const reason = String(item.reason || "ai-classified").slice(0, 140);
      byDomain.set(item.domain.toLowerCase(), { verdict, score, reason });
    }
  }

  const ts = nowSec();
  for (const d of domains) {
    const verdictInfo = byDomain.get(d) || { verdict: "suspicious", score: 0.5, reason: "unparsed-ai-fallback" };
    const hits = hitsByDomain.get(d) || 1;
    await env.DB.prepare(
      `INSERT INTO domains_cache (domain, verdict, score, reason, source, hits, updated_at)
       VALUES (?, ?, ?, ?, 'ai', ?, ?)
       ON CONFLICT(domain) DO UPDATE SET
         verdict = excluded.verdict,
         score = excluded.score,
         reason = excluded.reason,
         source = 'ai',
         hits = domains_cache.hits + excluded.hits,
         updated_at = excluded.updated_at`
    ).bind(d, verdictInfo.verdict, verdictInfo.score, verdictInfo.reason, hits, ts).run();
    await env.DB.prepare("DELETE FROM pending_domains WHERE domain = ?").bind(d).run();
  }

  return { analyzed: domains.length };
}

function renderDashboard(mode, dbReady, recent, pending) {
  const banner = dbReady
    ? ""
    : "<p style=\"color:#fbbf24\">D1 binding DB is not attached or schema is not initialized yet — DoH is running in pass-through mode.</p>";
  const rowsHtml = recent.map((r) =>
    `<tr><td>${escapeHtml(r.domain)}</td><td>${escapeHtml(r.verdict)}</td><td>${escapeHtml(r.score)}</td><td>${escapeHtml(r.source)}</td><td>${escapeHtml(r.reason)}</td></tr>`
  ).join("");
  const pendingHtml = pending.map((p) =>
    `<tr><td>${escapeHtml(p.domain)}</td><td>${escapeHtml(p.hits)}</td></tr>`
  ).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VEXON DNS AI</title><style>body{font-family:system-ui;background:#0b1020;color:#e2e8f0;max-width:920px;margin:24px auto;padding:0 16px}table{width:100%;border-collapse:collapse;margin-top:12px}th,td{border-bottom:1px solid #1e293b;padding:8px;text-align:left;font-size:14px}button,input,select{background:#1e293b;color:#f8fafc;border:1px solid #334155;padding:8px 12px;border-radius:8px}.row{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}</style></head><body><h1>VEXON DNS AI</h1><p>Mode: <b>${escapeHtml(mode)}</b></p>${banner}<div class="row"><input id="tok" type="password" placeholder="Admin token (if configured)"><button onclick="setMode('monitor')">Monitor</button><button onclick="setMode('balanced')">Balanced</button><button onclick="setMode('strict')">Strict</button><button onclick="runBatch()">AI Batch Now</button></div><div class="row"><input id="dom" placeholder="example.com"><select id="verd"><option value="block">block</option><option value="allow">allow</option></select><button onclick="overrideDomain()">Save Rule</button></div><h3>Decision Cache</h3><table><thead><tr><th>Domain</th><th>Verdict</th><th>Score</th><th>Source</th><th>Reason</th></tr></thead><tbody>${rowsHtml}</tbody></table><h3>AI Queue</h3><table><thead><tr><th>Domain</th><th>Hits</th></tr></thead><tbody>${pendingHtml}</tbody></table><script>function hdr(){const t=document.getElementById('tok').value.trim();const h={'Content-Type':'application/json'};if(t)h['X-Admin-Token']=t;return h;}async function setMode(m){await fetch('/api/mode',{method:'POST',headers:hdr(),body:JSON.stringify({mode:m})});location.reload()}async function runBatch(){await fetch('/api/analyze',{method:'POST',headers:hdr()});location.reload()}async function overrideDomain(){const domain=document.getElementById('dom').value.trim();const verdict=document.getElementById('verd').value;if(!domain)return;await fetch('/api/override',{method:'POST',headers:hdr(),body:JSON.stringify({domain,verdict})});location.reload()}</script></body></html>`;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return jsonResp({ ok: true }, 204);
    }

    if (url.pathname === "/dns-query") {
      return handleDoh(request, env, ctx);
    }

    if (url.pathname === "/" && request.method === "GET") {
      const mode = await getMode(env);
      let recent = [];
      let pending = [];
      let dbReady = false;
      if (hasDb(env)) {
        try {
          recent = (await env.DB.prepare(
            "SELECT domain, verdict, score, source, reason FROM domains_cache ORDER BY updated_at DESC LIMIT 50"
          ).all()).results || [];
          pending = (await env.DB.prepare(
            "SELECT domain, hits FROM pending_domains ORDER BY hits DESC LIMIT 25"
          ).all()).results || [];
          dbReady = true;
        } catch (_) {
          dbReady = false;
        }
      }
      return new Response(renderDashboard(mode, dbReady, recent, pending), {
        headers: { "Content-Type": "text/html; charset=utf-8" }
      });
    }

    if (url.pathname.startsWith("/api/") && request.method === "POST") {
      if (!isAuthorizedAdmin(request, env)) return jsonResp({ error: "Unauthorized" }, 401);
    }

    if (url.pathname === "/api/mode" && request.method === "POST") {
      if (!hasDb(env)) return jsonResp({ error: "DB binding missing" }, 503);
      const { mode } = await request.json();
      if (!["monitor", "balanced", "strict"].includes(mode)) return jsonResp({ error: "Invalid mode" }, 400);
      await env.DB.prepare("INSERT OR REPLACE INTO meta_config (key, value) VALUES ('mode', ?)").bind(mode).run();
      return jsonResp({ ok: true, mode });
    }

    if (url.pathname === "/api/override" && request.method === "POST") {
      if (!hasDb(env)) return jsonResp({ error: "DB binding missing" }, 503);
      const { domain, verdict } = await request.json();
      if (!domain || !["allow", "block", "suspicious"].includes(verdict)) return jsonResp({ error: "Invalid input" }, 400);
      const normalized = domain.toLowerCase();
      const ts = nowSec();
      await env.DB.prepare(
        `INSERT INTO domains_cache (domain, verdict, score, reason, source, hits, updated_at)
         VALUES (?, ?, 1.0, 'manual-override', 'manual', 1, ?)
         ON CONFLICT(domain) DO UPDATE SET verdict = excluded.verdict, source = 'manual', reason = 'manual-override', updated_at = excluded.updated_at`
      ).bind(normalized, verdict, ts).run();
      await env.DB.prepare("DELETE FROM pending_domains WHERE domain = ?").bind(normalized).run();
      return jsonResp({ ok: true, domain: normalized, verdict });
    }

    if (url.pathname === "/api/analyze" && request.method === "POST") {
      const res = await runAiBatch(env);
      return jsonResp(res);
    }

    if (url.pathname === "/api/stats" && request.method === "GET") {
      if (!hasDb(env)) return jsonResp({ ok: true, db_ready: false, mode: await getMode(env) });
      try {
        const mode = await getMode(env);
        const cacheCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM domains_cache").first();
        const pendingCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM pending_domains").first();
        return jsonResp({ ok: true, db_ready: true, mode, cached: cacheCount?.c || 0, pending: pendingCount?.c || 0 });
      } catch (_) {
        return jsonResp({ ok: true, db_ready: false, mode: await getMode(env) });
      }
    }

    return new Response("Not Found", { status: 404 });
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runAiBatch(env));
  }
};