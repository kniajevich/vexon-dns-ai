const STATIC_BLOCK = new Set([
  "doubleclick.net",
  "googlesyndication.com",
  "googleadservices.com",
  "adservice.google.com",
  "google-analytics.com",
  "app-measurement.com",
  "firebaseinstallations.googleapis.com",
  "metrics.icloud.com",
  "mc.yandex.ru",
  "an.yandex.ru",
  "analytics.tiktok.com",
  "ads.tiktok.com",
  "bat.bing.com",
  "criteo.com",
  "taboola.com",
  "outbrain.com",
  "scorecardresearch.com",
  "omtrdc.net",
  "2mdn.net",
  "adnxs.com",
  "pubmatic.com",
  "rubiconproject.com",
  "telemetry.mozilla.org",
  "vortex.data.microsoft.com"
]);

const STATIC_ALLOW = new Set([
  "cloudflare.com",
  "github.com",
  "githubusercontent.com",
  "one.one.one.one",
  "dns.google"
]);

const TRACKER_LABEL_RE = /^(ads?|adserv(er|ice)|pagead|syndication|analytics?|metrics?|telemetry|track(er|ing)?|pixel|beacon|events?|collect|stats?|logging|crashlytics|sentry|tag(manager)?|px|tr|click|rtb|prebid|fp|capi|conversion)$/i;
const SLD_TRACKER_RE = /^(adservice|adtrack|analytics|telemetry|tracker|metrics|pixel|pagead|doubleclick|googlesyndication)/i;
const PHISH_WORD_RE = /(login|verify|wallet|claim|auth|secure|update|bonus|airdrop|support)-/i;
const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:[.][a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const TEXT_DECODER = new TextDecoder();

const MEM_MODE = { value: null, expires: 0 };
const MEM_DECISIONS = new Map();
const MEM_PENDING_LAST = new Map();
const MEM_HIT_ACCUM = new Map();
const MEM_HIT_LAST_FLUSH = new Map();
const MEM_BLOOM = { loaded: false, data: null, meta: null, retryAt: 0 };

const AI_CODE_MAP = {
  c: { verdict: "allow", score: 0.1, tag: "[clean]" },
  a: { verdict: "block", score: 0.95, tag: "[ads]" },
  t: { verdict: "block", score: 0.9, tag: "[tracker]" },
  p: { verdict: "block", score: 0.85, tag: "[telemetry]" },
  m: { verdict: "block", score: 0.98, tag: "[malware]" },
  s: { verdict: "suspicious", score: 0.6, tag: "[suspicious]" }
};

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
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

function hasDb(env) {
  return Boolean(env && env.DB && typeof env.DB.prepare === "function");
}

function isAuthorizedAdmin(request, env) {
  if (!env || !env.ADMIN_TOKEN) return false;
  const auth = request.headers.get("Authorization") || "";
  const headerToken = request.headers.get("X-Admin-Token") || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  return headerToken === env.ADMIN_TOKEN || bearer === env.ADMIN_TOKEN;
}

function normalizeDomain(input) {
  let d = String(input || "").trim().toLowerCase();
  if (d.includes("://")) d = d.split("://")[1];
  d = d.split("/")[0].split("?")[0].split("#")[0].split(":")[0];
  while (d.startsWith("*.")) d = d.slice(2);
  while (d.endsWith(".")) d = d.slice(0, -1);
  return HOSTNAME_RE.test(d) ? d : null;
}

function getSuffixCandidates(domain) {
  if (!domain) return [];
  const labels = domain.split(".");
  const out = [];
  for (let i = 0; i < labels.length - 1; i++) {
    out.push(labels.slice(i).join("."));
  }
  return out;
}

function matchesDomainSet(domain, set) {
  const candidates = getSuffixCandidates(domain);
  for (const c of candidates) {
    if (set.has(c)) return true;
  }
  return set.has(domain);
}

function bloomHash1(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function bloomHash2(str) {
  let h = 5381;
  for (let i = 0; i < str.length; i++) {
    h = (Math.imul(h, 33) ^ str.charCodeAt(i)) >>> 0;
  }
  return (h | 1) >>> 0;
}

function parseBloomBuffer(buf) {
  const bytes = new Uint8Array(buf);
  if (bytes.length < 24) return null;
  if (bytes[0] !== 0x56 || bytes[1] !== 0x58 || bytes[2] !== 0x42 || bytes[3] !== 0x46) return null;
  if (bytes[4] !== 1) return null;
  const k = bytes[5];
  if (k < 1 || k > 32) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const mBits = view.getUint32(8, true);
  const count = view.getUint32(12, true);
  if (!mBits || (mBits % 8) !== 0) return null;
  if (16 + (mBits / 8) !== bytes.length) return null;
  return { bytes, k, mBits, count };
}

async function loadBloomFilter(env) {
  if (MEM_BLOOM.loaded) return MEM_BLOOM.data;
  const ts = nowSec();
  if (ts < MEM_BLOOM.retryAt) return null;
  if (!env || !env.ASSETS || typeof env.ASSETS.fetch !== "function") {
    MEM_BLOOM.retryAt = ts + 300;
    return null;
  }
  try {
    const [binResp, metaResp] = await Promise.all([
      env.ASSETS.fetch("https://assets.local/blocklist.bin"),
      env.ASSETS.fetch("https://assets.local/blocklist.meta.json")
    ]);
    if (metaResp && metaResp.ok) {
      MEM_BLOOM.meta = await metaResp.json();
    }
    if (binResp && binResp.ok) {
      const parsed = parseBloomBuffer(await binResp.arrayBuffer());
      if (parsed) {
        MEM_BLOOM.data = parsed;
        MEM_BLOOM.loaded = true;
        return parsed;
      }
    }
  } catch (_) {}
  MEM_BLOOM.retryAt = ts + 300;
  return null;
}

function bloomHasExact(bloom, str) {
  const h1 = bloomHash1(str);
  const h2 = bloomHash2(str);
  const { bytes, k, mBits } = bloom;
  for (let i = 0; i < k; i++) {
    const idx = ((h1 + Math.imul(i, h2)) >>> 0) % mBits;
    if ((bytes[16 + (idx >>> 3)] & (1 << (idx & 7))) === 0) return false;
  }
  return true;
}

function bloomHasDomain(bloom, domain) {
  if (!bloom || !domain) return false;
  const candidates = getSuffixCandidates(domain);
  for (const c of candidates) {
    if (bloomHasExact(bloom, c)) return true;
  }
  return false;
}

function getBlocklistStatus() {
  if (MEM_BLOOM.data) {
    return {
      ready: true,
      domains: (MEM_BLOOM.meta && MEM_BLOOM.meta.domains) || MEM_BLOOM.data.count,
      updated_at: (MEM_BLOOM.meta && MEM_BLOOM.meta.updated_at) || null,
      sources: (MEM_BLOOM.meta && MEM_BLOOM.meta.sources) || []
    };
  }
  return {
    ready: false,
    domains: (MEM_BLOOM.meta && MEM_BLOOM.meta.domains) || 0,
    updated_at: (MEM_BLOOM.meta && MEM_BLOOM.meta.updated_at) || null,
    sources: (MEM_BLOOM.meta && MEM_BLOOM.meta.sources) || []
  };
}

function decodeBase64Url(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const bin = atob(normalized + "=".repeat(padLen));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function readDnsName(bytes, startOffset) {
  if (!(bytes instanceof Uint8Array)) return { name: null, nextOffset: -1 };
  const labels = [];
  let offset = startOffset;
  let nextOffset = -1;
  let jumped = false;
  let jumps = 0;

  while (offset < bytes.length) {
    const len = bytes[offset];
    if (len === 0) {
      if (!jumped) nextOffset = offset + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= bytes.length) return { name: null, nextOffset: -1 };
      const ptr = ((len & 0x3f) << 8) | bytes[offset + 1];
      if (ptr >= bytes.length || ++jumps > 10) return { name: null, nextOffset: -1 };
      if (!jumped) nextOffset = offset + 2;
      offset = ptr;
      jumped = true;
      continue;
    }
    if ((len & 0xc0) !== 0) return { name: null, nextOffset: -1 };
    offset += 1;
    if (offset + len > bytes.length) return { name: null, nextOffset: -1 };
    labels.push(TEXT_DECODER.decode(bytes.subarray(offset, offset + len)));
    offset += len;
  }

  if (!jumped && nextOffset === -1) return { name: null, nextOffset: -1 };
  return { name: labels.length ? labels.join(".").toLowerCase() : null, nextOffset };
}

function parseDnsQname(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 17) return null;
  return readDnsName(bytes, 12).name;
}

function findQuestionEnd(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 17) return -1;
  const res = readDnsName(bytes, 12);
  if (res.nextOffset < 0 || res.nextOffset + 4 > bytes.length) return -1;
  return res.nextOffset + 4;
}

function parseDnsCnames(bytes) {
  const cnames = [];
  if (!(bytes instanceof Uint8Array) || bytes.length < 17) return cnames;
  const qdCount = (bytes[4] << 8) | bytes[5];
  const anCount = (bytes[6] << 8) | bytes[7];
  if (anCount === 0) return cnames;

  let offset = 12;
  for (let i = 0; i < qdCount; i++) {
    const q = readDnsName(bytes, offset);
    if (q.nextOffset < 0 || q.nextOffset + 4 > bytes.length) return cnames;
    offset = q.nextOffset + 4;
  }

  for (let i = 0; i < anCount && offset < bytes.length; i++) {
    const owner = readDnsName(bytes, offset);
    if (owner.nextOffset < 0 || owner.nextOffset + 10 > bytes.length) break;
    offset = owner.nextOffset;
    const type = (bytes[offset] << 8) | bytes[offset + 1];
    const rdLen = (bytes[offset + 8] << 8) | bytes[offset + 9];
    const rdataStart = offset + 10;
    if (rdataStart + rdLen > bytes.length) break;
    if (type === 5) {
      const target = readDnsName(bytes, rdataStart);
      if (target.name) cnames.push(target.name);
    }
    offset = rdataStart + rdLen;
  }
  return cnames;
}

function buildBlockedDnsResponse(queryBytes, tag = "blocked") {
  const qEnd = findQuestionEnd(queryBytes);
  if (qEnd < 0) return jsonResp({ error: "Invalid DNS question" }, 400);
  const out = new Uint8Array(qEnd);
  out.set(queryBytes.subarray(0, qEnd));
  out[2] = 0x80 | (queryBytes[2] & 0x01);
  out[3] = 0x83;
  out[4] = 0;
  out[5] = 1;
  out[6] = 0;
  out[7] = 0;
  out[8] = 0;
  out[9] = 0;
  out[10] = 0;
  out[11] = 0;
  return new Response(out, {
    status: 200,
    headers: {
      "Content-Type": "application/dns-message",
      "X-Vexon-DNS": tag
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
  const subdomains = parts.slice(0, -2);
  const isTracker = subdomains.some((p) => TRACKER_LABEL_RE.test(p)) || SLD_TRACKER_RE.test(sld);
  const isPunycode = parts.some((p) => p.startsWith("xn--"));
  const entropy = shannonEntropy(sld.replace(/[^a-z0-9]/g, ""));
  const isPhish = PHISH_WORD_RE.test(domain);
  const isDga = sld.length >= 16 && entropy > 3.8;
  return {
    suspicious: isTracker || isPunycode || isPhish || isDga,
    kind: isTracker ? "tracker-candidate" : "risk-candidate",
    entropy: Number(entropy.toFixed(2))
  };
}

function safeWaitUntil(ctx, promise) {
  if (!ctx || typeof ctx.waitUntil !== "function") return;
  ctx.waitUntil(Promise.resolve(promise).catch(() => {}));
}

function trimMap(map, maxSize) {
  if (map.size > maxSize) map.clear();
}

function invalidateDecisionCache(domain) {
  MEM_DECISIONS.clear();
  if (domain) MEM_PENDING_LAST.delete(domain);
}

async function getMode(env) {
  const ts = nowSec();
  if (MEM_MODE.value && ts < MEM_MODE.expires) return MEM_MODE.value;
  let mode = env.DNS_MODE || "balanced";
  if (hasDb(env)) {
    try {
      const row = await env.DB.prepare("SELECT value FROM meta_config WHERE key = 'mode'").first();
      if (row && row.value) mode = row.value;
    } catch (_) {}
  }
  MEM_MODE.value = mode;
  MEM_MODE.expires = ts + 60;
  return mode;
}

async function lookupDecision(env, domain) {
  const ts = nowSec();
  const cachedMem = MEM_DECISIONS.get(domain);
  if (cachedMem && ts < cachedMem.expires) return cachedMem.value;

  if (!hasDb(env)) return null;
  const candidates = getSuffixCandidates(domain);
  if (!candidates.length) return null;

  const placeholders = candidates.map(() => "?").join(",");
  const res = await env.DB
    .prepare("SELECT domain, verdict, source FROM domains_cache WHERE domain IN (" + placeholders + ")")
    .bind(...candidates)
    .all();
  const rows = res.results || [];
  let match = null;
  if (rows.length) {
    rows.sort((a, b) => b.domain.length - a.domain.length);
    match = rows[0];
  }

  trimMap(MEM_DECISIONS, 2000);
  MEM_DECISIONS.set(domain, { value: match, expires: ts + (match ? 180 : 60) });
  return match;
}

function recordCacheHit(ctx, env, domain, ts) {
  if (!hasDb(env)) return;
  trimMap(MEM_HIT_ACCUM, 2000);
  trimMap(MEM_HIT_LAST_FLUSH, 2000);
  const nextCount = (MEM_HIT_ACCUM.get(domain) || 0) + 1;
  const lastFlush = MEM_HIT_LAST_FLUSH.get(domain) || 0;
  if (ts - lastFlush < 120) {
    MEM_HIT_ACCUM.set(domain, nextCount);
    return;
  }
  MEM_HIT_ACCUM.delete(domain);
  MEM_HIT_LAST_FLUSH.set(domain, ts);
  safeWaitUntil(
    ctx,
    env.DB.prepare("UPDATE domains_cache SET hits = hits + ? WHERE domain = ?").bind(nextCount, domain).run()
  );
}

function queuePending(ctx, env, domain, ts) {
  if (!hasDb(env)) return;
  trimMap(MEM_PENDING_LAST, 2000);
  const last = MEM_PENDING_LAST.get(domain) || 0;
  if (ts - last < 300) return;
  MEM_PENDING_LAST.set(domain, ts);
  safeWaitUntil(
    ctx,
    env.DB.prepare(
      "INSERT INTO pending_domains (domain, hits, first_seen, last_seen) VALUES (?, 1, ?, ?) ON CONFLICT(domain) DO UPDATE SET hits = hits + 1, last_seen = excluded.last_seen"
    ).bind(domain, ts, ts).run()
  );
}

async function forwardUpstream(request, upstreamUrl, wireBody, tag, ctx, env, mode, selfHost) {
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

  const ctype = resp.headers.get("Content-Type") || "";
  if (mode === "monitor" || resp.status !== 200 || !ctype.includes("dns-message")) {
    return new Response(resp.body, { status: resp.status, headers });
  }

  const respBytes = new Uint8Array(await resp.arrayBuffer());
  const cnames = parseDnsCnames(respBytes);
  const ts = nowSec();
  const bloom = cnames.length ? await loadBloomFilter(env) : null;

  for (const cname of cnames) {
    if (cname === selfHost || matchesDomainSet(cname, STATIC_ALLOW)) continue;
    let cached = null;
    try {
      cached = await lookupDecision(env, cname);
    } catch (_) {}

    if (cached) {
      recordCacheHit(ctx, env, cached.domain, ts);
      if (cached.domain === cname && cached.verdict === "allow") continue;
      if (cached.verdict === "block") {
        return buildBlockedDnsResponse(wireBody, "blocked-cname-" + cached.source);
      }
      if (cached.verdict === "suspicious" && mode === "strict") {
        return buildBlockedDnsResponse(wireBody, "blocked-cname-suspicious");
      }
    }

    if (matchesDomainSet(cname, STATIC_BLOCK)) {
      return buildBlockedDnsResponse(wireBody, "blocked-cname-static");
    }

    if (cached && cached.verdict === "allow") continue;

    if (bloom && bloomHasDomain(bloom, cname)) {
      return buildBlockedDnsResponse(wireBody, "blocked-cname-list");
    }

    if (heuristicCheck(cname).suspicious) {
      queuePending(ctx, env, cname, ts);
      if (mode === "strict") {
        return buildBlockedDnsResponse(wireBody, "blocked-cname-heuristic");
      }
    }
  }

  return new Response(respBytes, { status: resp.status, headers });
}

async function handleDoh(request, env, ctx) {
  let qname = null;
  let wireBody = null;
  const reqUrl = new URL(request.url);
  const selfHost = reqUrl.hostname.toLowerCase();
  const upstreamUrl = new URL(env.UPSTREAM_DOH || "https://1.1.1.1/dns-query");

  try {
    if (request.method === "GET") {
      const dnsParam = reqUrl.searchParams.get("dns");
      if (!dnsParam) return jsonResp({ error: "Missing dns param" }, 400);
      wireBody = decodeBase64Url(dnsParam);
      qname = parseDnsQname(wireBody);
      upstreamUrl.searchParams.set("dns", dnsParam);
    } else if (request.method === "POST") {
      const buf = await request.arrayBuffer();
      wireBody = new Uint8Array(buf);
      if (wireBody.length < 17) return jsonResp({ error: "Invalid DNS packet" }, 400);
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
    if (qname === selfHost || matchesDomainSet(qname, STATIC_ALLOW)) {
      return forwardUpstream(request, upstreamUrl, wireBody, "allow-static", ctx, env, mode, selfHost);
    }

    let cached = null;
    if (hasDb(env)) {
      try {
        cached = await lookupDecision(env, qname);
      } catch (_) {
        return forwardUpstream(request, upstreamUrl, wireBody, "db-fallback", ctx, env, mode, selfHost);
      }
    }

    if (cached) {
      recordCacheHit(ctx, env, cached.domain, ts);
      if (cached.domain === qname && cached.verdict === "allow") {
        return forwardUpstream(request, upstreamUrl, wireBody, "cache-allow", ctx, env, mode, selfHost);
      }
      if (cached.verdict === "block" && mode !== "monitor") {
        return buildBlockedDnsResponse(wireBody, cached.domain === qname ? "blocked-cache" : "blocked-cache-parent");
      }
      if (cached.verdict === "suspicious" && mode === "strict") {
        return buildBlockedDnsResponse(wireBody, cached.domain === qname ? "blocked-suspicious" : "blocked-suspicious-parent");
      }
    }

    if (mode !== "monitor" && matchesDomainSet(qname, STATIC_BLOCK)) {
      return buildBlockedDnsResponse(wireBody, "blocked-static");
    }

    if (cached && cached.verdict === "allow") {
      return forwardUpstream(request, upstreamUrl, wireBody, "cache-allow-parent", ctx, env, mode, selfHost);
    }

    if (mode !== "monitor") {
      const bloom = await loadBloomFilter(env);
      if (bloom && bloomHasDomain(bloom, qname)) {
        return buildBlockedDnsResponse(wireBody, "blocked-list");
      }
    }

    if (heuristicCheck(qname).suspicious) {
      queuePending(ctx, env, qname, ts);
      if (mode === "strict") {
        return buildBlockedDnsResponse(wireBody, "blocked-heuristic");
      }
    }
  }

  return forwardUpstream(request, upstreamUrl, wireBody, "upstream", ctx, env, mode, selfHost);
}

function extractAiText(aiRes) {
  if (!aiRes) return "";
  if (typeof aiRes === "string") return aiRes;
  if (typeof aiRes.response === "string") return aiRes.response;
  if (aiRes.response && typeof aiRes.response === "object") return JSON.stringify(aiRes.response);
  if (aiRes.choices && aiRes.choices[0] && aiRes.choices[0].message) {
    const content = aiRes.choices[0].message.content;
    if (typeof content === "string") return content;
  }
  return JSON.stringify(aiRes);
}

function parseAiJsonObject(rawText) {
  if (!rawText) return null;
  const start = rawText.indexOf("{");
  const end = rawText.lastIndexOf("}");
  if (start === -1 || end <= start) return null;
  try {
    const obj = JSON.parse(rawText.slice(start, end + 1));
    return obj && typeof obj === "object" && !Array.isArray(obj) ? obj : null;
  } catch (_) {
    return null;
  }
}

async function runAiWithFallback(env, prompt) {
  const models = [
    env.AI_MODEL || "@cf/meta/llama-3.1-8b-instruct-fp8-fast",
    env.AI_FALLBACK_MODEL || "@cf/ibm-granite/granite-4.0-h-micro"
  ];
  const uniqueModels = [...new Set(models.filter(Boolean))];
  const messages = [
    {
      role: "system",
      content: "Classify DNS domains. Output ONLY a flat JSON object mapping each domain to one code: c=clean, a=ads, t=tracker, p=telemetry, m=malware/phishing, s=suspicious."
    },
    { role: "user", content: prompt }
  ];

  let lastErr = null;
  for (const model of uniqueModels) {
    try {
      const res = await env.AI.run(model, {
        messages,
        max_tokens: 400,
        response_format: { type: "json_object" }
      });
      return { model, res };
    } catch (err) {
      lastErr = err;
      try {
        const res = await env.AI.run(model, { messages, max_tokens: 400 });
        return { model, res };
      } catch (err2) {
        lastErr = err2;
      }
    }
  }
  throw lastErr || new Error("All AI models failed");
}

async function runAiBatch(env) {
  if (!hasDb(env) || !env.AI) return { analyzed: 0, reason: "missing-bindings" };
  const ts = nowSec();
  const limit = Math.min(25, Math.max(1, Number(env.AI_BATCH_SIZE) || 20));
  const dailyLimit = Math.max(1, Number(env.AI_MAX_BATCHES_PER_DAY) || 150);
  const budgetKey = "ai_runs_" + todayUtc();

  const lockRow = await env.DB.prepare("SELECT value FROM meta_config WHERE key = 'ai_lock_until'").first();
  if (lockRow && Number(lockRow.value) > ts) {
    return { analyzed: 0, reason: "locked" };
  }

  const budgetRow = await env.DB.prepare("SELECT value FROM meta_config WHERE key = ?").bind(budgetKey).first();
  const runsToday = Number(budgetRow && budgetRow.value) || 0;
  if (runsToday >= dailyLimit) {
    return { analyzed: 0, reason: "daily-limit-reached", runs_today: runsToday, daily_limit: dailyLimit };
  }

  await env.DB.prepare("INSERT OR REPLACE INTO meta_config (key, value) VALUES ('ai_lock_until', ?)")
    .bind(String(ts + 120)).run();

  try {
    const rows = await env.DB.prepare(
      "SELECT domain, hits FROM pending_domains ORDER BY hits DESC, last_seen DESC LIMIT ?"
    ).bind(limit).all();
    const batch = rows.results || [];
    if (!batch.length) {
      return { analyzed: 0, reason: "empty-queue", runs_today: runsToday, daily_limit: dailyLimit };
    }

    const domains = batch.map((r) => r.domain);
    const hitsByDomain = new Map(batch.map((r) => [r.domain, Number(r.hits) || 1]));
    const prompt = "Domains: " + JSON.stringify(domains);

    const { model, res } = await runAiWithFallback(env, prompt);
    const nextRuns = runsToday + 1;
    await env.DB.prepare("INSERT OR REPLACE INTO meta_config (key, value) VALUES (?, ?)")
      .bind(budgetKey, String(nextRuns)).run();

    const parsedObj = parseAiJsonObject(extractAiText(res));
    if (!parsedObj) {
      return {
        analyzed: 0,
        unparsed: domains.length,
        model,
        reason: "invalid-ai-json",
        runs_today: nextRuns,
        daily_limit: dailyLimit
      };
    }

    const normalizedMap = new Map();
    for (const [k, v] of Object.entries(parsedObj)) {
      const d = normalizeDomain(k);
      const code = String(v || "").trim().toLowerCase().slice(0, 1);
      if (d && AI_CODE_MAP[code]) {
        normalizedMap.set(d, AI_CODE_MAP[code]);
      }
    }

    const stmts = [];
    let analyzed = 0;
    let unparsed = 0;
    for (const d of domains) {
      const info = normalizedMap.get(d);
      if (!info) {
        unparsed += 1;
        continue;
      }
      const hits = hitsByDomain.get(d) || 1;
      const reason = info.tag + " " + model.split("/").pop();
      stmts.push(
        env.DB.prepare(
          "INSERT INTO domains_cache (domain, verdict, score, reason, source, hits, updated_at) VALUES (?, ?, ?, ?, 'ai', ?, ?) ON CONFLICT(domain) DO UPDATE SET verdict = excluded.verdict, score = excluded.score, reason = excluded.reason, source = 'ai', hits = domains_cache.hits + excluded.hits, updated_at = excluded.updated_at"
        ).bind(d, info.verdict, info.score, reason.slice(0, 140), hits, ts)
      );
      stmts.push(env.DB.prepare("DELETE FROM pending_domains WHERE domain = ?").bind(d));
      analyzed += 1;
    }

    if (stmts.length) {
      await env.DB.batch(stmts);
      invalidateDecisionCache();
    }

    return {
      analyzed,
      unparsed,
      model,
      runs_today: nextRuns,
      daily_limit: dailyLimit
    };
  } catch (err) {
    return { analyzed: 0, error: String(err && err.message ? err.message : err) };
  } finally {
    await env.DB.prepare("INSERT OR REPLACE INTO meta_config (key, value) VALUES ('ai_lock_until', '0')").run();
  }
}

function renderDashboardShell(authConfigured) {
  const warn = authConfigured
    ? ""
    : "<p style='color:#fbbf24'>ADMIN_TOKEN is not configured. Add it in Cloudflare Settings (Secret).</p>";
  return "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>VEXON DNS AI</title><style>body{font-family:system-ui;background:#0b1020;color:#e2e8f0;max-width:960px;margin:24px auto;padding:0 16px}table{width:100%;border-collapse:collapse;margin-top:12px}th,td{border-bottom:1px solid #1e293b;padding:8px;text-align:left;font-size:14px}button,input,select{background:#1e293b;color:#f8fafc;border:1px solid #334155;padding:8px 12px;border-radius:8px}button{cursor:pointer}.row{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}.muted{color:#94a3b8;font-size:13px}</style></head><body><h1>VEXON DNS AI</h1>" + warn + "<p id='status' class='muted'>Enter ADMIN_TOKEN to load dashboard.</p><p id='blstatus' class='muted'></p><div class='row'><input id='tok' type='password' placeholder='Admin token'><button onclick='saveToken()'>Unlock</button><button onclick='setMode(\"monitor\")'>Monitor</button><button onclick='setMode(\"balanced\")'>Balanced</button><button onclick='setMode(\"strict\")'>Strict</button><button onclick='runBatch()'>AI Batch Now</button></div><div class='row'><input id='dom' placeholder='example.com'><select id='verd'><option value='block'>block</option><option value='allow'>allow</option><option value='suspicious'>suspicious</option></select><button onclick='overrideDomain()'>Save Rule</button></div><h3>Decision Cache</h3><table><thead><tr><th>Domain</th><th>Verdict</th><th>Score</th><th>Source</th><th>Reason</th><th>Hits</th></tr></thead><tbody id='cache'></tbody></table><h3>AI Queue</h3><table><thead><tr><th>Domain</th><th>Hits</th></tr></thead><tbody id='queue'></tbody></table><script>const tokEl=document.getElementById('tok');tokEl.value=sessionStorage.getItem('vexon_tok')||'';function esc(v){return String(v==null?'':v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;');}function hdr(){const t=tokEl.value.trim();const h={'Content-Type':'application/json'};if(t)h['X-Admin-Token']=t;return h;}function saveToken(){sessionStorage.setItem('vexon_tok',tokEl.value.trim());load();}async function load(){const st=document.getElementById('status');const bl=document.getElementById('blstatus');const r=await fetch('/api/dashboard',{headers:hdr()});if(!r.ok){st.textContent='Unauthorized or token missing ('+r.status+')';return;}const d=await r.json();st.textContent='Mode: '+d.mode+' | DB: '+(d.db_ready?'ready':'offline')+' | AI runs today: '+d.ai_runs_today+'/'+d.ai_daily_limit;if(d.blocklist&&d.blocklist.ready){bl.textContent='Blocklist: '+d.blocklist.domains+' domains (updated '+(d.blocklist.updated_at||'n/a')+')';}else{bl.textContent='Blocklist: waiting for first GitHub Action build';}document.getElementById('cache').innerHTML=(d.recent||[]).map(x=>'<tr><td>'+esc(x.domain)+'</td><td>'+esc(x.verdict)+'</td><td>'+esc(x.score)+'</td><td>'+esc(x.source)+'</td><td>'+esc(x.reason)+'</td><td>'+esc(x.hits)+'</td></tr>').join('');document.getElementById('queue').innerHTML=(d.pending||[]).map(x=>'<tr><td>'+esc(x.domain)+'</td><td>'+esc(x.hits)+'</td></tr>').join('');}async function setMode(m){await fetch('/api/mode',{method:'POST',headers:hdr(),body:JSON.stringify({mode:m})});load();}async function runBatch(){const st=document.getElementById('status');st.textContent='Running AI batch...';const r=await fetch('/api/analyze',{method:'POST',headers:hdr()});const d=await r.json();alert(JSON.stringify(d,null,2));load();}async function overrideDomain(){const domain=document.getElementById('dom').value.trim();const verdict=document.getElementById('verd').value;if(!domain)return;await fetch('/api/override',{method:'POST',headers:hdr(),body:JSON.stringify({domain,verdict})});document.getElementById('dom').value='';load();}if(tokEl.value)load();</script></body></html>";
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
      return new Response(renderDashboardShell(Boolean(env.ADMIN_TOKEN)), {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store"
        }
      });
    }

    if (url.pathname === "/api/stats" && request.method === "GET") {
      await loadBloomFilter(env);
      const blocklist = getBlocklistStatus();
      const mode = await getMode(env);
      const authConfigured = Boolean(env.ADMIN_TOKEN);
      if (!isAuthorizedAdmin(request, env)) {
        return jsonResp({ ok: true, auth_configured: authConfigured, mode, db_ready: hasDb(env), blocklist_ready: blocklist.ready });
      }
      if (!hasDb(env)) return jsonResp({ ok: true, auth_configured: authConfigured, db_ready: false, mode, blocklist });
      try {
        const budgetKey = "ai_runs_" + todayUtc();
        const cacheCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM domains_cache").first();
        const pendingCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM pending_domains").first();
        const budgetRow = await env.DB.prepare("SELECT value FROM meta_config WHERE key = ?").bind(budgetKey).first();
        return jsonResp({
          ok: true,
          auth_configured: authConfigured,
          db_ready: true,
          mode,
          blocklist,
          cached: (cacheCount && cacheCount.c) || 0,
          pending: (pendingCount && pendingCount.c) || 0,
          ai_runs_today: Number(budgetRow && budgetRow.value) || 0,
          ai_daily_limit: Math.max(1, Number(env.AI_MAX_BATCHES_PER_DAY) || 150)
        });
      } catch (_) {
        return jsonResp({ ok: true, auth_configured: authConfigured, db_ready: false, mode, blocklist });
      }
    }

    if (url.pathname.startsWith("/api/")) {
      if (!isAuthorizedAdmin(request, env)) {
        return jsonResp({ error: "Unauthorized" }, 401);
      }
    }

    if (url.pathname === "/api/dashboard" && request.method === "GET") {
      await loadBloomFilter(env);
      const blocklist = getBlocklistStatus();
      const mode = await getMode(env);
      const dailyLimit = Math.max(1, Number(env.AI_MAX_BATCHES_PER_DAY) || 150);
      if (!hasDb(env)) {
        return jsonResp({ mode, db_ready: false, blocklist, recent: [], pending: [], ai_runs_today: 0, ai_daily_limit: dailyLimit });
      }
      try {
        const budgetKey = "ai_runs_" + todayUtc();
        const recent = (await env.DB.prepare(
          "SELECT domain, verdict, score, source, reason, hits FROM domains_cache ORDER BY updated_at DESC LIMIT 60"
        ).all()).results || [];
        const pending = (await env.DB.prepare(
          "SELECT domain, hits FROM pending_domains ORDER BY hits DESC, last_seen DESC LIMIT 40"
        ).all()).results || [];
        const budgetRow = await env.DB.prepare("SELECT value FROM meta_config WHERE key = ?").bind(budgetKey).first();
        return jsonResp({
          mode,
          db_ready: true,
          blocklist,
          recent,
          pending,
          ai_runs_today: Number(budgetRow && budgetRow.value) || 0,
          ai_daily_limit: dailyLimit
        });
      } catch (_) {
        return jsonResp({ mode, db_ready: false, blocklist, recent: [], pending: [], ai_runs_today: 0, ai_daily_limit: dailyLimit });
      }
    }

    if (url.pathname === "/api/mode" && request.method === "POST") {
      if (!hasDb(env)) return jsonResp({ error: "DB binding missing" }, 503);
      let body;
      try { body = await request.json(); } catch (_) { return jsonResp({ error: "Invalid JSON" }, 400); }
      const mode = body && body.mode;
      if (!["monitor", "balanced", "strict"].includes(mode)) return jsonResp({ error: "Invalid mode" }, 400);
      await env.DB.prepare("INSERT OR REPLACE INTO meta_config (key, value) VALUES ('mode', ?)").bind(mode).run();
      MEM_MODE.value = mode;
      MEM_MODE.expires = nowSec() + 60;
      return jsonResp({ ok: true, mode });
    }

    if (url.pathname === "/api/override" && request.method === "POST") {
      if (!hasDb(env)) return jsonResp({ error: "DB binding missing" }, 503);
      let body;
      try { body = await request.json(); } catch (_) { return jsonResp({ error: "Invalid JSON" }, 400); }
      const normalized = normalizeDomain(body && body.domain);
      const verdict = body && body.verdict;
      if (!normalized || !["allow", "block", "suspicious"].includes(verdict)) {
        return jsonResp({ error: "Invalid domain or verdict" }, 400);
      }
      const ts = nowSec();
      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO domains_cache (domain, verdict, score, reason, source, hits, updated_at) VALUES (?, ?, 1.0, '[manual] override', 'manual', 1, ?) ON CONFLICT(domain) DO UPDATE SET verdict = excluded.verdict, source = 'manual', reason = '[manual] override', updated_at = excluded.updated_at"
        ).bind(normalized, verdict, ts),
        env.DB.prepare("DELETE FROM pending_domains WHERE domain = ?").bind(normalized)
      ]);
      invalidateDecisionCache(normalized);
      return jsonResp({ ok: true, domain: normalized, verdict });
    }

    if (url.pathname === "/api/analyze" && request.method === "POST") {
      const res = await runAiBatch(env);
      return jsonResp(res);
    }

    return new Response("Not Found", { status: 404 });
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runAiBatch(env));
  }
};
