import fs from "node:fs";
import path from "node:path";

const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:[.][a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const NL = String.fromCharCode(10);
const CR = String.fromCharCode(13);

const SOURCES = [
  {
    name: "hagezi-pro",
    urls: [
      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
      "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/pro-onlydomains.txt",
      "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt"
    ]
  },
  {
    name: "oisd-big",
    urls: [
      "https://raw.githubusercontent.com/sjhgvr/oisd/refs/heads/main/domainswild2_big.txt",
      "https://big.oisd.nl/domainswild2"
    ]
  }
];

const SAFE_ROOTS = new Set([
  "cloudflare.com",
  "github.com",
  "githubusercontent.com",
  "one.one.one.one",
  "dns.google",
  "google.com",
  "googleapis.com",
  "gstatic.com",
  "youtube.com",
  "apple.com",
  "icloud.com",
  "microsoft.com",
  "windows.com",
  "mozilla.org",
  "android.com"
]);

function hash1(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function hash2(str) {
  let h = 5381;
  for (let i = 0; i < str.length; i++) {
    h = (Math.imul(h, 33) ^ str.charCodeAt(i)) >>> 0;
  }
  return (h | 1) >>> 0;
}

function cleanLine(raw) {
  let s = String(raw || "").replaceAll(CR, "").trim().toLowerCase();
  if (!s || s.startsWith("#") || s.startsWith("!") || s.startsWith("@@")) return null;
  if (s.includes(" #")) s = s.split(" #")[0].trim();
  if (s.startsWith("0.0.0.0 ") || s.startsWith("127.0.0.1 ")) {
    s = s.split(" ").pop().trim();
  }
  if (s.startsWith("||")) s = s.slice(2);
  if (s.endsWith("^")) s = s.slice(0, -1);
  while (s.startsWith("*.")) s = s.slice(2);
  while (s.endsWith(".")) s = s.slice(0, -1);
  if (!HOSTNAME_RE.test(s)) return null;
  return s;
}

async function fetchSource(source) {
  let lastErr = null;
  for (const url of source.urls) {
    try {
      const resp = await fetch(url, { headers: { "User-Agent": "vexon-dns-blocklist-builder" } });
      if (!resp.ok) {
        lastErr = new Error(source.name + " HTTP " + resp.status);
        continue;
      }
      return { name: source.name, url, text: await resp.text() };
    } catch (err) {
      lastErr = err;
    }
  }
  console.warn("WARN: failed to fetch " + source.name + ": " + String(lastErr));
  return null;
}

function compressWildcards(domainSet) {
  const list = [...domainSet].sort((a, b) => {
    const da = a.split(".").length;
    const db = b.split(".").length;
    return da !== db ? da - db : a.localeCompare(b);
  });
  const kept = new Set();
  for (const d of list) {
    if (SAFE_ROOTS.has(d)) continue;
    const labels = d.split(".");
    let covered = false;
    for (let i = 1; i < labels.length - 1; i++) {
      if (kept.has(labels.slice(i).join("."))) {
        covered = true;
        break;
      }
    }
    if (!covered) kept.add(d);
  }
  return [...kept];
}

function buildBloomBuffer(domains, bitsPerItem = 20, k = 13) {
  const rawBits = Math.max(64, domains.length * bitsPerItem);
  const mBits = Math.ceil(rawBits / 8) * 8;
  const byteLen = 16 + (mBits / 8);
  const buf = new Uint8Array(byteLen);
  buf[0] = 0x56;
  buf[1] = 0x58;
  buf[2] = 0x42;
  buf[3] = 0x46;
  buf[4] = 1;
  buf[5] = k;
  const view = new DataView(buf.buffer);
  view.setUint32(8, mBits, true);
  view.setUint32(12, domains.length, true);

  for (const d of domains) {
    const h1 = hash1(d);
    const h2 = hash2(d);
    for (let i = 0; i < k; i++) {
      const idx = ((h1 + Math.imul(i, h2)) >>> 0) % mBits;
      buf[16 + (idx >>> 3)] |= 1 << (idx & 7);
    }
  }
  return { buf, mBits, k };
}

async function main() {
  const rawDomains = new Set();
  const loadedSources = [];

  for (const src of SOURCES) {
    const res = await fetchSource(src);
    if (!res) continue;
    let added = 0;
    for (const line of res.text.split(NL)) {
      const d = cleanLine(line);
      if (d) {
        rawDomains.add(d);
        added += 1;
      }
    }
    loadedSources.push({ name: res.name, url: res.url, lines: added });
  }

  const domains = compressWildcards(rawDomains);
  if (domains.length < 1000) {
    throw new Error("Too few domains collected: " + domains.length);
  }

  const { buf, mBits, k } = buildBloomBuffer(domains, 20, 13);
  const outDir = path.join(process.cwd(), "public");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "blocklist.bin"), buf);

  const meta = {
    ready: true,
    domains: domains.length,
    bits: mBits,
    hashes: k,
    bytes: buf.length,
    updated_at: new Date().toISOString().slice(0, 10),
    sources: loadedSources.map((s) => s.name)
  };
  fs.writeFileSync(path.join(outDir, "blocklist.meta.json"), JSON.stringify(meta, null, 2) + NL);
  console.log("Built Bloom filter:", meta);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
