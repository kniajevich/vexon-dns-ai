CREATE TABLE IF NOT EXISTS domains_cache (
  domain TEXT PRIMARY KEY,
  verdict TEXT NOT NULL CHECK (verdict IN ('allow', 'block', 'suspicious')),
  score REAL NOT NULL DEFAULT 0.0,
  reason TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'rule',
  hits INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_domains (
  domain TEXT PRIMARY KEY,
  hits INTEGER NOT NULL DEFAULT 1,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta_config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

INSERT OR IGNORE INTO meta_config (key, value) VALUES ('mode', 'balanced');

CREATE INDEX IF NOT EXISTS idx_pending_hits ON pending_domains(hits DESC, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_cache_verdict ON domains_cache(verdict, updated_at DESC);