CREATE TABLE IF NOT EXISTS threats (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  verification_status TEXT NOT NULL,
  severity TEXT NOT NULL,
  epss_score REAL,
  epss_percentile REAL,
  country_iso TEXT NOT NULL,
  country_name TEXT,
  lat REAL NOT NULL,
  lon REAL NOT NULL,
  vendor TEXT,
  product TEXT,
  sector TEXT,
  companies_json TEXT NOT NULL DEFAULT '[]',
  suppliers_json TEXT NOT NULL DEFAULT '[]',
  actors_json TEXT NOT NULL DEFAULT '[]',
  cve_ids_json TEXT NOT NULL DEFAULT '[]',
  summary TEXT,
  action TEXT,
  raw_url TEXT,
  published_at TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_threats_last_seen ON threats (last_seen);
CREATE INDEX IF NOT EXISTS idx_threats_source ON threats (source);
CREATE INDEX IF NOT EXISTS idx_threats_country ON threats (country_iso);

CREATE TABLE IF NOT EXISTS daily_briefs (
  brief_date TEXT PRIMARY KEY,
  model_id TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  neurons_used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
  key TEXT PRIMARY KEY,
  payload_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingest_runs (
  run_id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  duration_ms INTEGER NOT NULL,
  feeds_ok_json TEXT NOT NULL,
  feeds_failed_json TEXT NOT NULL,
  ai_status TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ingest_runs_started ON ingest_runs (started_at DESC);
