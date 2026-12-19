ALTER TABLE threats ADD COLUMN tickers_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE threats ADD COLUMN exposure_type TEXT;
ALTER TABLE threats ADD COLUMN ops_state TEXT;
ALTER TABLE threats ADD COLUMN kill_switch_risk INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS equity_signals (
  ticker TEXT PRIMARY KEY,
  index_name TEXT NOT NULL,
  company_name TEXT NOT NULL,
  exposure_type TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  days_active INTEGER NOT NULL DEFAULT 1,
  current_ops_state TEXT NOT NULL,
  stage TEXT NOT NULL,
  disclosure_filed INTEGER NOT NULL DEFAULT 0,
  kill_switch_risk INTEGER NOT NULL DEFAULT 0,
  headline TEXT NOT NULL DEFAULT '',
  cited_threat_ids_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_equity_signals_last_seen ON equity_signals (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_equity_signals_ops_state ON equity_signals (current_ops_state, days_active DESC);
