ALTER TABLE threats ADD COLUMN incident_start TEXT;
ALTER TABLE threats ADD COLUMN disclosed_at TEXT;
ALTER TABLE threats ADD COLUMN earnings_warning INTEGER NOT NULL DEFAULT 0;
ALTER TABLE threats ADD COLUMN ops_unaffected INTEGER NOT NULL DEFAULT 0;
ALTER TABLE threats ADD COLUMN funds_safe_confirmed INTEGER NOT NULL DEFAULT 0;

ALTER TABLE equity_signals ADD COLUMN incident_start TEXT;
ALTER TABLE equity_signals ADD COLUMN disclosed_at TEXT;
ALTER TABLE equity_signals ADD COLUMN earnings_warning INTEGER NOT NULL DEFAULT 0;
ALTER TABLE equity_signals ADD COLUMN ops_unaffected INTEGER NOT NULL DEFAULT 0;
ALTER TABLE equity_signals ADD COLUMN funds_safe_confirmed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE equity_signals ADD COLUMN summary TEXT NOT NULL DEFAULT '';
ALTER TABLE equity_signals ADD COLUMN source_url TEXT NOT NULL DEFAULT '';
