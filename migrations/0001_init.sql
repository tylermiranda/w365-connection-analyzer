-- Ephemeral 15-minute companion script upload sessions (strongly consistent)
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  write_token_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'ready')),
  payload_json TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);

-- Atomic global daily Workers AI neuron accounting (UTC day key: YYYY-MM-DD)
CREATE TABLE IF NOT EXISTS ai_daily_usage (
  day_utc TEXT PRIMARY KEY,
  neurons_used INTEGER NOT NULL DEFAULT 0,
  requests_count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

-- Salted hourly per-IP-hash rate limiting (zero raw IP persistence)
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_expires_at ON rate_limits (expires_at);
