-- Anonymous aggregate telemetry events (zero raw IPs, hostnames, usernames, SSIDs, or custom FQDNs)
CREATE TABLE IF NOT EXISTS telemetry_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL,
  day_utc TEXT NOT NULL,
  event_type TEXT NOT NULL CHECK (
    event_type IN (
      'scan_complete',
      'script_merged',
      'script_session_created',
      'ai_request',
      'feedback_submit',
      'client_error',
      'export_action'
    )
  ),
  profile TEXT,
  verdict TEXT,
  score_bucket TEXT,
  os_family TEXT,
  browser_family TEXT,
  country TEXT,
  colo TEXT,
  tls_inspected INTEGER NOT NULL DEFAULT 0,
  udp_w365_state TEXT,
  udp_citrix_state TEXT,
  used_script INTEGER NOT NULL DEFAULT 0,
  used_custom_target INTEGER NOT NULL DEFAULT 0,
  ai_mode TEXT,
  outcome TEXT,
  error_code TEXT,
  duration_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_telemetry_day_type ON telemetry_events (day_utc, event_type);
CREATE INDEX IF NOT EXISTS idx_telemetry_created ON telemetry_events (created_at);

-- Daily aggregated per-check reliability counters (no custom FQDNs stored)
CREATE TABLE IF NOT EXISTS check_daily_stats (
  day_utc TEXT NOT NULL,
  check_id TEXT NOT NULL,
  pass_count INTEGER NOT NULL DEFAULT 0,
  warn_count INTEGER NOT NULL DEFAULT 0,
  fail_count INTEGER NOT NULL DEFAULT 0,
  tls_inspected_count INTEGER NOT NULL DEFAULT 0,
  latency_sum_ms INTEGER NOT NULL DEFAULT 0,
  latency_samples INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day_utc, check_id)
);

-- In-app feedback -> GitHub issue audit & duplicate suppression
CREATE TABLE IF NOT EXISTS feedback_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('bug', 'feature')),
  content_hash TEXT NOT NULL,
  github_issue_number INTEGER,
  github_issue_url TEXT,
  webhook_status TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_feedback_hash_created ON feedback_reports (content_hash, created_at);

-- Short-lived Workers AI response deduplication cache (15 min TTL)
CREATE TABLE IF NOT EXISTS ai_response_cache (
  cache_key TEXT PRIMARY KEY,
  mode TEXT NOT NULL,
  response_text TEXT NOT NULL,
  model TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_cache_expires ON ai_response_cache (expires_at);

-- Atomic global hourly Workers AI neuron burst circuit breaker (UTC hour key: YYYY-MM-DDTHH)
CREATE TABLE IF NOT EXISTS ai_hourly_usage (
  hour_utc TEXT PRIMARY KEY,
  neurons_used INTEGER NOT NULL DEFAULT 0,
  requests_count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);
