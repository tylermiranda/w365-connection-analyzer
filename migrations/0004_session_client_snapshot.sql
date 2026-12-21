-- Ephemeral 15-minute cached client+browser snapshot for VDA local-view fallback when corporate proxies block uploads
ALTER TABLE sessions ADD COLUMN client_snapshot_json TEXT;
