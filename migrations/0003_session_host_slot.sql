-- Dual-slot ephemeral upload sessions (client endpoint + Cloud PC / VDA host sharing one 15-min token)
ALTER TABLE sessions ADD COLUMN client_consumed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN host_status TEXT NOT NULL DEFAULT 'pending' CHECK (host_status IN ('pending', 'ready', 'consumed'));
ALTER TABLE sessions ADD COLUMN host_payload_json TEXT;
