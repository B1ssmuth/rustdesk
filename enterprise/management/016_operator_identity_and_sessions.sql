ALTER TABLE local_ad_identities ADD COLUMN login text;
ALTER TABLE audit ADD COLUMN actor_display_name text;
ALTER TABLE audit ADD COLUMN actor_sid text;

ALTER TABLE devices ADD COLUMN windows_inventory_known boolean;
ALTER TABLE windows_sessions ADD COLUMN ended_at timestamptz;
ALTER TABLE windows_sessions ADD COLUMN absent_at timestamptz;
ALTER TABLE windows_sessions ADD COLUMN last_active_at timestamptz;
ALTER TABLE windows_sessions ADD CONSTRAINT windows_sessions_end_after_start
    CHECK (ended_at >= logon_at);
CREATE INDEX windows_sessions_last_active ON windows_sessions
    (device_id, last_active_at DESC, last_seen DESC)
    WHERE last_active_at IS NOT NULL;
