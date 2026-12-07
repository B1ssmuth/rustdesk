CREATE TABLE windows_usage_events (
    device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event_id uuid NOT NULL,
    session_id integer NOT NULL,
    user_sid text NOT NULL,
    username text NOT NULL,
    logon_at timestamptz NOT NULL,
    transport text NOT NULL CHECK (transport IN ('console', 'rdp', 'unknown')),
    kind text NOT NULL CHECK (kind IN
        ('local_logon', 'rdp_connect', 'rdp_disconnect', 'lock', 'unlock', 'logoff')),
    observed_at timestamptz NOT NULL CHECK (observed_at >= logon_at),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (device_id, event_id)
);
CREATE INDEX windows_usage_recent ON windows_usage_events (device_id, observed_at DESC);
CREATE INDEX windows_usage_session ON windows_usage_events
    (device_id, session_id, user_sid, logon_at, observed_at);
