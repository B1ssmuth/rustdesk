CREATE TABLE native_windows_agents (
    device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    agent_hash text NOT NULL,
    seen_at timestamptz NOT NULL
);

CREATE TABLE native_windows_jobs (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    agent_hash text NOT NULL,
    username text NOT NULL,
    operator_sid text NOT NULL,
    session_hash text NOT NULL,
    operation text NOT NULL,
    arguments jsonb NOT NULL,
    state text NOT NULL CHECK (state IN ('queued','running','completed','failed','scheduled','cancelled','expired','unconfirmed')),
    expires_at timestamptz NOT NULL,
    claim_nonce text,
    scheduled_at timestamptz,
    result jsonb
);
CREATE INDEX native_windows_jobs_queue ON native_windows_jobs(device_id, expires_at) WHERE state='queued';
CREATE INDEX native_windows_jobs_expiry ON native_windows_jobs(expires_at);
