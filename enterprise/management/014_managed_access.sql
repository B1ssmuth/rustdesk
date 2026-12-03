CREATE TABLE managed_ad_accounts (
    username text PRIMARY KEY REFERENCES local_accounts(username) ON DELETE CASCADE
);

CREATE TABLE managed_device_leases (
    device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    ad_id uuid NOT NULL UNIQUE,
    agent_hash text NOT NULL,
    public_key bytea NOT NULL UNIQUE CHECK (octet_length(public_key)=32),
    valid_until timestamptz NOT NULL
);

CREATE TABLE managed_enrollment_requests (
    request_id uuid PRIMARY KEY,
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '3 minutes')
);

CREATE INDEX managed_enrollment_requests_expiry ON managed_enrollment_requests(expires_at);
