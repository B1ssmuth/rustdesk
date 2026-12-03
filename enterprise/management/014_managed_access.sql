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
