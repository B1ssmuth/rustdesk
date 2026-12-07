CREATE TABLE windows_monitoring (
    device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    received_at timestamptz NOT NULL,
    metrics jsonb NOT NULL
);
