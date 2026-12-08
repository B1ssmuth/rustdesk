CREATE TABLE software_installer_events (
    device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    record_id bigint NOT NULL CHECK (record_id >= 0),
    observed_at timestamptz NOT NULL,
    kind text NOT NULL CHECK (kind IN ('start','install','remove')),
    package_path text,
    product_name text,
    product_version text,
    publisher text,
    result integer,
    PRIMARY KEY (device_id, record_id, observed_at)
);
CREATE INDEX software_installer_events_device_time
    ON software_installer_events(device_id, observed_at DESC, record_id DESC);
