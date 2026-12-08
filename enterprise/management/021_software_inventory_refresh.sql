CREATE TABLE software_inventory_refresh (
    device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
