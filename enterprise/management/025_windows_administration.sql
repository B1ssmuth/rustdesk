ALTER TABLE native_windows_agents ADD COLUMN protocol smallint NOT NULL DEFAULT 1;
ALTER TABLE native_windows_jobs ADD COLUMN created_at timestamptz NOT NULL DEFAULT clock_timestamp();
ALTER TABLE native_windows_jobs ADD COLUMN software_product jsonb;
CREATE INDEX native_windows_jobs_software_history
    ON native_windows_jobs(device_id, created_at DESC, id) WHERE operation='software_remove';
