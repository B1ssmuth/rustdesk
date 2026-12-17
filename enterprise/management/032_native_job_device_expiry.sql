-- Expiration and bounded cleanup run per device, including non-queued jobs.
-- Keep the partial queue index for dispatch and the global expiry index.
CREATE INDEX native_windows_jobs_device_expiry ON native_windows_jobs(device_id, expires_at);
