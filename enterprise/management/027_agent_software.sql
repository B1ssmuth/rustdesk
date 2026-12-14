CREATE TABLE agent_software_packages (
    id uuid PRIMARY KEY,
    sha256 text NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes BETWEEN 1 AND 536870912),
    filename text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('msi','exe')),
    metadata jsonb NOT NULL,
    signature text NOT NULL CHECK (signature IN ('verified','unsigned')),
    uploaded_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE native_windows_jobs ADD COLUMN installer_started_at timestamptz;
ALTER TABLE native_windows_jobs ADD COLUMN installer_progress bigint CHECK (installer_progress >= 0);
CREATE INDEX native_windows_jobs_install_history
    ON native_windows_jobs(device_id, created_at DESC, id) WHERE operation='software_install';

-- Carry forward previously verified MSI packages and their immutable private
-- blobs. Legacy EXEs and unverified MSIs require validation through the new flow.
INSERT INTO agent_software_packages (id,sha256,size_bytes,filename,kind,metadata,signature,uploaded_by,created_at)
SELECT id,sha256,size_bytes,original_name,'msi',jsonb_build_object(
    'product_code',msi_product_code,'upgrade_code',msi_upgrade_code,'name',msi_name,
    'publisher',coalesce(msi_publisher,''),'version',version,'architecture',architecture),
    'verified',added_by,added_at
FROM software_packages
WHERE kind='msi' AND signature_verified AND size_bytes BETWEEN 1 AND 536870912
  AND msi_product_code IS NOT NULL AND msi_upgrade_code IS NOT NULL AND nullif(trim(msi_name),'') IS NOT NULL;
