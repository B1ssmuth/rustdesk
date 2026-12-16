ALTER TABLE windows_removal_recipes
    ALTER COLUMN ou_path DROP NOT NULL,
    ADD COLUMN device_id uuid,
    ADD COLUMN execution_profile jsonb,
    ADD COLUMN revoked_by text;
-- Keep an immutable scope even if a workstation is removed from the catalog.
ALTER TABLE windows_removal_recipes ADD CONSTRAINT removal_recipe_scope
    CHECK (num_nonnulls(device_id,ou_path) = 1);
CREATE UNIQUE INDEX windows_removal_recipes_active_device_target
    ON windows_removal_recipes (device_id, fingerprint) WHERE revoked_at IS NULL AND device_id IS NOT NULL;

CREATE TABLE windows_maintenance_policies (
    id uuid PRIMARY KEY,
    device_id uuid,
    ou_path text[],
    kind text NOT NULL CHECK (kind IN ('service','restart')),
    target text NOT NULL,
    rule jsonb NOT NULL,
    approved_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    revoked_by text,
    CHECK (num_nonnulls(device_id,ou_path) = 1 AND (ou_path IS NULL OR cardinality(ou_path) > 0))
);
CREATE UNIQUE INDEX windows_maintenance_policies_device
    ON windows_maintenance_policies (device_id,kind,lower(target)) WHERE revoked_at IS NULL AND device_id IS NOT NULL;
CREATE UNIQUE INDEX windows_maintenance_policies_ou
    ON windows_maintenance_policies (ou_path,kind,lower(target)) WHERE revoked_at IS NULL AND ou_path IS NOT NULL;
