CREATE TABLE windows_removal_recipes (
    id uuid PRIMARY KEY,
    ou_path text[] NOT NULL CHECK (cardinality(ou_path) > 0),
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    image_sha256 text CHECK (image_sha256 ~ '^[0-9a-f]{64}$'),
    kind text NOT NULL CHECK (kind IN ('exe','msi')),
    name text NOT NULL,
    version text NOT NULL,
    publisher text NOT NULL,
    approved_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);
CREATE UNIQUE INDEX windows_removal_recipes_active_scope_target
    ON windows_removal_recipes (ou_path, fingerprint) WHERE revoked_at IS NULL;
