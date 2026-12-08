CREATE TABLE software_categories (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 100)
);
CREATE UNIQUE INDEX software_category_name ON software_categories(lower(name));

CREATE TABLE software_products (
    id uuid PRIMARY KEY,
    category_id uuid NOT NULL REFERENCES software_categories(id),
    name text NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 160),
    publisher text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    archived_at timestamptz,
    added_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    added_by text NOT NULL
);
CREATE UNIQUE INDEX software_product_name ON software_products(category_id, lower(name));

CREATE TABLE software_packages (
    id uuid PRIMARY KEY,
    product_id uuid NOT NULL REFERENCES software_products(id),
    version text NOT NULL,
    architecture text NOT NULL CHECK (architecture IN ('x86','x64','arm64')),
    supported_os text NOT NULL DEFAULT '',
    original_name text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('msi','exe')),
    sha256 text NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    msi_product_code uuid,
    msi_upgrade_code uuid,
    msi_name text,
    msi_publisher text,
    signature_verified boolean NOT NULL,
    added_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    added_by text NOT NULL,
    added_sid text NOT NULL,
    approved_at timestamptz,
    approved_by text,
    CHECK (kind = 'msi' OR approved_at IS NULL),
    CHECK (kind <> 'msi' OR (msi_product_code IS NOT NULL AND msi_upgrade_code IS NOT NULL)),
    UNIQUE (product_id, version, architecture, kind)
);
