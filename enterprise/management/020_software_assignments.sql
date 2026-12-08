CREATE TABLE software_jobs (
    id uuid PRIMARY KEY,
    package_id uuid NOT NULL REFERENCES software_packages(id),
    scope_id text NOT NULL,
    gpo_id uuid NOT NULL,
    group_dn text NOT NULL,
    unc_path text NOT NULL,
    operation text NOT NULL CHECK (operation IN ('install','upgrade','remove')),
    state text NOT NULL DEFAULT 'created' CHECK (state IN ('created','assigned','completed','cancelled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by text NOT NULL,
    assigned_at timestamptz,
    finished_at timestamptz,
    gpo_version bigint,
    revision bigint,
    waiting_revision bigint
);
CREATE UNIQUE INDEX software_pending_job ON software_jobs(gpo_id, package_id)
    WHERE state IN ('created','assigned');

CREATE TABLE software_job_targets (
    job_id uuid NOT NULL REFERENCES software_jobs(id),
    ad_id uuid NOT NULL,
    host text NOT NULL,
    hostname text NOT NULL,
    ou_path text[] NOT NULL,
    hotel text NOT NULL,
    confirmed_at timestamptz,
    PRIMARY KEY (job_id, ad_id)
);
