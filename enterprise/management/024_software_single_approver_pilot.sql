ALTER TABLE software_packages
    ADD COLUMN pilot_approved_at timestamptz,
    ADD COLUMN pilot_scope text,
    ADD CONSTRAINT software_pilot_approval_scope CHECK (
        (pilot_approved_at IS NULL AND pilot_scope IS NULL) OR
        (pilot_approved_at IS NOT NULL AND pilot_scope IS NOT NULL AND
         kind = 'msi' AND signature_verified)
    );

ALTER TABLE software_jobs ADD COLUMN pilot_approval boolean NOT NULL DEFAULT false;
