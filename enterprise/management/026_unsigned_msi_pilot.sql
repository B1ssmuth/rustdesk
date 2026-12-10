ALTER TABLE software_packages DROP CONSTRAINT software_pilot_approval_scope;
ALTER TABLE software_packages ADD CONSTRAINT software_pilot_approval_scope CHECK (
    (pilot_approved_at IS NULL AND pilot_scope IS NULL) OR
    (pilot_approved_at IS NOT NULL AND pilot_scope IS NOT NULL AND kind = 'msi')
);
