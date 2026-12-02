ALTER TABLE ad_workstations ADD COLUMN computer_sid text;
ALTER TABLE ad_workstations ADD COLUMN account_enabled boolean NOT NULL DEFAULT false;
CREATE INDEX ad_workstations_computer_sid ON ad_workstations(computer_sid);
ALTER TABLE devices ADD COLUMN auto_enrollment_ad_id uuid;
CREATE INDEX devices_auto_enrollment_dns ON devices(lower(rtrim(dns_name,'.')));
CREATE INDEX devices_auto_enrollment_ad_id ON devices(auto_enrollment_ad_id);

CREATE TABLE auto_enrollment_limits (
    source text PRIMARY KEY,
    minute timestamptz NOT NULL,
    attempts integer NOT NULL
);
