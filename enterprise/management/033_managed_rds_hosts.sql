ALTER TABLE ad_workstations ADD COLUMN operating_system text,
 ADD COLUMN account_control bigint, ADD COLUMN device_class text;
ALTER TABLE devices ADD COLUMN session_snapshot text, ADD COLUMN sessions_at timestamptz;
ALTER TABLE windows_sessions ADD COLUMN last_input_at timestamptz, ADD COLUMN session_target text;
CREATE INDEX current_session_owner ON windows_sessions(user_sid,device_id) WHERE current;

-- AD Sync replaces directory rows transactionally. Keep approvals across refreshes.
CREATE TABLE managed_rds_hosts (
 ad_id uuid PRIMARY KEY, computer_sid text UNIQUE NOT NULL, fqdn text UNIQUE NOT NULL,
 hotel text NOT NULL, display_name text NOT NULL, added_by text NOT NULL,
 added_at timestamptz NOT NULL DEFAULT now(), revoked_by text, revoked_at timestamptz,
 device_id uuid UNIQUE REFERENCES devices(id), agent_hash text, endpoint_key text UNIQUE,
 verified_until timestamptz, verification_failed boolean NOT NULL DEFAULT false
);
CREATE VIEW eligible_rds AS
 SELECT r.* FROM managed_rds_hosts r JOIN ad_workstations a ON a.object_id=r.ad_id
 WHERE r.revoked_at IS NULL AND a.account_enabled AND a.computer_sid=r.computer_sid
 AND a.dns_name=r.fqdn AND a.device_class='server';
CREATE VIEW live_rds AS
 SELECT r.* FROM eligible_rds r JOIN devices d ON d.id=r.device_id
 WHERE d.enabled AND d.windows_enrollment AND d.computer_sid=r.computer_sid AND d.dns_name=r.fqdn
 AND d.agent_hash=r.agent_hash AND r.verified_until>clock_timestamp() AND NOT r.verification_failed;
CREATE TABLE rds_shadow_requests (
 id uuid PRIMARY KEY, device_id uuid NOT NULL, actor text NOT NULL, target text NOT NULL,
 mode text NOT NULL, requested_at timestamptz DEFAULT clock_timestamp(), job_id uuid UNIQUE,
 stage text NOT NULL DEFAULT 'requested'
);
