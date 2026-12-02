CREATE TABLE local_ad_identities (
    username text PRIMARY KEY REFERENCES local_accounts(username) ON DELETE CASCADE,
    sid text NOT NULL UNIQUE CHECK (sid ~ '^S-1(-[0-9]+){2,15}$')
);
CREATE TABLE local_ad_mfa_sessions (
    token_hash text PRIMARY KEY REFERENCES local_sessions(token_hash) ON DELETE CASCADE,
    sid text NOT NULL
);
ALTER TABLE corporate_session_grants DROP CONSTRAINT corporate_session_grants_check;
ALTER TABLE corporate_session_grants ADD COLUMN mode text NOT NULL DEFAULT 'consent'
    CHECK (mode IN ('consent','unattended'));
ALTER TABLE corporate_session_grants ADD CONSTRAINT consent_grant_revocation
    CHECK (mode = 'unattended' OR consumed_at IS NULL OR revoked_at IS NULL);
