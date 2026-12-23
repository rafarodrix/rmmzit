-- Durable, single-use Newt enrollment grants. NEVER store the credential
-- or an encrypted envelope in device_tasks or a visible job result.
CREATE TABLE newt_enrollment_claims (
 operation_id text PRIMARY KEY,
 device_id bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 agent_id text NOT NULL,
 pangolin_site_id bigint NOT NULL CHECK (pangolin_site_id > 0),
 recipient_key_hash bytea NOT NULL CHECK (octet_length(recipient_key_hash)=32),
 state text NOT NULL DEFAULT 'READY'
   CHECK (state IN ('READY','CLAIMED','APPLIED','REJECTED','UNCERTAIN')),
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 claimed_at timestamptz,
 finished_at timestamptz,
 CHECK (length(operation_id) BETWEEN 1 AND 128),
 CHECK (length(agent_id) BETWEEN 1 AND 128)
);
CREATE INDEX newt_enrollment_claims_device ON newt_enrollment_claims(device_id, created_at DESC);
CREATE INDEX newt_enrollment_claims_expiration ON newt_enrollment_claims(expires_at) WHERE state='READY';
