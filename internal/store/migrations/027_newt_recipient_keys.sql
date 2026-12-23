-- Authenticated X25519 recipient keys advertised by enrolled RMM agents.
-- Public keys only; never persist private keys or Newt credentials.
CREATE TABLE newt_agent_recipient_keys (
 device_id bigint PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 agent_id text NOT NULL,
 recipient_public_key bytea NOT NULL CHECK(octet_length(recipient_public_key)=32),
 recipient_key_hash bytea NOT NULL CHECK(octet_length(recipient_key_hash)=32),
 registered_at timestamptz NOT NULL DEFAULT now(),
 last_confirmed_at timestamptz NOT NULL DEFAULT now(),
 revoked_at timestamptz
);
CREATE INDEX newt_agent_recipient_keys_hash ON newt_agent_recipient_keys(recipient_key_hash);
