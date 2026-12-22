-- +goose Up
-- SPEC §8 data model. Timestamps are INTEGER unix nanoseconds (UTC); 0 never
-- appears for a real time. JSON columns are TEXT. Secret values exist only as
-- ciphertext (dek_wrapped/nonce/ciphertext).

CREATE TABLE operators (
    id              TEXT PRIMARY KEY NOT NULL,
    tailscale_login TEXT NOT NULL UNIQUE,
    created_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE passkeys (
    id            TEXT PRIMARY KEY NOT NULL,
    operator_id   TEXT NOT NULL,
    credential_id BLOB NOT NULL UNIQUE,
    public_key    BLOB NOT NULL,
    sign_count    INTEGER NOT NULL DEFAULT 0,
    aaguid        BLOB,
    name          TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER
) STRICT;
CREATE INDEX passkeys_operator ON passkeys(operator_id);

CREATE TABLE profiles (
    id             TEXT PRIMARY KEY NOT NULL,
    name           TEXT NOT NULL UNIQUE,
    policy_version INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE agents (
    id             TEXT PRIMARY KEY NOT NULL,
    profile_id     TEXT NOT NULL DEFAULT '',
    name           TEXT NOT NULL DEFAULT '',
    node_id        TEXT NOT NULL DEFAULT '',
    node_name      TEXT NOT NULL DEFAULT '',
    tags_json      TEXT NOT NULL DEFAULT '[]',
    pubkey_ed25519 BLOB NOT NULL,
    fingerprint    TEXT NOT NULL UNIQUE,
    status         TEXT NOT NULL CHECK (status IN ('pending','active','revoked')),
    enrolled_by    TEXT NOT NULL DEFAULT '',
    expires_at     INTEGER,
    created_at     INTEGER NOT NULL,
    last_seen_at   INTEGER
) STRICT;
CREATE INDEX agents_status ON agents(status);
CREATE INDEX agents_profile ON agents(profile_id);
CREATE INDEX agents_node ON agents(node_id);

-- principal_id is the agent_id (kind=agent) or operator_id (kind=operator).
CREATE TABLE sessions (
    id_hash      BLOB PRIMARY KEY NOT NULL,
    kind         TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    node_id      TEXT NOT NULL DEFAULT '',
    key_fp       TEXT NOT NULL DEFAULT '',
    step_up_at   INTEGER,
    expires_at   INTEGER NOT NULL,
    created_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_principal ON sessions(principal_id);
CREATE INDEX sessions_expires ON sessions(expires_at);

CREATE TABLE secrets (
    id              TEXT PRIMARY KEY NOT NULL,
    path            TEXT NOT NULL UNIQUE,
    kind            TEXT NOT NULL CHECK (kind IN ('api_key','password','db_admin','ssh_ca','generic')),
    current_version INTEGER NOT NULL,
    rotated_at      INTEGER,
    created_at      INTEGER NOT NULL,
    metadata_json   TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE secret_versions (
    secret_id   TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    version     INTEGER NOT NULL CHECK (version >= 1),
    env_version INTEGER NOT NULL DEFAULT 1,
    key_id      TEXT NOT NULL DEFAULT '',
    dek_wrapped BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    ciphertext  BLOB NOT NULL,
    aad_hash    BLOB NOT NULL,
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (secret_id, version)
) STRICT;
CREATE INDEX secret_versions_created ON secret_versions(created_at);

CREATE TABLE services (
    id         TEXT PRIMARY KEY NOT NULL,
    name       TEXT NOT NULL UNIQUE,
    spec_json  TEXT NOT NULL,
    secret_id  TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE policy_docs (
    version    INTEGER PRIMARY KEY NOT NULL CHECK (version >= 1),
    yaml       BLOB NOT NULL,
    sha256     TEXT NOT NULL,
    applied_by TEXT NOT NULL DEFAULT '',
    applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE approvals (
    id           TEXT PRIMARY KEY NOT NULL,
    agent_id     TEXT NOT NULL,
    node_id      TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL,
    request_json TEXT NOT NULL,
    rule_id      TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL,
    decided_by   TEXT NOT NULL DEFAULT '',
    decided_at   INTEGER,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    scope_json   TEXT NOT NULL DEFAULT '{}'
) STRICT;
CREATE INDEX approvals_status ON approvals(status, created_at);
CREATE INDEX approvals_agent ON approvals(agent_id);

CREATE TABLE leases (
    id           TEXT PRIMARY KEY NOT NULL,
    agent_id     TEXT NOT NULL,
    name         TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL,
    target       TEXT NOT NULL DEFAULT '',
    external_ref TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL,
    issued_at    INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    revoked_at   INTEGER
) STRICT;
CREATE INDEX leases_agent ON leases(agent_id);
CREATE INDEX leases_status_expires ON leases(status, expires_at);

CREATE TABLE audit_events (
    seq        INTEGER PRIMARY KEY NOT NULL,
    ts         INTEGER NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id   TEXT NOT NULL DEFAULT '',
    node_id    TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    decision   TEXT NOT NULL DEFAULT '',
    rule_id    TEXT NOT NULL DEFAULT '',
    status     INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    bytes      INTEGER NOT NULL DEFAULT 0,
    meta_json  TEXT NOT NULL DEFAULT 'null',
    prev_hash  BLOB,
    hash       BLOB
) STRICT;
CREATE INDEX audit_actor ON audit_events(actor_id);
CREATE INDEX audit_action ON audit_events(action);
CREATE INDEX audit_ts ON audit_events(ts);

CREATE TABLE audit_checkpoints (
    seq        INTEGER PRIMARY KEY NOT NULL,
    root_hash  BLOB NOT NULL,
    signature  BLOB NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

-- mk_wrapped_keyd, mk_wrapped_recovery, ssh_ca_pub, schema_version, ...
CREATE TABLE system (
    key   TEXT PRIMARY KEY NOT NULL,
    value BLOB NOT NULL
) STRICT;

-- +goose Down
DROP TABLE system;
DROP TABLE audit_checkpoints;
DROP TABLE audit_events;
DROP TABLE leases;
DROP TABLE approvals;
DROP TABLE policy_docs;
DROP TABLE services;
DROP TABLE secret_versions;
DROP TABLE secrets;
DROP TABLE sessions;
DROP TABLE agents;
DROP TABLE profiles;
DROP TABLE passkeys;
DROP TABLE operators;
