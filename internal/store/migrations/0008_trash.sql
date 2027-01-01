-- +goose Up
-- Trash. A deleted secret moves, with all its versions, into these two tables
-- and stays restorable until it is destroyed or its retention ends. They are
-- copies of secrets and secret_versions (same columns, same checks) plus the
-- delete record, with no foreign keys to the live tables and no UNIQUE(path): a
-- path can be trashed more than once, and re-created while an older copy waits.
-- Nothing that reads secrets or secret_versions sees the trash, so no reader
-- needs a "not deleted" filter.
--
-- Rolling back to a release without this migration needs the database as it was
-- before the upgrade: an older binary refuses a schema it does not know.

CREATE TABLE trash_secrets (
    id              TEXT PRIMARY KEY NOT NULL,
    path            TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('api_key','password','db_admin','ssh_ca','generic')),
    current_version INTEGER NOT NULL,
    rotated_at      INTEGER,
    created_at      INTEGER NOT NULL,
    metadata_json   TEXT NOT NULL DEFAULT '{}',
    origin          TEXT NOT NULL DEFAULT 'operator' CHECK (origin IN ('operator','agent','import')),
    created_by      TEXT NOT NULL DEFAULT '',
    deleted_at      INTEGER NOT NULL,
    deleted_by      TEXT NOT NULL DEFAULT '',
    -- The policy entries removed together with the secret (JSON list), so a
    -- restore can show them. Never re-applied silently.
    removed_entries_json TEXT NOT NULL DEFAULT '[]'
) STRICT;
CREATE INDEX trash_secrets_path ON trash_secrets(path);
CREATE INDEX trash_secrets_deleted ON trash_secrets(deleted_at);

CREATE TABLE trash_secret_versions (
    secret_id      TEXT NOT NULL,
    version        INTEGER NOT NULL CHECK (version >= 1),
    env_version    INTEGER NOT NULL DEFAULT 1,
    key_id         TEXT NOT NULL DEFAULT '',
    dek_wrapped    BLOB NOT NULL,
    nonce          BLOB NOT NULL,
    ciphertext     BLOB NOT NULL,
    aad_hash       BLOB NOT NULL,
    created_by     TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','pending_activation','rejected')),
    fingerprint    TEXT NOT NULL DEFAULT '',
    approval_id    TEXT NOT NULL DEFAULT '',
    aad_version    INTEGER NOT NULL DEFAULT 1 CHECK (aad_version >= 1),
    writer_profile TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (secret_id, version)
) STRICT;

-- +goose Down
DROP TABLE trash_secret_versions;
DROP TABLE trash_secrets;
