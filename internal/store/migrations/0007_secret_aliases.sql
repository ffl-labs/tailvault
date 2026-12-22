-- +goose Up
-- Secret move (docs/design/secret-move.md). A secret's path is its name, not its
-- identity: `secret move` renames secrets.path in place (id, versions, rotation
-- state and audit history stay). secret_aliases keeps the OLD path usable for a
-- grace period: `tailvault run --secret <old path>` still releases the secret
-- (authorised against its NEW path, audited as secret.alias_use with the caller)
-- until expires_at, after which the old path is not_found. Keyed by secret id,
-- so a second move of the same secret does not strand its first alias. Paths only,
-- never values.

CREATE TABLE secret_aliases (
    old_path   TEXT PRIMARY KEY NOT NULL,
    secret_id  TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    moved_by   TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX secret_aliases_secret ON secret_aliases(secret_id);
CREATE INDEX secret_aliases_expires ON secret_aliases(expires_at);

-- +goose Down
DROP TABLE secret_aliases;
