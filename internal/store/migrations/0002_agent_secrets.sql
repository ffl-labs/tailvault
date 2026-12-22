-- +goose Up
-- S26: agent-written secrets. Origin/creator on the secret, and per-version
-- status (active | pending_activation | rejected), keyed fingerprint and the
-- activation approval. current_version 0 = no active version yet.

ALTER TABLE secrets ADD COLUMN origin TEXT NOT NULL DEFAULT 'operator' CHECK (origin IN ('operator','agent','import'));
ALTER TABLE secrets ADD COLUMN created_by TEXT NOT NULL DEFAULT '';

ALTER TABLE secret_versions ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','pending_activation','rejected'));
ALTER TABLE secret_versions ADD COLUMN fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE secret_versions ADD COLUMN approval_id TEXT NOT NULL DEFAULT '';

-- At most one pending version per secret (also closes the rotate race).
CREATE UNIQUE INDEX secret_versions_one_pending ON secret_versions(secret_id) WHERE status = 'pending_activation';

-- +goose Down
DROP INDEX secret_versions_one_pending;
ALTER TABLE secret_versions DROP COLUMN approval_id;
ALTER TABLE secret_versions DROP COLUMN fingerprint;
ALTER TABLE secret_versions DROP COLUMN status;
ALTER TABLE secrets DROP COLUMN created_by;
ALTER TABLE secrets DROP COLUMN origin;
