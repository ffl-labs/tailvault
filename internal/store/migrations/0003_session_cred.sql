-- +goose Up
-- SEC-7: remember which passkey created / last stepped up an operator session,
-- so removing a passkey can revoke every session that credential produced.
-- NULL = unknown (session predates this migration); those are revoked
-- conservatively when any passkey of the operator is removed.

ALTER TABLE sessions ADD COLUMN cred_id BLOB;
ALTER TABLE sessions ADD COLUMN step_up_cred_id BLOB;

-- +goose Down
ALTER TABLE sessions DROP COLUMN step_up_cred_id;
ALTER TABLE sessions DROP COLUMN cred_id;
