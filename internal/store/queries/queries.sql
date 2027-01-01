-- name: GetSystem :one
SELECT value FROM system WHERE key = sqlc.arg(key);

-- name: PutSystem :exec
INSERT INTO system (key, value) VALUES (sqlc.arg(key), sqlc.arg(value))
ON CONFLICT(key) DO UPDATE SET value = excluded.value;

-- name: CreateOperator :exec
INSERT INTO operators (id, tailscale_login, created_at)
VALUES (sqlc.arg(id), sqlc.arg(tailscale_login), sqlc.arg(created_at));

-- name: GetOperatorByLogin :one
SELECT * FROM operators WHERE tailscale_login = sqlc.arg(login);

-- name: ListOperators :many
SELECT * FROM operators ORDER BY id;

-- name: CreatePasskey :exec
INSERT INTO passkeys (id, operator_id, credential_id, public_key, sign_count, aaguid, name, created_at, last_used_at)
VALUES (sqlc.arg(id), sqlc.arg(operator_id), sqlc.arg(credential_id), sqlc.arg(public_key), sqlc.arg(sign_count),
        sqlc.arg(aaguid), sqlc.arg(name), sqlc.arg(created_at), sqlc.arg(last_used_at));

-- name: GetPasskeyByCredentialID :one
SELECT * FROM passkeys WHERE credential_id = sqlc.arg(credential_id);

-- name: ListPasskeys :many
SELECT * FROM passkeys
WHERE (sqlc.arg(operator_id) = '' OR operator_id = sqlc.arg(operator_id))
ORDER BY id;

-- name: UpdatePasskeyUse :execrows
UPDATE passkeys SET sign_count = sqlc.arg(sign_count), last_used_at = sqlc.arg(used_at) WHERE id = sqlc.arg(id);

-- name: DeletePasskey :execrows
DELETE FROM passkeys WHERE id = sqlc.arg(id);

-- name: UpsertProfile :exec
INSERT INTO profiles (id, name, policy_version)
VALUES (sqlc.arg(id), sqlc.arg(name), sqlc.arg(policy_version))
ON CONFLICT(name) DO UPDATE SET policy_version = excluded.policy_version;

-- name: GetProfileByName :one
SELECT * FROM profiles WHERE name = sqlc.arg(name);

-- name: ListProfiles :many
SELECT * FROM profiles ORDER BY name;

-- name: CreateAgent :exec
INSERT INTO agents (id, profile_id, name, node_id, node_name, tags_json, pubkey_ed25519, fingerprint, status,
                    enrolled_by, expires_at, created_at, last_seen_at, origin, bind_until)
VALUES (sqlc.arg(id), sqlc.arg(profile_id), sqlc.arg(name), sqlc.arg(node_id), sqlc.arg(node_name), sqlc.arg(tags_json),
        sqlc.arg(pubkey_ed25519), sqlc.arg(fingerprint), sqlc.arg(status), sqlc.arg(enrolled_by),
        sqlc.arg(expires_at), sqlc.arg(created_at), sqlc.arg(last_seen_at), sqlc.arg(origin), sqlc.arg(bind_until));

-- name: GetAgent :one
SELECT a.*, COALESCE(p.name, '') AS profile_name
FROM agents a LEFT JOIN profiles p ON p.id = a.profile_id
WHERE a.id = sqlc.arg(id);

-- name: GetAgentByFingerprint :one
SELECT a.*, COALESCE(p.name, '') AS profile_name
FROM agents a LEFT JOIN profiles p ON p.id = a.profile_id
WHERE a.fingerprint = sqlc.arg(fingerprint);

-- name: ListAgents :many
SELECT a.*, COALESCE(p.name, '') AS profile_name
FROM agents a LEFT JOIN profiles p ON p.id = a.profile_id
WHERE (sqlc.arg(status) = '' OR a.status = sqlc.arg(status))
  AND (sqlc.arg(profile_id) = '' OR a.profile_id = sqlc.arg(profile_id))
  AND (sqlc.arg(node_id) = '' OR a.node_id = sqlc.arg(node_id))
ORDER BY a.created_at, a.id;

-- name: UpdateAgentStatus :execrows
UPDATE agents SET status = sqlc.arg(status), enrolled_by = sqlc.arg(enrolled_by) WHERE id = sqlc.arg(id);

-- name: BindAgentNode :execrows
UPDATE agents SET node_id = sqlc.arg(node_id), node_name = sqlc.arg(node_name)
WHERE id = sqlc.arg(id) AND node_id = '' AND origin = 'enrollment';

-- name: SetAgentProfile :execrows
UPDATE agents SET profile_id = sqlc.arg(to_profile_id)
WHERE id = sqlc.arg(id) AND profile_id = sqlc.arg(from_profile_id) AND origin = 'enrollment';

-- name: CreateEnrollment :exec
INSERT INTO enrollment_requests (id, status, requester_node_id, fingerprint, sig_hash, created_at, expires_at, updated_at, data_json)
VALUES (sqlc.arg(id), sqlc.arg(status), sqlc.arg(requester_node_id), sqlc.arg(fingerprint), sqlc.arg(sig_hash),
        sqlc.arg(created_at), sqlc.arg(expires_at), sqlc.arg(updated_at), sqlc.arg(data_json));

-- name: GetEnrollment :one
SELECT * FROM enrollment_requests WHERE id = sqlc.arg(id);

-- name: ListEnrollments :many
SELECT * FROM enrollment_requests
WHERE (sqlc.arg(status) = '' OR status = sqlc.arg(status))
  AND (sqlc.arg(node_id) = '' OR requester_node_id = sqlc.arg(node_id))
  AND (sqlc.arg(fingerprint) = '' OR fingerprint = sqlc.arg(fingerprint))
  AND (sqlc.arg(sig_hash) = '' OR sig_hash = sqlc.arg(sig_hash))
  AND created_at >= sqlc.arg(created_from)
ORDER BY created_at, id
LIMIT sqlc.arg(row_limit);

-- name: UpdateEnrollment :execrows
UPDATE enrollment_requests SET status = sqlc.arg(status), expires_at = sqlc.arg(expires_at), updated_at = sqlc.arg(updated_at),
       data_json = sqlc.arg(data_json)
WHERE id = sqlc.arg(id) AND status = sqlc.arg(from_status);

-- name: DeleteEnrollmentsBefore :execrows
DELETE FROM enrollment_requests WHERE status IN ('rejected','expired') AND updated_at < sqlc.arg(cutoff);

-- name: CreateAccessRequest :exec
INSERT INTO access_requests (id, status, agent_id, paths_key, created_at, expires_at, updated_at, data_json)
VALUES (sqlc.arg(id), sqlc.arg(status), sqlc.arg(agent_id), sqlc.arg(paths_key), sqlc.arg(created_at),
        sqlc.arg(expires_at), sqlc.arg(updated_at), sqlc.arg(data_json));

-- name: GetAccessRequest :one
SELECT * FROM access_requests WHERE id = sqlc.arg(id);

-- name: ListAccessRequests :many
SELECT * FROM access_requests
WHERE (sqlc.arg(status) = '' OR status = sqlc.arg(status))
  AND (sqlc.arg(agent_id) = '' OR agent_id = sqlc.arg(agent_id))
  AND created_at >= sqlc.arg(created_from)
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(row_limit);

-- name: UpdateAccessRequest :execrows
UPDATE access_requests SET status = sqlc.arg(status), updated_at = sqlc.arg(updated_at), data_json = sqlc.arg(data_json)
WHERE id = sqlc.arg(id) AND status = sqlc.arg(from_status);

-- name: DeleteAccessRequestsBefore :execrows
DELETE FROM access_requests WHERE status <> 'pending' AND updated_at < sqlc.arg(cutoff);

-- name: TouchAgent :execrows
UPDATE agents SET last_seen_at = sqlc.arg(at) WHERE id = sqlc.arg(id);

-- name: CreateSession :exec
INSERT INTO sessions (id_hash, kind, principal_id, node_id, key_fp, step_up_at, expires_at, created_at, cred_id, step_up_cred_id)
VALUES (sqlc.arg(id_hash), sqlc.arg(kind), sqlc.arg(principal_id), sqlc.arg(node_id), sqlc.arg(key_fp),
        sqlc.arg(step_up_at), sqlc.arg(expires_at), sqlc.arg(created_at), sqlc.arg(cred_id), sqlc.arg(step_up_cred_id));

-- name: GetSession :one
SELECT * FROM sessions WHERE id_hash = sqlc.arg(id_hash);

-- name: DeleteSession :execrows
DELETE FROM sessions WHERE id_hash = sqlc.arg(id_hash);

-- name: DeleteSessionsForPrincipal :execrows
DELETE FROM sessions WHERE principal_id = sqlc.arg(principal_id);

-- name: DeleteSessionsForCredential :execrows
DELETE FROM sessions WHERE principal_id = sqlc.arg(principal_id)
  AND (cred_id = sqlc.arg(cred_id) OR step_up_cred_id = sqlc.arg(cred_id)
       OR cred_id IS NULL OR length(cred_id) = 0
       OR (step_up_at IS NOT NULL AND (step_up_cred_id IS NULL OR length(step_up_cred_id) = 0)));

-- name: DeleteSessionsExcept :execrows
DELETE FROM sessions WHERE principal_id = sqlc.arg(principal_id) AND id_hash <> sqlc.arg(keep);

-- name: RenamePasskey :execrows
UPDATE passkeys SET name = sqlc.arg(name) WHERE id = sqlc.arg(id);

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions WHERE expires_at <= sqlc.arg(now);

-- name: CreateSecret :exec
INSERT INTO secrets (id, path, kind, current_version, rotated_at, created_at, metadata_json, origin, created_by)
VALUES (sqlc.arg(id), sqlc.arg(path), sqlc.arg(kind), sqlc.arg(current_version), sqlc.arg(rotated_at), sqlc.arg(created_at), sqlc.arg(metadata_json), sqlc.arg(origin), sqlc.arg(created_by));

-- name: GetSecret :one
SELECT * FROM secrets WHERE id = sqlc.arg(id);

-- name: GetSecretByPath :one
SELECT * FROM secrets WHERE path = sqlc.arg(path);

-- name: ListSecrets :many
SELECT * FROM secrets
WHERE substr(path, 1, length(sqlc.arg(prefix))) = sqlc.arg(prefix)
ORDER BY path;

-- name: InsertSecretVersion :exec
INSERT INTO secret_versions (secret_id, version, env_version, key_id, dek_wrapped, nonce, ciphertext, aad_hash, created_by, created_at, status, fingerprint, approval_id, aad_version, writer_profile)
VALUES (sqlc.arg(secret_id), sqlc.arg(version), sqlc.arg(env_version), sqlc.arg(key_id), sqlc.arg(dek_wrapped),
        sqlc.arg(nonce), sqlc.arg(ciphertext), sqlc.arg(aad_hash), sqlc.arg(created_by), sqlc.arg(created_at),
        sqlc.arg(status), sqlc.arg(fingerprint), sqlc.arg(approval_id), sqlc.arg(aad_version), sqlc.arg(writer_profile));

-- name: MaxSecretVersion :one
SELECT CAST(COALESCE(MAX(version), 0) AS INTEGER) FROM secret_versions WHERE secret_id = sqlc.arg(secret_id);

-- name: SetCurrentSecretVersion :execrows
UPDATE secrets SET current_version = sqlc.arg(version), rotated_at = sqlc.arg(rotated_at) WHERE id = sqlc.arg(id);

-- name: SetSecretVersionStatus :execrows
UPDATE secret_versions SET status = sqlc.arg(status)
WHERE secret_id = sqlc.arg(secret_id) AND version = sqlc.arg(version) AND status = sqlc.arg(from_status);

-- name: GetSecretVersion :one
SELECT * FROM secret_versions WHERE secret_id = sqlc.arg(secret_id) AND version = sqlc.arg(version);

-- name: ListSecretVersions :many
SELECT * FROM secret_versions WHERE secret_id = sqlc.arg(secret_id) ORDER BY version;

-- name: PruneSecretVersions :execrows
DELETE FROM secret_versions
WHERE secret_versions.created_at < sqlc.arg(cutoff)
  AND secret_versions.version <> (SELECT s.current_version FROM secrets s WHERE s.id = secret_versions.secret_id);

-- name: ReapSupersededVersions :execrows
-- Purges versions that are no longer current once the API's rollback window
-- for them is over: the window is secrets.rotated_at + RollbackWindow (it is
-- reset by every activation AND every rollback), so a non-current, non-pending
-- version goes only when rotated_at < cutoff. Rejected versions go by their
-- created_at. Pending versions are never touched; a NULL rotated_at keeps the
-- version.
DELETE FROM secret_versions
WHERE secret_versions.status <> 'pending_activation'
  AND secret_versions.version <> (SELECT s.current_version FROM secrets s WHERE s.id = secret_versions.secret_id)
  AND (
    (secret_versions.status = 'rejected' AND secret_versions.created_at < sqlc.arg(cutoff))
    OR (secret_versions.status <> 'rejected'
        AND (SELECT s.rotated_at FROM secrets s WHERE s.id = secret_versions.secret_id) < sqlc.arg(cutoff))
  );

-- name: ReplaceSecretEnvelope :execrows
UPDATE secret_versions
SET env_version = sqlc.arg(env_version), key_id = sqlc.arg(key_id), dek_wrapped = sqlc.arg(dek_wrapped),
    nonce = sqlc.arg(nonce), ciphertext = sqlc.arg(ciphertext), fingerprint = sqlc.arg(fingerprint)
WHERE secret_id = sqlc.arg(secret_id) AND version = sqlc.arg(version);

-- name: DeleteSecret :execrows
DELETE FROM secrets WHERE id = sqlc.arg(id);

-- name: UpsertService :exec
INSERT INTO services (id, name, spec_json, secret_id, created_at)
VALUES (sqlc.arg(id), sqlc.arg(name), sqlc.arg(spec_json), sqlc.arg(secret_id), sqlc.arg(created_at))
ON CONFLICT(name) DO UPDATE SET spec_json = excluded.spec_json, secret_id = excluded.secret_id;

-- name: GetServiceByName :one
SELECT * FROM services WHERE name = sqlc.arg(name);

-- name: ListServices :many
SELECT * FROM services ORDER BY name;

-- name: DeleteService :execrows
DELETE FROM services WHERE name = sqlc.arg(name);

-- name: InsertPolicyDoc :execrows
INSERT INTO policy_docs (version, yaml, sha256, applied_by, applied_at)
SELECT sqlc.arg(version), sqlc.arg(yaml), sqlc.arg(sha256), sqlc.arg(applied_by), sqlc.arg(applied_at)
WHERE sqlc.arg(version) = COALESCE((SELECT MAX(version) FROM policy_docs), 0) + 1;

-- name: GetPolicyDoc :one
SELECT * FROM policy_docs WHERE version = sqlc.arg(version);

-- name: LatestPolicyDoc :one
SELECT * FROM policy_docs ORDER BY version DESC LIMIT 1;

-- name: ListPolicyDocs :many
SELECT * FROM policy_docs ORDER BY version DESC LIMIT sqlc.arg(row_limit);

-- name: CreateApproval :exec
INSERT INTO approvals (id, agent_id, node_id, kind, request_json, rule_id, reason, status, decided_by, decided_at,
                       created_at, expires_at, scope_json)
VALUES (sqlc.arg(id), sqlc.arg(agent_id), sqlc.arg(node_id), sqlc.arg(kind), sqlc.arg(request_json), sqlc.arg(rule_id),
        sqlc.arg(reason), sqlc.arg(status), sqlc.arg(decided_by), sqlc.arg(decided_at), sqlc.arg(created_at),
        sqlc.arg(expires_at), sqlc.arg(scope_json));

-- name: GetApproval :one
SELECT * FROM approvals WHERE id = sqlc.arg(id);

-- name: UpdateApproval :execrows
UPDATE approvals SET agent_id = sqlc.arg(agent_id), node_id = sqlc.arg(node_id), kind = sqlc.arg(kind),
    request_json = sqlc.arg(request_json), rule_id = sqlc.arg(rule_id), reason = sqlc.arg(reason),
    status = sqlc.arg(status), decided_by = sqlc.arg(decided_by), decided_at = sqlc.arg(decided_at),
    created_at = sqlc.arg(created_at), expires_at = sqlc.arg(expires_at), scope_json = sqlc.arg(scope_json)
WHERE id = sqlc.arg(id);

-- name: ListApprovals :many
SELECT * FROM approvals
WHERE (sqlc.arg(status) = '' OR status = sqlc.arg(status))
  AND (sqlc.arg(agent_id) = '' OR agent_id = sqlc.arg(agent_id))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(row_limit);

-- name: CreateLease :exec
INSERT INTO leases (id, agent_id, name, kind, target, external_ref, status, issued_at, expires_at, revoked_at)
VALUES (sqlc.arg(id), sqlc.arg(agent_id), sqlc.arg(name), sqlc.arg(kind), sqlc.arg(target), sqlc.arg(external_ref),
        sqlc.arg(status), sqlc.arg(issued_at), sqlc.arg(expires_at), sqlc.arg(revoked_at));

-- name: GetLease :one
SELECT * FROM leases WHERE id = sqlc.arg(id);

-- name: UpdateLease :execrows
UPDATE leases SET agent_id = sqlc.arg(agent_id), name = sqlc.arg(name), kind = sqlc.arg(kind), target = sqlc.arg(target),
    external_ref = sqlc.arg(external_ref), status = sqlc.arg(status), issued_at = sqlc.arg(issued_at),
    expires_at = sqlc.arg(expires_at), revoked_at = sqlc.arg(revoked_at)
WHERE id = sqlc.arg(id);

-- name: ListLeases :many
SELECT * FROM leases
WHERE (sqlc.arg(agent_id) = '' OR agent_id = sqlc.arg(agent_id))
  AND (sqlc.arg(status) = '' OR status = sqlc.arg(status))
  AND (sqlc.arg(expiring_before) = 0 OR (status = 'active' AND expires_at < sqlc.arg(expiring_before)))
ORDER BY issued_at, id
LIMIT sqlc.arg(row_limit);

-- name: AppendAuditEvent :execrows
INSERT INTO audit_events (seq, ts, actor_type, actor_id, node_id, action, target, decision, rule_id, status,
                          latency_ms, bytes, meta_json, prev_hash, hash)
SELECT sqlc.arg(seq), sqlc.arg(ts), sqlc.arg(actor_type), sqlc.arg(actor_id), sqlc.arg(node_id), sqlc.arg(action),
       sqlc.arg(target), sqlc.arg(decision), sqlc.arg(rule_id), sqlc.arg(status), sqlc.arg(latency_ms),
       sqlc.arg(bytes), sqlc.arg(meta_json), sqlc.arg(prev_hash), sqlc.arg(hash)
WHERE sqlc.arg(seq) = COALESCE((SELECT MAX(seq) FROM audit_events), 0) + 1;

-- name: LastAuditEvent :one
SELECT * FROM audit_events ORDER BY seq DESC LIMIT 1;

-- name: ListAuditEvents :many
SELECT * FROM audit_events
WHERE seq >= sqlc.arg(from_seq)
  AND (sqlc.arg(to_seq) = 0 OR seq <= sqlc.arg(to_seq))
  AND (sqlc.arg(actor_id) = '' OR actor_id = sqlc.arg(actor_id))
  AND (sqlc.arg(action) = '' OR action = sqlc.arg(action))
  AND (sqlc.arg(since) = 0 OR ts >= sqlc.arg(since))
ORDER BY seq
LIMIT sqlc.arg(row_limit);

-- name: InsertCheckpoint :exec
INSERT INTO audit_checkpoints (seq, root_hash, signature, created_at)
VALUES (sqlc.arg(seq), sqlc.arg(root_hash), sqlc.arg(signature), sqlc.arg(created_at));

-- name: LatestCheckpoint :one
SELECT * FROM audit_checkpoints ORDER BY seq DESC LIMIT 1;

-- name: ListCheckpoints :many
SELECT * FROM audit_checkpoints WHERE seq >= sqlc.arg(from_seq) ORDER BY seq LIMIT sqlc.arg(row_limit);

-- name: MoveSecretPath :execrows
UPDATE secrets SET path = sqlc.arg(path) WHERE id = sqlc.arg(id);

-- name: ReplaceSecretEnvelopeAAD :execrows
UPDATE secret_versions
SET env_version = sqlc.arg(env_version), key_id = sqlc.arg(key_id), dek_wrapped = sqlc.arg(dek_wrapped),
    nonce = sqlc.arg(nonce), ciphertext = sqlc.arg(ciphertext), fingerprint = sqlc.arg(fingerprint),
    aad_hash = sqlc.arg(aad_hash)
WHERE secret_id = sqlc.arg(secret_id) AND version = sqlc.arg(version);

-- name: PutSecretAlias :exec
INSERT INTO secret_aliases (old_path, secret_id, moved_by, created_at, expires_at)
VALUES (sqlc.arg(old_path), sqlc.arg(secret_id), sqlc.arg(moved_by), sqlc.arg(created_at), sqlc.arg(expires_at))
ON CONFLICT(old_path) DO UPDATE SET secret_id = excluded.secret_id, moved_by = excluded.moved_by,
    created_at = excluded.created_at, expires_at = excluded.expires_at;

-- name: GetSecretAlias :one
SELECT * FROM secret_aliases WHERE old_path = sqlc.arg(old_path);

-- name: ListSecretAliases :many
SELECT * FROM secret_aliases ORDER BY old_path;

-- name: DeleteSecretAlias :execrows
DELETE FROM secret_aliases WHERE old_path = sqlc.arg(old_path);

-- name: TrashCopySecret :execrows
INSERT INTO trash_secrets (id, path, kind, current_version, rotated_at, created_at, metadata_json, origin, created_by, deleted_at, deleted_by, removed_entries_json)
SELECT id, path, kind, current_version, rotated_at, created_at, metadata_json, origin, created_by, sqlc.arg(deleted_at), sqlc.arg(deleted_by), sqlc.arg(removed_entries_json)
FROM secrets WHERE secrets.id = sqlc.arg(id);

-- name: TrashCopyVersions :exec
INSERT INTO trash_secret_versions (secret_id, version, env_version, key_id, dek_wrapped, nonce, ciphertext, aad_hash, created_by, created_at, status, fingerprint, approval_id, aad_version, writer_profile)
SELECT secret_id, version, env_version, key_id, dek_wrapped, nonce, ciphertext, aad_hash, created_by, created_at, status, fingerprint, approval_id, aad_version, writer_profile
FROM secret_versions WHERE secret_versions.secret_id = sqlc.arg(secret_id);

-- name: RestoreCopySecret :execrows
INSERT INTO secrets (id, path, kind, current_version, rotated_at, created_at, metadata_json, origin, created_by)
SELECT id, path, kind, current_version, rotated_at, created_at, metadata_json, origin, created_by
FROM trash_secrets WHERE trash_secrets.id = sqlc.arg(id);

-- name: RestoreCopyVersions :exec
INSERT INTO secret_versions (secret_id, version, env_version, key_id, dek_wrapped, nonce, ciphertext, aad_hash, created_by, created_at, status, fingerprint, approval_id, aad_version, writer_profile)
SELECT secret_id, version, env_version, key_id, dek_wrapped, nonce, ciphertext, aad_hash, created_by, created_at, status, fingerprint, approval_id, aad_version, writer_profile
FROM trash_secret_versions WHERE trash_secret_versions.secret_id = sqlc.arg(secret_id);

-- name: GetTrashSecret :one
SELECT * FROM trash_secrets WHERE id = sqlc.arg(id);

-- name: ListTrashSecrets :many
SELECT * FROM trash_secrets ORDER BY deleted_at DESC, path, id;

-- name: ListTrashSecretVersions :many
SELECT * FROM trash_secret_versions WHERE secret_id = sqlc.arg(secret_id) ORDER BY version;

-- name: DeleteTrashSecret :execrows
DELETE FROM trash_secrets WHERE id = sqlc.arg(id);

-- name: DeleteTrashVersions :exec
DELETE FROM trash_secret_versions WHERE secret_id = sqlc.arg(secret_id);

-- name: ListExpiredTrashIDs :many
SELECT id FROM trash_secrets WHERE deleted_at < sqlc.arg(cutoff) ORDER BY deleted_at, id;

-- name: ReplaceTrashEnvelope :execrows
UPDATE trash_secret_versions
SET env_version = sqlc.arg(env_version), key_id = sqlc.arg(key_id), dek_wrapped = sqlc.arg(dek_wrapped),
    nonce = sqlc.arg(nonce), ciphertext = sqlc.arg(ciphertext), fingerprint = sqlc.arg(fingerprint)
WHERE secret_id = sqlc.arg(secret_id) AND version = sqlc.arg(version);
