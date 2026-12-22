-- +goose Up
-- One-request agent enrollment (docs/design/agent-enrollment-one-request.md).
-- A request is not authority: it lives here, separate from agents, until an
-- operator approves it. data_json holds the full contract.EnrollmentRecord;
-- the columns are the ones queried, constrained or indexed.

CREATE TABLE enrollment_requests (
    id                TEXT PRIMARY KEY NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
    requester_node_id TEXT NOT NULL,
    fingerprint       TEXT NOT NULL,
    sig_hash          TEXT NOT NULL UNIQUE,
    created_at        INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    data_json         TEXT NOT NULL
) STRICT;
CREATE INDEX enrollment_requests_status ON enrollment_requests(status, created_at);
CREATE INDEX enrollment_requests_node ON enrollment_requests(requester_node_id, created_at);
CREATE INDEX enrollment_requests_fp ON enrollment_requests(fingerprint);

-- agents.origin keys the authentication rule (B3): legacy rows keep the ACL
-- profile grant; enrollment rows need the enrollment tag, the enroll grant and
-- a node match. bind_until bounds the window in which a node-less enrollment
-- agent must bind.
ALTER TABLE agents ADD COLUMN origin TEXT NOT NULL DEFAULT 'legacy' CHECK (origin IN ('legacy','enrollment'));
ALTER TABLE agents ADD COLUMN bind_until INTEGER;
-- One node, one enrollment agent (M2), in any status.
CREATE UNIQUE INDEX agents_enrollment_node ON agents(node_id) WHERE origin = 'enrollment' AND node_id <> '';

-- +goose Down
DROP INDEX agents_enrollment_node;
ALTER TABLE agents DROP COLUMN bind_until;
ALTER TABLE agents DROP COLUMN origin;
DROP TABLE enrollment_requests;
