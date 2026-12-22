-- +goose Up
-- Agent access requests (docs/design/policy-ux.md §8, card C10). An agent names
-- exact secret paths and a reason; an operator picks the tier and approves with a
-- passkey. A request is not authority: it grants nothing until applied. data_json
-- holds the full contract.AccessRequestRecord; the columns are the ones queried,
-- constrained or indexed. paths_key is the hash of the canonical path list, so an
-- identical re-request finds the pending one.

CREATE TABLE access_requests (
    id         TEXT PRIMARY KEY NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
    agent_id   TEXT NOT NULL,
    paths_key  TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    data_json  TEXT NOT NULL
) STRICT;
CREATE INDEX access_requests_status ON access_requests(status, created_at);
CREATE INDEX access_requests_agent ON access_requests(agent_id, created_at);

-- +goose Down
DROP TABLE access_requests;
