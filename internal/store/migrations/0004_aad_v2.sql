-- +goose Up
-- SEC-10 (STORE-4, AUTH-6): versions written from now on are sealed with AAD v2,
-- which binds the secret path, origin, created_by and the writer's profile.
-- Existing rows stay aad_version 1 and keep opening with the v1 AAD.
-- writer_profile is the profile of the agent that wrote the version ('' for
-- operator-written and pre-migration versions).

ALTER TABLE secret_versions ADD COLUMN aad_version INTEGER NOT NULL DEFAULT 1 CHECK (aad_version >= 1);
ALTER TABLE secret_versions ADD COLUMN writer_profile TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE secret_versions DROP COLUMN writer_profile;
ALTER TABLE secret_versions DROP COLUMN aad_version;
