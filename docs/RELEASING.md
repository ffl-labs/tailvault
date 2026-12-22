# Releasing

## Checklist

1. `make ci` is green on `main`.
2. **Schema fixtures** (below): if this release contains a schema version that
   has no fixture yet, add it.
3. **Backup fixture**: cut a TVBK1 snapshot fixture with this release's code
   (`TAILVAULT_UPDATE_FIXTURE=vX.Y.Z-formatN go test ./internal/backup -run TestWriteReleaseFixture`,
   see [backup-format.md](backup-format.md)) and commit it. Never edit an existing one.
4. Tag `vX.Y.Z`, publish, and note in `CHANGELOG.md` every new migration and which schema
   version the release ships.

## Schema fixtures

`internal/store/testdata/fixtures/schema-vNNNN.db` is a populated database
exactly as a release shipping schema `NNNN` leaves it. `TestUpgradeFromFixtures`
opens a copy of each with the current binary and asserts the migrations succeed,
the schema equals a fresh database's, and every pre-existing row is unchanged.
`TestFixtureMatrixIsComplete` fails if any schema version lacks a fixture.

Fixtures are frozen records of released databases: **never regenerate or edit an
existing one.** They contain synthetic data only (`example.invalid` names,
placeholder bytes, no real hostnames, IPs, secret names or values);
`TestFixturesContainOnlySyntheticData` guards this.

When you add a migration `NNNN`:

1. Add `internal/store/testdata/seed/seed_NNNN.sql`: synthetic rows that exercise
   the columns/tables the migration touches (valid at schema `NNNN`; it is
   applied right after migration `NNNN`). Use the `example.invalid` domain.
2. `TAILVAULT_GEN_FIXTURES=1 go test ./internal/store -run TestGenerateFixtures`
   writes the missing `schema-vNNNN.db` (existing ones are kept).
3. Commit the seed and the `.db`. `make ci` must pass.

Fixtures are keyed by schema version, not release tag (several releases can share a
schema). Record which release shipped which schema in `CHANGELOG.md`. Shipped
migrations are immutable: never edit one after a release.

## Compatibility policy

Upgrades are supported from every released schema (the fixture matrix enforces
it). Downgrades are refused with `schema_too_new`; see [upgrading.md](upgrading.md).
