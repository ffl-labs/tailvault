# Rotation-checklist consistency checks

`go test ./internal/migrationdocs` checks that a rotation checklist covers
exactly the secret names you imported, that every entry has a tier and
disposition, and that the docs contain no secret values.

By default it runs against the fixture in `testdata/` (fake names only), so it
needs no private data.

To run it against your own migration docs, put these three files in one
directory (they list real secret names, so keep that directory out of the public
repo):

- `imported-names.txt`: one `<project>/<env>/<folder>/<NAME>` path per line
- `rotation-checklist.yaml`: one entry per imported name, with tier and status
- `rotation-checklist.md`: the human-readable checklist

Then point the tests at it:

    TAILVAULT_MIGRATION_DOCS=/path/to/your/docs go test ./internal/migrationdocs

Copy `testdata/` as a starting point; it shows the expected shape.
