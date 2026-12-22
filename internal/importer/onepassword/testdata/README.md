# 1Password fixtures

There is no 1Password account, so nothing here was exported by 1Password itself.

- `export.data.json` is a hand-written `export.data` in the documented `.1pux` layout
  (`accounts[].vaults[].items[].item.{details,overview}`, field values keyed by type: `concealed`, `string`,
  `totp`, `date`). The tests zip it, together with an `export.attributes`, into a `.1pux` on the fly
  (`writePUX` in `onepassword_test.go`); hostile archives (zip bombs, entry bombs, traversal-looking names,
  lying archives) are built the same way.
- `op/` is a **fake `op` binary** for the live path: a shell script that emits JSON in the documented
  `op item list --format json` / `op item get <id> --format json` shape from `item-list.json` and
  `item-get-<id>.json`. The tests put it first on `PATH`. It records its argv to `$FAKE_OP_LOG` so the
  tests can assert that no value is ever passed on the command line, and `FAKE_OP_FAIL` / `FAKE_OP_HUGE`
  make it fail or flood stdout.

Both are modelled on the public format documentation, not recorded from a real account: if a real `op`
or a real `.1pux` differs, `tailvault import 1password` needs a check with one (the field names
`designation`, `purpose`, `type: CONCEALED|OTP` are the assumptions to verify).
