## Summary

<!-- What does this change and why? Link related issues. -->

## Checklist

- [ ] Tests added or updated, and `go test -race ./...` passes
- [ ] `go vet ./...` and lint (`make staticcheck`) pass; `make ci` is green
- [ ] `CHANGELOG.md` has an entry under `[Unreleased]`
- [ ] Docs updated (README, `docs/`, OpenAPI, CLI help) where behavior changed
- [ ] No secrets, tokens, real hostnames, tailnet names or IP addresses in code, tests, fixtures or logs
- [ ] New `.go`, shell and Dockerfile sources carry the SPDX header (`make license-add`; `make license-check` passes)
- [ ] Every commit is signed off (`git commit -s`, DCO; see CONTRIBUTING.md)

Do not describe an unpatched vulnerability in a PR; see [SECURITY.md](https://github.com/ffl-labs/tailvault/blob/main/SECURITY.md).
