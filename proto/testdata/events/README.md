# Event fixtures (geekdojo/geekdojo-brain#1224)

Synthetic GitHub Actions event payloads, in the shapes GitHub documents for each
event, for `AdmitsEvent`, the `PoolRunsOn` drift test and `runnerpool/cmd/jobgate`.
They hold no real repository, user or token. Every repository is the public
`acme/q`, default branch `develop`; a test that needs a private one overrides
`repository.private`. `cases.json` lists each case's event name, `GITHUB_REF` and
payload file. `schedule-norepo.json` is a schedule payload with no `repository`:
the real shape is still unseen (P5e), so the rule must hold either way.
