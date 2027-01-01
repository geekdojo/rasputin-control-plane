# GitHub answers the ghapp fakes serve

- `github-example-integration.json` is `components/examples/integration` and
  `github-example-runner-groups-org.json` is `components/examples/runner-groups-org`,
  copied verbatim from `descriptions/api.github.com/api.github.com.json` in
  [github/rest-api-description](https://github.com/github/rest-api-description)
  (main, read 2027-01-01). They are GitHub's published examples for `GET /app` and
  `GET /orgs/{org}/actions/runner-groups`.
- `github-app-anonymous-404.json` is the body GitHub answered an anonymous
  `GET /apps/{slug}` with for an installed private App on 2027-01-01, the same body
  it answers for a slug that does not exist (geekdojo/geekdojo-brain#1233).
