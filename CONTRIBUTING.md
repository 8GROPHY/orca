# Contributing

Bug reports and pull requests are welcome.

1. Open an issue first for larger changes. The design is in [docs/SPEC.md](docs/SPEC.md).
2. Add a test for every behavior you change.
3. Run `make lint test` before you open a pull request. If you change an adapter, the proxy or the engine, run `make e2e` too.
4. If you change a dependency, run `make licenses`.

Two rules have no exceptions:

- ORCA's crawlers never reach a host or path outside the program's scope. A change that weakens this will not be merged.
- Tests only contact sites that they start themselves.

## Add a data source

Each [external data source](README.md#external-data-sources) is one entry in `internal/source`, in the file of its category. It says what the source needs and how to ask it; the package does the rest: keys, rate limit, retries, limits, scope check, deduplication and statistics.

```go
register(Source{
    Name: "example", Title: "Example DNS", Category: DNS, Site: "https://example.com/account",
    Keys:  []Key{{Env: "EXAMPLE_API_KEY"}},
    Finds: "hosts", Note: "free: 100 requests per day", Every: time.Second,
    run: func(ctx context.Context, q *Query) error {
        r := request{url: "https://api.example.com/v1/subdomains/" + q.Domain, header: map[string]string{"X-Api-Key": q.key(0)}}
        var a struct{ Subdomains list[string] }
        if err := q.json(ctx, r, &a); err != nil {
            return err
        }
        for _, name := range a.Subdomains {
            q.Label(name) // "www" for www.example.com; q.Host takes complete names, q.URL addresses
        }
        return nil
    },
})
```

1. Use an official API and check its documentation. Only search: never submit the target for a scan.
2. Add a sample answer to `internal/source/sources_test.go`. A source without one fails the tests.
3. Run `go test ./internal/source -update`. This writes the source into `.env.example` and the README.
4. Try it with `orca sources check example`, and say in the pull request whether you could test it with a real account.

Never put a key into the code, a test or a sample answer.

## Release

1. Add the version to `CHANGELOG.md` and commit.
2. On GitHub, open Actions > Release > Run workflow and enter the version, such as `v0.1.0`. The workflow builds the binaries and creates a draft release.
3. Check the draft under Releases, then publish it. Publishing creates the tag.
