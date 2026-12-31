# Contributing

Bug reports and pull requests are welcome.

1. Open an issue first for larger changes. The design is in [docs/SPEC.md](docs/SPEC.md).
2. Add a test for every behavior you change.
3. Run `make lint test` before you open a pull request. If you change an adapter, the proxy or the engine, run `make e2e` too.
4. If you change a dependency, run `make licenses`.

Two rules have no exceptions:

- ORCA's crawlers never reach a host or path outside the program's scope. A change that weakens this will not be merged.
- Tests only contact sites that they start themselves.

## Release

1. Add the version to `CHANGELOG.md` and commit.
2. On GitHub, open Actions > Release > Run workflow and enter the version, such as `v0.1.0`. The workflow builds the binaries and creates a draft release.
3. Check the draft under Releases, then publish it. Publishing creates the tag.
