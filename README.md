# ORCA

ORCA is a reconnaissance and attack surface intelligence engine for authorized security assessments. It runs Katana, GoSpider and URLFinder inside a scope-enforcing proxy, stores each URL once with the tools that found it, and exports the result as a flat or tree-shaped dataset.

**Status: Phase 1, standalone mode.** Distributed workers, endpoint classification, scoring, run comparison and scheduling are designed in [docs/SPEC.md](docs/SPEC.md) and not implemented.

Only use ORCA on systems you are authorized to test.

## Install

ORCA needs Go 1.26 or later to build, and the tools on `PATH`:

```sh
go build -o orca ./cmd/orca

go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0      # needs CGO
go install github.com/jaeles-project/gospider@v1.1.6
go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@v0.0.3

./orca doctor
```

These are the versions ORCA was verified with. For other versions, ORCA checks that every flag it uses still exists.

## Use

One target. ORCA creates a program whose scope is exactly what you typed:

```sh
orca recon --target example.com --include-subdomains --tree
```

A program with its own scope:

```sh
orca program create example-program
orca scope add --program example-program \
  --include example.com --include '*.example.com' \
  --exclude admin.example.com --exclude https://example.com/logout
orca scope check --program example-program https://api.example.com/v1

orca recon --program example-program --input targets.txt \
  --profile standard --tools katana,gospider,urlfinder \
  --tree --output-dir ./results
```

`--input` takes hosts, URLs or JSON Lines, including ORCA's own `urls.jsonl`. Use `-` for standard input.

Runs are stored in a database, so they survive interruption and can be exported again:

```sh
orca jobs list
orca jobs status RUN_ID
orca jobs resume RUN_ID      # after Ctrl-C, a crash or failed tasks
orca results tree --run RUN_ID
orca results export --run RUN_ID --format txt,jsonl,csv --tree --output-dir ./exports
orca results export --run RUN_ID --tool katana --javascript --output-dir ./js
```

## Things to know

- **Scope rules:** `example.com` is that host only, and `*.example.com` is its subdomains only. Exclusions always win. Run `orca scope add --help` for all forms.
- **Private addresses** are refused, even for in-scope names, unless a CIDR rule such as `10.0.0.0/8` is in scope.
- **Secrets:** exports replace credentials and sensitive parameter values with `REDACTED`. `--include-secrets` turns that off. The database keeps the originals and is readable only by you.
- **Observed status codes** come from responses ORCA saw itself. URLs without `observed` were found but not requested.
- **Exit codes:** 0 success, 1 failure, 2 usage error, 3 partially completed (for example, no web archive answered; see `orca jobs status RUN`), 4 nothing in scope, 130 interrupted.

Configuration is optional. See [configs/orca.example.yaml](configs/orca.example.yaml) for profiles, rate ceilings and required headers.

## Test

```sh
go test ./...
ORCA_E2E=1 go test -v ./internal/e2e   # real tools; needs ports 80 and 443 on 127.77.0.1
go test -run '^$' -bench . ./internal/export
```
