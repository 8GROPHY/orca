# ORCA

ORCA is a reconnaissance and attack surface intelligence engine for authorized security testing. It runs [Katana](https://github.com/projectdiscovery/katana), [GoSpider](https://github.com/jaeles-project/gospider) and [URLFinder](https://github.com/projectdiscovery/urlfinder) together, keeps the crawlers inside your authorized scope, and merges what they find into one clean, tree-shaped dataset.

> **Only use ORCA on systems you are authorized to test.** You are responsible for following the rules of the program you work on.

**Contents:** [Why ORCA](#why-orca) · [Features](#features) · [Install](#install) · [Quick start](#quick-start) · [Use cases](#use-cases) · [Commands](#commands) · [Results](#results) · [Configuration](#configuration) · [Build from source](#build-from-source) · [Limitations](#limitations) · [License](#license)

## Why ORCA

Each crawler finds different URLs, prints them in its own format, and has its own idea of scope. Some follow a redirect to a host you may not touch. ORCA solves this in one place:

```
targets ──> scope check ──> Katana, GoSpider ──> scope proxy ──> target
                       └──> URLFinder ─────────> web archives
                                   │
                                   v
            one record per URL ──> SQLite ──> TXT, JSONL, JSON, CSV
```

## Features

- **Scope enforcement on every crawler request.** Katana and GoSpider can only reach the network through ORCA's local proxy, which refuses anything out of scope, including redirects. Exclusions always win.
- **One record per URL**, with every tool, source and parent page that led to it.
- **Tree-shaped results** per run, registered domain and host, or a flat layout.
- **Runs that survive interruption.** Stop with Ctrl-C or lose power, then continue with `orca jobs resume`.
- **Limits that hold across tools:** requests per second per host and in total, and a request budget per host.
- **Follow-up crawling** of new in-scope hosts, and of in-scope links between hosts.
- **Careful with secrets.** Exports replace passwords and sensitive parameter values with `REDACTED`.
- **Safe by default.** Private and reserved addresses are refused unless your scope names them.
- **One binary, no services.** Storage is a local SQLite file.

ORCA discovers and organizes. It does not exploit anything, and it does not claim that a URL is vulnerable.

## Install

### 1. ORCA

Download the archive for your system from the [releases page](../../releases) and check it against `checksums.txt`.

| System | File |
|---|---|
| Linux, Intel or AMD | `orca_VERSION_linux_amd64.tar.gz` |
| Linux, ARM | `orca_VERSION_linux_arm64.tar.gz` |
| Windows, Intel or AMD | `orca_VERSION_windows_amd64.zip` |
| Windows, ARM | `orca_VERSION_windows_arm64.zip` |
| macOS, Apple silicon | `orca_VERSION_macos_arm64.tar.gz` |
| macOS, Intel | `orca_VERSION_macos_amd64.tar.gz` |

**Linux**

```sh
sha256sum --check --ignore-missing checksums.txt
tar -xzf orca_*_linux_amd64.tar.gz
sudo install -m 755 orca_*_linux_amd64/orca /usr/local/bin/orca
orca version
```

**macOS**

```sh
shasum -a 256 --check --ignore-missing checksums.txt
tar -xzf orca_*_macos_arm64.tar.gz
sudo mkdir -p /usr/local/bin
sudo install -m 755 orca_*_macos_arm64/orca /usr/local/bin/orca
orca version
```

The binaries are not signed by Apple. If macOS refuses to open a verified download, allow it under System Settings > Privacy & Security, or build from source.

**Windows** (PowerShell)

```powershell
Get-FileHash .\orca_*_windows_amd64.zip      # compare with checksums.txt
Expand-Archive .\orca_*_windows_amd64.zip -DestinationPath .
cd .\orca_*_windows_amd64
.\orca.exe version
```

Add that folder to your `PATH` to run `orca` from anywhere. The binary is not signed, so SmartScreen may warn about it.

### 2. The crawlers

ORCA runs these programs but does not include them. Install the ones you want and put them on `PATH`:

| Tool | Verified version | Install with Go |
|---|---|---|
| Katana | 1.9.0 | `go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0` (needs a C compiler) |
| GoSpider | 1.1.6 | `go install github.com/jaeles-project/gospider@v1.1.6` |
| URLFinder | 0.0.3 | `go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@v0.0.3` |

Katana 1.9.0 needs Go 1.27.4 or later to install this way. Each project also publishes ready-made binaries. Antivirus software sometimes flags security tools; check such a file with its authors or your antivirus vendor before you allow it.

Then check your setup:

```sh
orca doctor
```

For other versions of a tool, ORCA checks that every option it needs still exists.

## Quick start

Crawl one target. ORCA creates a program whose scope is exactly what you typed:

```sh
orca recon --target example.com --include-subdomains --tree
```

For real programs, write the scope down first:

```sh
orca program create acme
orca scope add --program acme \
  --include example.com --include '*.example.com' \
  --exclude admin.example.com --exclude https://example.com/logout
orca scope check --program acme https://api.example.com/v1

orca recon --program acme --input targets.txt --profile standard --tree
```

`--input` takes hosts, URLs or JSON Lines, including ORCA's own `urls.jsonl`. Use `-` for standard input.

### Scope rules

| Rule | Matches |
|---|---|
| `example.com` | That host only, on any port |
| `example.com:8443` | That host and port |
| `*.example.com` | All subdomains, but not `example.com` itself |
| `https://example.com/app` | That scheme, host, port and path prefix |
| `192.0.2.0/24` | Addresses in the range; also permits private destinations |

## Use cases

**Map a bug bounty program.** Import the program's scope from a file, where a leading `!` excludes a rule, and start gently:

```sh
orca scope add --program acme --file scope.txt
orca recon --program acme --input targets.txt --profile quick --rate 2 --tree
```

**Look only at web archives.** URLFinder asks third-party archives and never contacts the target:

```sh
orca recon --target example.com --include-subdomains --tools urlfinder
```

**Collect JavaScript files, or URLs with parameters, for manual review:**

```sh
orca results export --run RUN_ID --javascript --output-dir ./javascript
orca results export --run RUN_ID --parameterized --format txt,csv --output-dir ./parameters
```

**Test an internal application.** Private addresses need an explicit range:

```sh
orca program create intranet
orca scope add --program intranet --include app.corp.example --include 10.20.0.0/16
orca recon --program intranet --target https://app.corp.example/ --tools katana,gospider
```

**Use the results in a script.** Every command accepts `--json`:

```sh
orca recon --program acme --input targets.txt --json | jq -r .output
```

## Commands

| Command | Purpose |
|---|---|
| `orca recon` | Discover URLs and endpoints of authorized targets |
| `orca program create`, `list` | Manage programs |
| `orca scope add`, `remove`, `list`, `check` | Manage and test a program's scope |
| `orca jobs list`, `status`, `resume`, `cancel` | Inspect and control runs |
| `orca results tree` | Print a run's URL tree |
| `orca results export` | Write a run's results again, in other formats or filtered |
| `orca doctor` | Check the tools, storage and configuration |
| `orca completion` | Generate shell completion |

Main options of `orca recon`:

| Option | Meaning |
|---|---|
| `--program NAME` | Program whose scope applies |
| `--target`, `--input` | Targets, given directly or in a file; both can be repeated |
| `--include-subdomains` | Without `--program`: also authorize all subdomains of the target |
| `--profile` | `quick`, `standard`, `deep` or your own |
| `--tools` | Comma-separated list of `katana`, `gospider`, `urlfinder` |
| `--depth`, `--rate`, `--timeout`, `--workers` | Crawl depth, requests per second per host, time limit per tool run, parallel tool runs |
| `--headless` | Let Katana drive an installed Chrome |
| `--tree`, `--output-layout` | Tree or flat results |
| `--output-dir`, `--no-export` | Where to write results, or store them only |
| `--include-secrets` | Turn redaction off |

Every command has `--help`. Global options are `--config`, `--data-dir`, `--json` and `--log-level`.

**Exit codes:** 0 success, 1 failure, 2 usage error, 3 partially completed (see `orca jobs status RUN_ID`), 4 nothing in scope, 130 interrupted.

## Results

```
results/<program>/<run>/
├── manifest.json          run state and a checksum for every file
├── summary.json           statistics
├── out-of-scope.jsonl     seen but never requested
├── _all/                  the whole run
│   ├── urls.txt           urls.jsonl, endpoints.jsonl
│   ├── urls.tree.txt      urls.tree.json
│   ├── javascript.txt
│   └── parameterized.txt
└── example.com/
    ├── _all/              the same files for this registered domain
    └── api.example.com/   the same files for this host
        └── by-tool/       URLs per tool
```

Part of a `urls.tree.txt`, from a run against a test site:

```
example.test
├── api.example.test
│   ├── graphql
│   └── v1
│       ├── accounts
│       ├── orders ?status
│       └── users ?id
└── example.test
    ├── api
    │   └── v2
    │       ├── profile
    │       └── upload
    └── search ?page&q
```

In `urls.jsonl`, `observed` holds the status codes ORCA saw itself. A URL without it was found but not requested.

## Configuration

Configuration is optional. Copy [configs/orca.example.yaml](configs/orca.example.yaml), then pass it with `--config` or `ORCA_CONFIG`. Command-line options override `ORCA_*` environment variables, which override the file.

| Variable | Setting |
|---|---|
| `ORCA_CONFIG` | Configuration file |
| `ORCA_DATA_DIR` | Database directory; the default is `.local/share/orca` in your home directory |
| `ORCA_PROFILE`, `ORCA_WORKERS`, `ORCA_LOG_LEVEL` | Default profile, parallel tool runs, log level |
| `ORCA_OUTPUT_DIR`, `ORCA_OUTPUT_LAYOUT` | Results directory and layout |

| Profile | Depth | Requests/s per host | Request budget per host | Time limit per tool run |
|---|---|---|---|---|
| `quick` | 2 | 5 | 500 | 5 min |
| `standard` | 3 | 10 | 5,000 | 20 min |
| `deep` | 5 | 10 | 50,000 | 90 min |

A program can set ceilings that no profile or option exceeds, and headers that some programs require. Keep secrets out of the file with `${VARIABLE}`:

```yaml
programs:
  acme:
    rate_per_host: 5
    headers:
      X-Bug-Bounty: your-handle
      Authorization: Bearer ${ACME_TOKEN}
```

## Build from source

You need [Go](https://go.dev/dl/) 1.26 or later and Git. ORCA itself needs no C compiler, and Go downloads all libraries.

```sh
git clone https://github.com/8GROPHY/orca.git
cd orca
go build -o orca ./cmd/orca          # on Windows: go build -o orca.exe ./cmd/orca
./orca version
```

With Go installed, you can also skip the clone: `go install github.com/8GROPHY/orca/cmd/orca@latest`. This needs the repository to be public.

`make build` does the same and stamps the version. To build for another system:

```sh
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o orca.exe ./cmd/orca
```

To build every release archive into `dist/`, install [GoReleaser](https://goreleaser.com/install/) and run `make snapshot`.

Main libraries: [cobra](https://github.com/spf13/cobra) for the command line, [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) for storage, [yaml](https://github.com/yaml/go-yaml) for configuration, and `golang.org/x/net` and `x/time`.

### Tests

```sh
go test ./...
make e2e        # the real crawlers against a local site; needs ports 80 and 443 on 127.77.0.1
```

### Project layout

```
cmd/orca/       program entry point
configs/        example configuration
docs/SPEC.md    architecture and design
internal/       scope engine, proxy, tool adapters, job engine, storage, exports, CLI
scripts/        maintenance scripts
```

## Limitations

- ORCA runs on one machine. Distributed workers, endpoint classification and scoring, run comparison and scheduling are designed in [docs/SPEC.md](docs/SPEC.md) and **not built yet**.
- The crawlers are not sandboxed by the operating system. ORCA gives them its proxy as their only route, but a tool that ignored its settings could connect directly.
- URLFinder's own archive queries are not limited by path rules, rate limits or headers. Its results are scope-checked.
- On Windows, stopping a run ends the crawler but not programs it started, such as a headless browser. Result files get the permissions of the folder they are in.
- The full test with all three crawlers has only been run on Linux. The other tests also run on Windows and macOS.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

ORCA is released under the [MIT License](LICENSE). The licenses of the libraries in its binaries are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). Katana, GoSpider and URLFinder are separate projects with their own licenses.
