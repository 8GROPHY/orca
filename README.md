<div align="center">

<picture>
  <source media="(prefers-reduced-motion: reduce) and (max-width: 640px)" srcset="docs/assets/still/hero-mobile.svg">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/still/hero.svg">
  <source media="(max-width: 640px)" srcset="docs/assets/hero-mobile.svg">
  <img src="docs/assets/hero.svg" width="100%" alt="ORCA: scope-locked recon for bug bounty hunters. A scarred black orca with a glowing red eye sweeps the dark with sonar and locks onto a bug.">
</picture>

<br>

[![CI](https://github.com/8GROPHY/orca/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/8GROPHY/orca/actions/workflows/ci.yml)
[![Go 1.26 or later](https://img.shields.io/badge/Go-1.26%2B-3f5662?labelColor=24292e&logo=go&logoColor=white)](go.mod)
[![Linux, macOS and Windows](https://img.shields.io/badge/runs%20on-Linux%20%7C%20macOS%20%7C%20Windows-3f5662?labelColor=24292e)](#install)
[![MIT License](https://img.shields.io/badge/license-MIT-c93a20?labelColor=24292e)](LICENSE)

**[User manual](docs/manual/README.md)** · **[Install](#install)** · **[Quick start](#quick-start)** · **[Use cases](#use-cases)** · **[Commands](#commands)** · **[Data sources](#external-data-sources)** · **[Results](#result-files)** · **[Output formats](#output-formats)** · **[Security report](#security-report)** · **[Configuration](#configuration)** · **[Roadmap](#roadmap)** · **[Design](docs/SPEC.md)**

</div>

ORCA is a reconnaissance and attack surface intelligence engine for authorized security testing. It runs [Katana](https://github.com/projectdiscovery/katana), [GoSpider](https://github.com/jaeles-project/gospider) and [URLFinder](https://github.com/projectdiscovery/urlfinder) as one pack, asks up to 62 [external data sources](#external-data-sources) what they know about the target, keeps the crawlers inside your authorized scope, and merges what they find into one clean, tree-shaped dataset.

> [!IMPORTANT]
> **Only use ORCA on systems you are authorized to test.** You are responsible for following the rules of the program you work on.

<div align="center">
<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/still/demo.svg">
  <img src="docs/assets/demo.svg" width="760" alt="Terminal recording: the scope check refuses an excluded host, a run finds 15 unique URLs on 2 hosts with 61 requests sent and 12 blocked, and the results are printed as a tree.">
</picture>
<br>
<sub>A real run against a local test site with simulated web archives. A few lines are left out.</sub>
</div>

## Why ORCA

Each crawler finds different URLs, prints them in its own format, and has its own idea of scope. Some follow a redirect to a host you may not touch. ORCA puts all of them behind one gate and turns their output into one record per URL.

<div align="center">
<picture>
  <source media="(prefers-reduced-motion: reduce) and (max-width: 640px)" srcset="docs/assets/still/workflow-mobile.svg">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/still/workflow.svg">
  <source media="(max-width: 640px)" srcset="docs/assets/workflow-mobile.svg">
  <img src="docs/assets/workflow.svg" width="100%" alt="How ORCA works: targets pass a scope check. Katana and GoSpider reach the target only through the scope proxy, which refuses out-of-scope requests and redirects. URLFinder asks web archives. All findings become one record per URL in SQLite, exported as TXT, JSONL, JSON and CSV.">
</picture>
</div>

## Features

<table>
<tr>
<td width="50%" valign="top">
<img src="docs/assets/icons/scope.svg" width="48" height="48" alt=""><br>
<b>Scope on every crawler request</b><br>
Katana and GoSpider can only reach the network through ORCA's local proxy. It refuses anything out of scope, including redirects. Exclusions always win. It also refuses POST, PUT, PATCH and DELETE requests, which could change something on the target, unless you [allow them](docs/manual/scanning.md#requests-that-change-something) for a program.
</td>
<td width="50%" valign="top">
<img src="docs/assets/icons/merge.svg" width="48" height="48" alt=""><br>
<b>One record per URL</b><br>
Every URL is stored once, with each tool, source and parent page that led to it.
</td>
</tr>
<tr>
<td valign="top">
<img src="docs/assets/icons/tree.svg" width="48" height="48" alt=""><br>
<b>Results shaped like the target</b><br>
Trees per run, registered domain and host. A flat layout is there if you prefer it.
</td>
<td valign="top">
<img src="docs/assets/icons/resume.svg" width="48" height="48" alt=""><br>
<b>Runs that survive interruption</b><br>
Stop with Ctrl-C or lose power, then continue with <code>orca jobs resume</code>.
</td>
</tr>
<tr>
<td valign="top">
<img src="docs/assets/icons/limits.svg" width="48" height="48" alt=""><br>
<b>Limits that hold across tools</b><br>
Requests per second per host and in total, and a request budget per host.
</td>
<td valign="top">
<img src="docs/assets/icons/redact.svg" width="48" height="48" alt=""><br>
<b>Careful with secrets</b><br>
Exports replace passwords and sensitive parameter values with <code>REDACTED</code>.
</td>
</tr>
</table>

- **What others already know.** ORCA asks web archives, certificate logs, passive DNS, threat intelligence, search engines and internet scanners, 62 sources in all. 15 of them work without a key. See [External data sources](#external-data-sources).
- **Endpoints that no page links to.** ORCA reads the scripts, source maps, forms and API descriptions that the crawlers open, and lists what they name, with method and parameters. See [Endpoints in code](#endpoints-in-code).
- **A place to start.** Every endpoint gets a score with its reasons, and `orca results top` shows the best ones first. See [Where to look first](#where-to-look-first).
- **What changed.** `orca results diff` compares two runs. `orca monitor` repeats a run every day and sends the changes to Slack, Discord or your own service. See [Watch a program](#watch-a-program).
- **Fewer requests.** Katana and GoSpider open mostly the same pages. ORCA requests each one once and gives both the answer, which saves time and spares the target. See [Pages that several crawlers open](docs/manual/scanning.md#pages-that-several-crawlers-open).
- **Scope from the platform's file.** `orca scope import` reads HackerOne and Burp Suite files.
- **Made for your next tool.** Filtered URL lists, wordlists of the target's own names, and OpenAPI files. See [Use the results elsewhere](#use-the-results-elsewhere).
- **Follow-up crawling** of new in-scope hosts, and of in-scope links between hosts.
- **Safe by default.** Private and reserved addresses are refused unless your scope names them.
- **Only the files you ask for.** `--format` picks TXT, JSON, JSON Lines or CSV. See [Output formats](#output-formats).
- **A security report when you want one.** `--report` groups the endpoints, points out what deserves a check by hand and draws the graphs. See [Security report](#security-report).
- **One binary, no services.** Storage is a local SQLite file.

ORCA discovers and organizes. It does not exploit anything, and it does not claim that a URL is vulnerable.

## Install

### 1. ORCA

With [Go](https://go.dev/dl/) 1.26 or later, one command downloads, builds and installs ORCA. You do not need to clone the repository, and you need no C compiler:

```sh
go install github.com/8GROPHY/orca/cmd/orca@latest
```

Go puts the program into `go/bin` in your home directory. Add that folder to your `PATH`, then run `orca version`. Write `8GROPHY` in capitals, because Go refuses the path otherwise. `@latest` is the newest release, or the current state of `main` as long as there is no release.

Without Go, download the archive for your system from the [releases page](../../releases) and check it against `checksums.txt`. If there is no release for your system yet, use `go install` or [build from source](#build-from-source).

| System | File |
|---|---|
| Linux, Intel or AMD | `orca_VERSION_linux_amd64.tar.gz` |
| Linux, ARM | `orca_VERSION_linux_arm64.tar.gz` |
| Windows, Intel or AMD | `orca_VERSION_windows_amd64.zip` |
| Windows, ARM | `orca_VERSION_windows_arm64.zip` |
| macOS, Apple silicon | `orca_VERSION_macos_arm64.tar.gz` |
| macOS, Intel | `orca_VERSION_macos_amd64.tar.gz` |

<details>
<summary><b>Install on Linux</b></summary>

```sh
sha256sum --check --ignore-missing checksums.txt
tar -xzf orca_*_linux_amd64.tar.gz
sudo install -m 755 orca_*_linux_amd64/orca /usr/local/bin/orca
orca version
```

</details>

<details>
<summary><b>Install on macOS</b></summary>

```sh
shasum -a 256 --check --ignore-missing checksums.txt
tar -xzf orca_*_macos_arm64.tar.gz
sudo mkdir -p /usr/local/bin
sudo install -m 755 orca_*_macos_arm64/orca /usr/local/bin/orca
orca version
```

The binaries are not signed by Apple. If macOS refuses to open a verified download, allow it under System Settings > Privacy & Security, or build from source.

</details>

<details>
<summary><b>Install on Windows (PowerShell)</b></summary>

```powershell
Get-FileHash .\orca_*_windows_amd64.zip      # compare with checksums.txt
Expand-Archive .\orca_*_windows_amd64.zip -DestinationPath .
cd .\orca_*_windows_amd64
.\orca.exe version
```

Add that folder to your `PATH` to run `orca` from anywhere. The binary is not signed, so SmartScreen may warn about it.

</details>

### Update

```sh
orca -update
```

ORCA downloads the latest release for your system, compares it with `checksums.txt`, starts it once as a test and then takes its place. If anything goes wrong, the installed program stays. As long as there is no release, ORCA builds the newest state of `main`, which needs Go. [More about updates](docs/manual/install.md#update-orca).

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

> [!TIP]
> New to ORCA? The [user manual](docs/manual/README.md) explains everything step by step. It starts with an [exercise on a practice site](docs/manual/first-scan.md) that runs on your own computer.

Crawl one target:

```sh
orca recon --target example.com --include-subdomains --tree
```

Crawl a list of subdomains, one per line:

```sh
orca recon --input subdomains.txt --tree
```

Both create a program whose scope is exactly what you supplied. For real programs, write the scope down first, so that exclusions are respected too:

```sh
orca program create acme
orca scope add --program acme \
  --include example.com --include '*.example.com' \
  --exclude admin.example.com --exclude https://example.com/logout
orca scope check --program acme https://api.example.com/v1

orca recon --program acme --input targets.txt --profile standard --tree
orca results top
```

If the program is on a platform that offers its scope as a file, [import it](#import-the-scope).

`--input` takes one host or URL per line. It also reads JSON Lines, a JSON array, and a CSV file with a header, and takes the targets from the field `url`, `host` or `input`. This covers ORCA's own `urls` and `hosts` files in every format. Use `-` for standard input.

Results are `.txt` files unless you choose [another format](#output-formats), for example with `--format json`.

### Scope rules

| Rule | Matches |
|---|---|
| `example.com` | That host only, on any port |
| `example.com:8443` | That host and port |
| `*.example.com` | All subdomains, but not `example.com` itself |
| `https://example.com/app` | That scheme, host, port, and the path `/app` with everything below it |
| `https://example.com/app*` | The same, and every path that starts with `/app`, such as `/apple`; for exclusions only |
| `192.0.2.0/24` | Addresses in the range; also permits private destinations |

ORCA refuses a wildcard over a suffix where anyone can register a name, such as `*.com` or `*.co.uk`.

### Import the scope

```sh
orca scope import --program acme --dry-run scope.csv     # shows what would change
orca scope import --program acme scope.csv
```

ORCA recognizes the CSV file that a program's scope page on HackerOne offers, the JSON project configuration of Burp Suite, which several platforms offer, and a text file with one rule per line. It lists what it skips, such as mobile apps. An exclusion that ORCA's rules cannot express is an error, and then nothing is imported. With `--replace`, the scope becomes exactly what the file says, and `orca scope history` shows every change.

Compare the result with the program's page before you start. A file can be out of date, and instructions in prose are not in it.

## Use cases

**Crawl every subdomain you found.** Any tool that prints one name per line can feed ORCA:

```sh
subfinder -d example.com -silent | orca recon --input - --tree
```

Only hosts on the list are requested. Other subdomains that turn up are written to `out-of-scope.txt`. The program is named after the registered domain, here `example.com`. `hosts.txt` says what became of each subdomain:

| Status | Meaning |
|---|---|
| `crawled` | At least one crawler finished |
| `no_answer` | Nothing answered on HTTPS or HTTP; `orca jobs resume RUN_ID` tries again |
| `no_address` | The name does not resolve, or only to private addresses that your scope does not name |
| `failed`, `unfinished` | The crawlers failed, or the run was interrupted |
| `archives_only` | Only web archives and other sources were asked, as with `--tools urlfinder,osint` |
| `skipped` | Out of scope, or no selected tool can process it |

When the list grows later, ORCA skips the new names until you authorize them:

```sh
orca recon --input subdomains.txt --add-to-scope --tree
```

For long lists, `--workers 6` crawls more subdomains at the same time. The limits per host and in total still hold. Subdomains that do not answer do not hold up the others.

**Map a bug bounty program.** Import its scope and start gently:

```sh
orca scope import --program acme scope.csv
orca recon --program acme --input targets.txt --profile quick --rate 2 --tree
```

**See what is behind a single-page app.** Its pages are empty until scripts run, but the scripts name the API. `--probe` also opens what they name:

```sh
orca recon --program acme --target https://app.example.com/ --probe
orca results top --tag only-in-code
```

**Hear about new endpoints:**

```sh
orca monitor --program acme --every 24h
```

**Look without touching the target.** URLFinder and ORCA's own [data sources](#external-data-sources) ask third parties only:

```sh
orca recon --target example.com --include-subdomains --tools urlfinder,osint
orca results assets --names > subdomains.txt
```

**Collect JavaScript files, or URLs with parameters, for manual review:**

```sh
orca results urls --javascript > scripts.txt
orca results urls --parameterized > parameters.txt
```

**Get a report of what to check first,** with graphs, as one HTML file:

```sh
orca recon --program acme --input targets.txt --tree --report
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
| `orca scope import` | Read a program's scope from a HackerOne, Burp Suite or text file |
| `orca scope add`, `remove`, `list`, `check`, `history` | Manage and test a program's scope |
| `orca monitor` | Repeat a program's run, now or on a schedule, and report what changed |
| `orca jobs list`, `status`, `resume`, `cancel`, `delete` | Inspect and control runs |
| `orca results top` | Print the endpoints to look at first, with the reasons |
| `orca results diff` | Compare two runs of a program |
| `orca results urls` | Print a run's URLs, filtered |
| `orca results routes` | Print the endpoints that code, forms and API descriptions name |
| `orca results wordlist`, `openapi` | Print a wordlist or an OpenAPI file for other tools |
| `orca results assets` | Print the hosts, addresses and ports that external sources know |
| `orca results tree` | Print a run's URL tree |
| `orca results export` | Write a run's results again, in other formats or filtered |
| `orca sources list`, `check`, `template` | Show the external data sources, test them and their keys, and print a key file |
| `orca audit` | Show the audit log: scope changes, runs, and how many requests were refused and why |
| `orca doctor` | Check the tools, storage and configuration |
| `orca version` | Print the version; `orca --version` does the same |
| `orca -update` | Update ORCA itself |
| `orca completion` | Generate shell completion |

Main options of `orca recon`:

| Option | Meaning |
|---|---|
| `--program NAME` | Program whose scope applies; without it, one is created for exactly your targets |
| `--target`, `--input` | Targets, given directly or in a file; both can be repeated |
| `--include-subdomains` | When a program is created: also authorize all subdomains of the targets |
| `--add-to-scope` | Authorize the targets in a program that already exists; its exclusions still win |
| `--profile` | `quick`, `standard`, `deep` or your own |
| `--tools` | Comma-separated list of `katana`, `gospider`, `urlfinder`, `osint` |
| `--sources`, `--exclude-sources` | Which [external data sources](#external-data-sources) to ask, by name or category; default: all that can be asked |
| `--expand-hosts` | How many discovered hosts in scope are crawled too |
| `--depth`, `--rate`, `--timeout`, `--workers` | Crawl depth, requests per second per host, time limit per tool run, parallel tool runs |
| `--probe` | Also send one GET request to each endpoint that was found but not opened, see [Endpoints in code](#endpoints-in-code) |
| `--headless` | Let Katana drive an installed Chrome |
| `--format` | Result file formats: `txt` (default), `json`, `jsonl`, `csv`, or several as in `txt,json`; see [Output formats](#output-formats) |
| `--tree`, `--output-layout` | Tree or flat results |
| `--report`, `--report-format` | Also write a [security report](#security-report), as `html` (default), `md`, `json` or `csv` |
| `--output-dir`, `--no-export` | Where to write results, or store them only |
| `--include-secrets` | Turn redaction off |

Every command has `--help`. Global options are `--config`, `--data-dir`, `--json`, `--log-level` and `--no-banner`. `--json` prints a command's own output as JSON; it does not choose the result files. `--no-banner` leaves out the [orca](docs/manual/commands.md#the-banner) that ORCA shows at the start; `ORCA_NO_BANNER=1` does so for every command.

**Exit codes:** 0 success, 1 failure, 2 usage error, 3 partially completed (see `orca jobs status RUN_ID`), 4 nothing in scope, 130 interrupted.

### Interrupted runs

Ctrl-C stops the crawlers, keeps what they found and writes the results so far. If ORCA itself is killed or the machine loses power, the run is shown as `paused` within a minute. In both cases, continue it with:

```sh
orca jobs resume RUN_ID
```

Finished work is not repeated. The results go to the same folder, in the same layout and formats and with the same report. Options that you add, such as `--format json`, replace those of the run. Only `--include-secrets` has to be given again. The request budget per host covers the whole run, so resuming does not refill it. Only the requests of crawlers that ran when ORCA was killed are not counted.

## Work with the results

ORCA keeps every run in its database. The commands below use the latest run unless you name another with `--run RUN_ID`, or a program with `--program NAME`.

### Where to look first

```
$ orca results top --limit 2
 70  http://shop.test:3000/rest/admin/application-version
     +22 Administration interface
     +14 belongs to the group Admin
     +10 no earlier run saw it
     +8 belongs to the group API
     +8 answered with 200
     +8 only scripts or API descriptions name it
 68  http://shop.test:3000/rest/admin/application-configuration
     …
```

A score is the sum of its reasons, between 0 and 100. It counts the patterns that an endpoint matches, its group, its parameters, what it answered, and whether an earlier run saw it. Images, pages that do not exist, and pages that look like many others lose points. **A score says where to start, not what is vulnerable.**

You can change every weight and add your own rules in the [configuration](#configuration). The scores of earlier runs follow at once, because ORCA computes them when you ask.

### Endpoints in code

ORCA reads the pages and scripts that Katana and GoSpider open, without requesting them again. It takes endpoints from:

- JavaScript, also when an address is put together from parts, as in `API_URL + "/users/" + id`
- source maps, which hold the original code. ORCA opens the ones that scripts name
- forms, with the names of their fields
- OpenAPI and Swagger descriptions, and GraphQL operations

```
$ orca results routes --match '^(POST|DELETE)'
METHOD  ADDRESS                                    PARAMETERS                        SOURCE      NAMED IN
DELETE  {hostServer}/api/Cards/{param}                                               javascript  http://shop.test:3000/main.js :6550
POST    {hostServer}/rest/2fa/setup                initialToken password setupToken  javascript  http://shop.test:3000/main.js :6506
POST    {hostServer}/rest/basket/{param}/checkout  couponData orderDetails           javascript  http://shop.test:3000/main.js :3518
…
```

This is from a run against [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) on a local machine, like the example above. A name in braces is a part that is only known while the code runs. Complete addresses that are in scope also become URLs of the run.

ORCA does not send the requests that code names. With `--probe`, or the profile `deep`, it opens each endpoint that was found but not opened **once, with GET**. It leaves out endpoints that code uses with other methods, images, links that contain a credential, and names that suggest a change, such as `logout`, `delete` or `saveUser`. If the start of an address is unknown, ORCA tries it on the site itself and lists it only when the answer differs from that for an address that cannot exist.

### Compare runs

```sh
orca results diff                                 # the latest run and the one before it
orca results diff --program acme --min-score 30   # only what is worth a look
orca results diff --list new > new-endpoints.txt  # for other tools
```

This shows new hosts and endpoints, endpoints with another status or a new lead, scripts with other content, and addresses that are new in code. What was not found again is not necessarily gone, so ORCA says it like that, and it adds a note if the two runs used different settings.

### Watch a program

```sh
orca recon --program acme --input targets.txt --tree    # choose targets and settings once
orca monitor --program acme --every 24h                 # then repeat the run and compare
```

`orca monitor` uses the scope that applies at the time, so a change takes effect with the next run. With `--once` it does one round and ends, for cron or the Windows Task Scheduler. `--keep 10` deletes older runs from the database, but never what ORCA knows about which URLs are new.

To get a message when something changed, add a webhook to the [configuration](#configuration) and test it with `orca monitor --test-notification`. ORCA sends the new and changed endpoints with secrets removed, and nothing when nothing changed.

### Use the results elsewhere

```sh
orca results urls --status 401,403                         # what is there but closed
orca results urls --group admin,api --min-score 30         # one URL per line
orca results urls --param redirect_uri --include-secrets   # complete values, for another tool
orca results wordlist --kind params > params.txt           # also: words, paths
orca results openapi --host api.example.com > api.json     # to import into a proxy or an API client
```

`urls`, `top`, `wordlist`, `openapi` and `export` take the same filters: `--host`, `--domain`, `--group`, `--status`, `--tag`, `--param`, `--match`, `--tool`, `--min-score`, `--new`, `--javascript` and `--parameterized`. If you give several, all of them have to match.

## External data sources

Others have looked at your target before you. The tool `osint`, a part of ORCA and active in all built-in profiles, asks them for URLs, hostnames, addresses and open ports. It never contacts the target, and it only searches: it does not submit the target to any scanner.

```sh
orca recon --target example.com --include-subdomains --tree     # crawl and ask all sources
orca recon --target example.com --tools osint                   # only ask
```

Everything goes through the same scope check as the rest and into the same database, so a URL that five sources know is one record with five sources. New hosts in scope that have an address are crawled too, up to the limit of the profile. Each source has its own rate limit. If one fails, is slow or has used up its quota, ORCA says so and goes on with the others.

### Set up your keys

15 sources work at once. For the others, get a key from the source, many have a free plan, and put it into a file:

1. Copy [`.env.example`](.env.example) to `.env` in the folder where you run ORCA, or write a new one with `orca sources template > .env`. It has every variable, sorted by source, with the address where you get the key.
2. Fill in the keys that you have and leave the rest empty.
3. See what is ready, and test it:

```sh
orca sources list
orca sources check virustotal shodan
```

For keys that work in every folder, use the file `keys.env` that `orca sources list` names, usually `~/.config/orca/keys.env`. Environment variables win over both files. To keep the keys elsewhere, set `ORCA_KEYS_FILE`; ORCA then reads only that file. **Never commit a file with keys.** Git ignores `.env` and `keys.env` in this repository, and ORCA never prints a key or stores one in its database.

### Choose the sources

`--sources` and `--exclude-sources` take names and categories from the lists below:

```sh
orca recon --program acme --input targets.txt --sources archives,virustotal
orca recon --program acme --input targets.txt --exclude-sources search,hudsonrock
orca results assets --source shodan              # what one source knows
orca results assets --names > subdomains.txt     # all known hosts in scope
orca results urls --tool osint                   # URLs from the sources
orca jobs status RUN_ID                          # what each source gave, and what failed
```

Your own source needs no code. Any service that answers a GET request with text or JSON can be [added in the configuration](docs/manual/data-sources.md#add-your-own-source). To add one to ORCA itself, see [CONTRIBUTING.md](CONTRIBUTING.md#add-a-data-source).

> [!NOTE]
> The sources learn which domain you are interested in. ORCA sends them the domain and never an internal name or an IP address. Some programs forbid third-party services: then leave `osint` and `urlfinder` out with `--tools katana,gospider`.

### All sources

<!-- sources: written by go test ./internal/source -run TestDocuments -update -->

**URL archives and web scanners** (`archives`)

| Source | Name | What it knows | Key |
|---|---|---|---|
| [BeVigil](https://bevigil.com/osint-api) | `bevigil` | URLs and hosts inside mobile apps | `BEVIGIL_API_KEY` |
| [Cloudflare Radar URL Scanner](https://dash.cloudflare.com/profile/api-tokens) | `cloudflare` | URLs and addresses of public scans. The latest 100 scans | `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` |
| [Common Crawl](https://index.commoncrawl.org) | `commoncrawl` | URLs of the last five years. One index per year | Not needed |
| [ScanMalware](https://scanmalware.com) | `scanmalware` | URLs of public scans, hosts | Not needed |
| [urlscan.io](https://urlscan.io/user/signup) | `urlscan` | URLs, hosts and addresses of public scans. Without a key, few requests per minute | `URLSCAN_API_KEY` (optional) |
| [Wayback Machine](https://web.archive.org) | `wayback` | URLs since 1996 | Not needed |

**Threat intelligence** (`threat-intelligence`)

| Source | Name | What it knows | Key |
|---|---|---|---|
| [Hudson Rock Cavalier](https://www.hudsonrock.com/free-tools) | `hudsonrock` | Login URLs seen by infostealers. Some are masked and only give the host | Not needed |
| [Intelligence X](https://intelx.io/account?tab=developer) | `intelx` | URLs and hosts in leaks and pastes | `INTELX_API_KEY` |
| [AlienVault OTX](https://otx.alienvault.com/settings) | `otx` | URLs, hosts and addresses | `OTX_API_KEY` |
| [ThreatBook](https://x.threatbook.com) | `threatbook` | Hosts | `THREATBOOK_API_KEY` |
| [URLhaus (abuse.ch)](https://auth.abuse.ch) | `urlhaus` | URLs that served malware | `ABUSECH_AUTH_KEY` |
| [VirusTotal](https://www.virustotal.com/gui/my-apikey) | `virustotal` | URLs, hosts and addresses. Free: 4 requests per minute, 500 per day | `VIRUSTOTAL_API_KEY` |

**Search engines and code search** (`search`)

| Source | Name | What it knows | Key |
|---|---|---|---|
| [Brave Search](https://api-dashboard.search.brave.com) | `brave` | Indexed URLs. Up to 10 requests per domain | `BRAVE_API_KEY` |
| [GitHub code search](https://github.com/settings/tokens) | `github` | URLs and hosts in public code. About 10 searches per minute, at most 1000 files | `GITHUB_API_KEY` |
| [GitLab code search](https://gitlab.com/-/user_settings/personal_access_tokens) | `gitlab` | URLs and hosts in code. Needs a Premium or Ultimate plan | `GITLAB_API_KEY` |
| [SerpApi (Google)](https://serpapi.com/manage-api-key) | `serpapi` | Indexed URLs. Up to 5 searches per domain | `SERPAPI_API_KEY` |
| [Serper (Google)](https://serper.dev/api-keys) | `serper` | Indexed URLs. Up to 3 searches per domain | `SERPER_API_KEY` |

**Certificate transparency** (`certificates`)

| Source | Name | What it knows | Key |
|---|---|---|---|
| [Censys](https://platform.censys.io) | `censys` | Hosts. Uses credits; up to 10 pages of 100 certificates | `CENSYS_API_TOKEN`, `CENSYS_ORGANIZATION_ID` (optional) |
| [Cert Spotter](https://sslmate.com/account/api_credentials) | `certspotter` | Hosts. Without a key, few requests per hour | `CERTSPOTTER_API_KEY` (optional) |
| [crt.name](https://crt.name) | `crtname` | Hosts | `CRTNAME_API_KEY` (optional) |
| [crt.sh](https://crt.sh) | `crtsh` | Hosts. Often slow or overloaded | Not needed |
| [MerkleMap](https://www.merklemap.com) | `merklemap` | Hosts | `MERKLEMAP_API_KEY` |
| [Shodan CTL](https://ctl.shodan.io) | `shodanct` | Hosts | Not needed |

**Passive DNS and subdomains** (`dns`)

| Source | Name | What it knows | Key |
|---|---|---|---|
| [AnubisDB](https://anubisdb.com) | `anubis` | Hosts | Not needed |
| [BufferOver.run TLS](https://tls.bufferover.run) | `bufferover` | Hosts | `BUFFEROVER_API_KEY` |
| [C99.nl](https://api.c99.nl) | `c99` | Hosts and addresses. Paid | `C99_API_KEY` |
| [ProjectDiscovery Chaos](https://cloud.projectdiscovery.io) | `chaos` | Hosts of bug bounty programs | `CHAOS_API_KEY` |
| [DigitalYama](https://digitalyama.com) | `digitalyama` | Hosts | `DIGITALYAMA_API_KEY` |
| [Farsight DNSDB](https://www.domaintools.com/products/farsight-dnsdb/) | `dnsdb` | Hosts and addresses | `DNSDB_API_KEY` |
| [DNSDumpster](https://dnsdumpster.com/my-account/) | `dnsdumpster` | Hosts and addresses. 50 hosts on the free plan | `DNSDUMPSTER_API_KEY` |
| [DNSRepo (dnsarchive.net)](https://dnsarchive.net) | `dnsrepo` | Hosts | `DNSREPO_API_TOKEN`, `DNSREPO_API_KEY` |
| [Domains Project](https://domainsproject.org) | `domainsproject` | Hosts | `DOMAINSPROJECT_USERNAME`, `DOMAINSPROJECT_PASSWORD` |
| [HackerTarget](https://hackertarget.com/ip-tools/) | `hackertarget` | Hosts and addresses. Without a key, 50 requests per day | `HACKERTARGET_API_KEY` (optional) |
| [MySSL](https://myssl.com) | `myssl` | Hosts | Not needed |
| [Profundis](https://profundis.io) | `profundis` | Hosts | `PROFUNDIS_API_KEY` |
| [PugRecon](https://pugrecon.com) | `pugrecon` | Hosts | `PUGRECON_API_KEY` |
| [Reconeer](https://www.reconeer.com) | `reconeer` | Hosts | `RECONEER_API_KEY` |
| [RedHunt Labs Recon API](https://devportal.redhuntlabs.com) | `redhuntlabs` | Hosts | `REDHUNTLABS_API_KEY`, `REDHUNTLABS_API_URL` |
| [Robtex](https://www.robtex.com/dashboard/) | `robtex` | Hosts that share an address with the domain | `ROBTEX_API_KEY` |
| [RSECloud](https://rsecloud.com) | `rsecloud` | Hosts | `RSECLOUD_API_KEY` |
| [SecurityTrails](https://securitytrails.com/app/account/credentials) | `securitytrails` | Hosts. One request per domain; 2000 hosts on the free plan | `SECURITYTRAILS_API_KEY` |
| [Subdomain Center](https://www.subdomain.center) | `subdomaincenter` | Hosts. Without a key, at most 500 hosts and few requests per minute | `SUBDOMAINCENTER_API_KEY` (optional) |
| [sub.md](https://sub.md) | `submd` | Hosts | `SUBMD_API_KEY` (optional) |
| [THC ip.thc.org](https://ip.thc.org) | `thc` | Hosts | Not needed |
| [Trickest Inventory](https://trickest.io) | `trickest` | Hosts of bug bounty programs | `TRICKEST_API_KEY` |
| [WhoisXML API](https://user.whoisxmlapi.com/products) | `whoisxmlapi` | Hosts | `WHOISXMLAPI_API_KEY` |
| [Windvane](https://windvane.lichoin.com) | `windvane` | Hosts | `WINDVANE_API_KEY` |

**Internet scanners and asset discovery** (`scanners`)

| Source | Name | What it knows | Key |
|---|---|---|---|
| [BuiltWith](https://api.builtwith.com) | `builtwith` | Hosts. Paid | `BUILTWITH_API_KEY` |
| [Criminal IP](https://www.criminalip.io/mypage/information) | `criminalip` | Hosts, addresses and ports. Up to 100 results | `CRIMINALIP_API_KEY` |
| [DayDayMap](https://www.daydaymap.com) | `daydaymap` | Hosts, addresses and ports. Up to 1000 results | `DAYDAYMAP_API_KEY` |
| [Driftnet](https://driftnet.io) | `driftnet` | Hosts | `DRIFTNET_API_KEY` |
| [FOFA](https://en.fofa.info/userInfo) | `fofa` | Hosts, addresses, ports and services. Up to 5000 results | `FOFA_API_KEY`, `FOFA_EMAIL` (optional) |
| [FullHunt](https://fullhunt.io/user/settings/) | `fullhunt` | Hosts, addresses and ports | `FULLHUNT_API_KEY` |
| [Hunter.how](https://hunter.how/search-api) | `hunterhow` | Hosts, addresses and ports of the last year. Up to 1000 results | `HUNTERHOW_API_KEY` |
| [LeakIX](https://leakix.net/settings/api) | `leakix` | Hosts, addresses, ports and services | `LEAKIX_API_KEY` |
| [Netlas](https://app.netlas.io/profile/) | `netlas` | URLs, hosts, addresses and ports. Up to 20 requests per domain; the free plan has 50 per day | `NETLAS_API_KEY` |
| [Odin (Cyble)](https://search.odin.io) | `odin` | Hosts | `ODIN_API_KEY` |
| [ONYPHE](https://search.onyphe.io) | `onyphe` | Hosts and addresses | `ONYPHE_API_KEY` |
| [Hunter (Qianxin)](https://hunter.qianxin.com) | `qianxin` | URLs, hosts, addresses and ports of the last year. Up to 500 results | `QIANXIN_API_KEY` |
| [360 Quake](https://quake.360.net/quake/#/personal) | `quake` | Hosts. Up to 5000 results | `QUAKE_API_KEY` |
| [Shodan](https://account.shodan.io) | `shodan` | Hosts, addresses, ports and services. Needs a membership; uses up to 15 query credits per domain | `SHODAN_API_KEY` |
| [ZoomEye](https://www.zoomeye.ai/profile) | `zoomeye` | Hosts, addresses and ports. Up to 1000 results | `ZOOMEYE_API_KEY` |

<!-- end of sources -->

Google's Custom Search JSON API and Microsoft's Bing Search API are not on the list because both have been shut down; SerpApi and Serper search Google instead. Neither is recon.cloud, whose address no longer exists in the DNS. Wayback Machine and Common Crawl are left to URLFinder when it is part of the run, unless you name them.

All integrations are tested against sample answers made from each service's documentation and public client code. The 15 sources without a key have also been tried for real, on 2027-01-01: 14 answered, and sub.md could not be reached. Some of these free services fail now and then, and a later run gets more. The sources that need a key have not been tried with an account yet, so run `orca sources check` after you add one. If a source that should work fails, please open an [issue](https://github.com/8GROPHY/orca/issues).

## Result files

With `--tree` and the default `.txt` format:

```
results/<program>/<run>/
├── summary.txt            run state, totals and skipped targets
├── hosts.txt              outcome and number of URLs for every target host
├── out-of-scope.txt       seen but never requested
├── subdomains.txt         every hostname in scope that the run knows of
├── assets.txt             hosts, addresses and ports from external sources
├── _all/                  the whole run
│   ├── urls.txt
│   ├── urls.tree.txt      the URLs as a tree
│   ├── priority.txt       the endpoints with a score, the best first
│   ├── routes.txt         the endpoints that code names
│   ├── javascript.txt
│   └── parameterized.txt
└── example.com/
    ├── _all/              the same files for this registered domain
    └── api.example.com/   the same files for this host
        └── by-tool/       URLs per tool
```

Without `--tree`, the files of `_all/` are written directly into the run's folder, and there are no folders per domain and host.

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

## Output formats

`--format` chooses the type of the result files. **ORCA writes only the formats you name.** Without the option, it writes `.txt` files only.

```sh
orca recon --target example.com                     # .txt files (the default)
orca recon --target example.com --format txt        # the same, spelled out
orca recon --target example.com --format json       # .json files only
orca recon --target example.com --format txt,json   # both
```

| Value | Good for | Result files | Files about the run |
|---|---|---|---|
| `txt` | Reading, and passing URLs to other tools | `urls.txt`, `urls.tree.txt`, `priority.txt`, `routes.txt`, `javascript.txt`, `parameterized.txt`, and `by-tool/` with `--tree` | `summary.txt`, `hosts.txt`, `out-of-scope.txt` |
| `json` | Scripts that load a whole file | `urls.json`, `urls.tree.json`, `endpoints.json`, `routes.json` | `manifest.json`, `summary.json`, `hosts.json`, `out-of-scope.json` |
| `jsonl` | Large results, one JSON record per line | `urls.jsonl`, `endpoints.jsonl`, `routes.jsonl` | `hosts.jsonl`, `out-of-scope.jsonl` |
| `csv` | Spreadsheets | `urls.csv`, `endpoints.csv`, `routes.csv` | `hosts.csv`, `out-of-scope.csv` |

`--report` adds [one more file](#security-report). Otherwise, the only other file is `.orca-run`, a small marker in every run's folder. ORCA uses it to recognize its own results, so that it never replaces anything else.

### Output options

These work with `orca recon`, `orca jobs resume` and `orca results export`:

| Option | Purpose | Accepted values | Default |
|---|---|---|---|
| `--format` | File formats to write | `txt`, `json`, `jsonl`, `csv`; several are separated by commas, without spaces | `txt` |
| `--tree` | One folder per registered domain and host | None; the same as `--output-layout tree` | Off |
| `--output-layout` | Folder layout | `flat`, `tree` | `flat`, or the configured layout |
| `--output-dir` | Where to write results | A folder | `results`, or the configured folder |
| `--report` | Also write a [security report](#security-report) | None | Off |
| `--report-format` | File formats of the report; implies `--report` | `html`, `md`, `json`, `csv`; several are separated by commas, without spaces | `html` |
| `--include-secrets` | Turn redaction off | None | Off |
| `--no-export` | Store the run without writing files; not for `results export` | None; cannot be combined with `--format` or `--report` | Off |

`orca jobs resume` uses the choices of the run as its defaults. Upper case and a leading dot are accepted, so `--format .TXT` works too.

### Examples

**A plain list of URLs for another tool:**

```sh
orca recon --target example.com --format txt --output-dir ./out
cat ./out/example.com/*/urls.txt
```

```
https://example.com/a?id=1
https://example.com/js/app.js
```

**JSON for a script:**

```sh
orca recon --target example.com --format json --output-dir ./out-json
jq -r '.[] | select(.params) | .url' ./out-json/example.com/*/urls.json
```

One entry of `urls.json`, spread over several lines here:

```json
{
  "url": "https://example.com/a?id=1",
  "scheme": "https",
  "host": "example.com",
  "port": 443,
  "registered_domain": "example.com",
  "path": "/a",
  "query": "id=1",
  "params": ["id"],
  "sources": ["urlfinder"],
  "provenance": [
    {"tool": "urlfinder", "source": "waybackarchive", "original": "https://example.com/a?id=1"}
  ],
  "first_seen": "2026-12-31T03:05:35.736Z",
  "last_seen": "2026-12-31T03:05:35.736Z"
}
```

`urls.jsonl` has the same records, one per line. In both, `observed` holds the status codes ORCA saw itself. A URL without it was found but not requested. `endpoints` has one entry per address without its query, with the score, the reasons, the parameters and the methods.

**Another format later, without crawling again.** Every run stays in ORCA's database:

```sh
orca results export --run RUN_ID --format json --output-dir ./exports
```

ORCA does not overwrite finished results. To replace them, add `--force`; the folder then holds only the new formats.

### Formats and the tree

`--tree` and `--format` are independent: `--tree` chooses the folders, and `--format` chooses the files in each of them.

```sh
orca recon --input subdomains.txt --tree --format json
```

This writes `urls.json`, `urls.tree.json` and `endpoints.json` for the whole run, for every registered domain and for every host. `routes` exists once, for the whole run. The URL tree itself is `urls.tree.txt` or `urls.tree.json`; `jsonl` and `csv` have no tree file. `orca results tree --run RUN_ID` prints the tree of any run, whatever its formats.

### Mistakes ORCA catches

These end with exit code 2 before anything is crawled or written:

| Command line | Message |
|---|---|
| `--format xml` | `unsupported format "xml"; use one or more of txt, json, jsonl, csv` |
| `--format txt json` | `unexpected argument "json"; separate formats with commas, as in --format txt,json` |
| `--format json --no-export` | `--format conflicts with --no-export, which writes no files` |
| `--report html` | `unexpected argument "html"; choose the formats of the report with --report-format html` |
| `--report --no-export` | `--report conflicts with --no-export, which writes no files` |
| `--tree --output-layout flat` | `--tree conflicts with --output-layout flat` |

## Security report

`--report` adds a security analysis to a scan. Without the option, ORCA writes no report.

```sh
orca recon --target example.com --tree --report                  # adds report.html
orca recon --target example.com --report-format html,md,csv      # several formats
orca results export --run RUN_ID --report --output-dir ./report  # for an earlier run
```

<div align="center">
<img src="docs/assets/report.png" width="820" alt="Top of an ORCA security report of OWASP Juice Shop: 4 high, 17 medium and 10 low priority leads on 162 endpoints of one host, 8 internal details, a bar chart of endpoints by group, and a bar chart of leads by pattern.">
<br>
<sub>A real report of OWASP Juice Shop, a shop made for practice, on a local machine.</sub>
</div>

> [!NOTE]
> The report lists **leads**, not vulnerabilities. A lead is a match that deserves a check by hand. ORCA does not test it, open it again or use a credential that it finds. The priority says what to look at first, not how severe a problem is.

The report has:

- **Graphs:** endpoints by group, leads by pattern and by host, how the endpoints answered, and which host has which kind of endpoint.
- **Leads** by priority, each with the reason, the way to check it, and the status codes that ORCA saw. The HTML report can filter them.
- **Look at these first:** the endpoints with the highest [scores](#where-to-look-first) and the reasons.
- **Internal details:** the values that pages and scripts give away about the systems behind the website, each with the page and line. See [Internal details](#internal-details).
- **Endpoints by group:** Authentication, Admin, Management, API, User accounts, Payments and orders, Files and transfers, Sensitive files, JavaScript, Static files and Other. An endpoint can be in several groups. Groups follow from the words in a URL, so they are a guess.
- **Endpoints named in code:** what scripts, source maps, forms and API descriptions name, with method and parameters.
- **Coverage:** what ORCA did not request, could not read or did not crawl.
- **Patterns:** ORCA applies them itself. The report also has the `grep` commands to repeat the search in `urls.txt` or in pages that you saved.

| `--report-format` | File | Good for |
|---|---|---|
| `html` | `report.html` | Reading and presenting. One file that works offline and prints well |
| `md` | `report.md` | Notes and tickets. It has a checkbox for every lead and a place for your notes |
| `json` | `report.json` | Scripts. It has every endpoint with its groups, patterns and the values found on it |
| `csv` | `report.csv` | Spreadsheets. One row per endpoint, with the values found on it |

The files are in the run's folder, beside `summary.txt`. `--report` and `--format` are independent.

### What it looks for

| Priority | In URLs | In the content of responses |
|---|---|---|
| High | Credentials in a URL, files such as `.env`, `id_rsa`, `terraform.tfstate` and `.aws/credentials`, repositories such as `.git`, backups, database dumps and source archives, debug and monitoring pages | Private keys, credentials of [60 services](#credentials-of-services), Supabase service keys, logins and tokens in scripts, chat webhooks, connection strings with a password, lines of an `.env` or properties file, password hashes, debug output, server code, lists of cloud storage files |
| Medium | Exports such as `customers.csv`, configuration files, logs, source maps, admin and operations interfaces, API documentation, GraphQL, uploads, internal areas such as `/internal/`, personal data in a URL, parameters that name an address, a file or a command, server errors | Other passwords and keys in code, password fields that are filled in, comments about a login, Google API keys, JSON web tokens, fields with personal or payment data, database and other error messages, API descriptions, directory listings, signed Azure addresses, AWS identity pools, paths such as `/api/internal/users` |
| Low | Debug and role switches, sort and filter settings, texts for the page, object numbers, old interfaces such as `/cgi-bin/`, files from development, test and internal hosts | Internal hosts, private addresses, test hosts of the same domain, file paths of the server, cloud accounts and storage |

A page that answered only with 404 or 410 gets low priority, unless its address or content holds a credential.

### Credentials of services

These credentials have a format of their own. The report names the service and shows the first and last characters, for example `Stripe sk_l…dcQ2`.

| Kind | Services |
|---|---|
| Cloud | AWS, Azure, Google Cloud, Alibaba Cloud, DigitalOcean, Cloudflare, Heroku, Databricks, Supabase, PlanetScale, Netlify, Fly.io, Tailscale |
| Development | GitHub, GitLab, Atlassian, npm, PyPI, RubyGems, Docker Hub, Artifactory, Terraform, HashiCorp Vault, Pulumi, Doppler, 1Password, CircleCI, SonarQube, Postman, Sentry, Grafana, Dynatrace, Figma, Linear, Notion |
| Payments and shops | Stripe, Braintree, Square, Flutterwave, Plaid, Shopify, EasyPost, Shippo |
| Messages and mail | Slack, Telegram, SendGrid, Mailgun, Mailchimp, Brevo, HubSpot, Facebook |
| AI | OpenAI, Anthropic, Hugging Face, OpenRouter, Groq, Replicate, xAI, Perplexity, LangSmith |

Placeholders and well-known examples are dropped. A match does not mean that the credential works, and ORCA never tries it.

### Internal details

ORCA takes these values out of the pages and scripts that the crawlers open:

| Kind | Examples |
|---|---|
| Internal hosts | `http://billing.corp:8080/api/v1`, `redis01.internal:6379`, `orders.shop.svc.cluster.local`, `http://localhost:3000/` |
| Private addresses | `10.20.4.17`, `http://192.168.14.6:9200/`, `10.20.0.0/16`, `169.254.169.254` |
| Test and staging hosts | `dev-api.example.com`, only for the domain of the page |
| Internal paths | `/api/internal/reports`, `/private/export` |
| File paths of the server | `/var/www/shop/index.php`, `/home/deploy/app/config.py`, `C:\inetpub\wwwroot\shop` |
| Cloud resources | `arn:aws:sqs:eu-west-1:404040505060:orders`, `acme-uploads.s3.eu-west-1.amazonaws.com`, `a1b2c3.execute-api.eu-west-1.amazonaws.com/prod` |

ORCA only records these values. It does not contact a host because a page names it, and it does not add it to the results or the scope. The report marks hosts that the run also has URLs of. Names such as `this.state.local` in scripts look like hosts, so ORCA drops names that are probably code and can miss an unusual one.

### What it reads, stores and shows

- ORCA looks for leaks in the pages and scripts that Katana and GoSpider open, and in the source maps that it opens itself. **Looking for leaks sends no requests.** Of a match, it stores the pattern, the line and a short extract, with credentials shortened as in `AKIA…ZAM2`. It never stores the page or a complete credential from it. Of personal data and comments, it stores only the name of the field or the word that matched.
- ORCA reads the content in every run, so you can ask for the report later. Runs of ORCA 0.1 without `--report` did not read any; their report covers the URLs only, and says so.
- ORCA reads the first 4 MiB of a response, and 32 MiB of a source map. It cannot read content that is compressed with Brotli or Zstandard, which mainly happens with `--headless`. The report counts such responses.
- URLs that only a web archive or a link named were never requested, so nothing is known about their content.
- Credentials, and personal data in parameters such as `email`, are replaced by `REDACTED` or shortened. `--include-secrets` shows parameter values in full, but never a credential found in a page. Read a report once more before you share it.

## Configuration

Configuration is optional. Copy [configs/orca.example.yaml](configs/orca.example.yaml), then pass it with `--config` or `ORCA_CONFIG`. Command-line options override `ORCA_*` environment variables, which override the file.

| Variable | Setting |
|---|---|
| `ORCA_CONFIG` | Configuration file |
| `ORCA_DATA_DIR` | Database directory; the default is `.local/share/orca` in your home directory |
| `ORCA_PROFILE`, `ORCA_WORKERS`, `ORCA_LOG_LEVEL` | Default profile, parallel tool runs, log level |
| `ORCA_OUTPUT_DIR`, `ORCA_OUTPUT_LAYOUT` | Results directory and layout |
| `ORCA_KEYS_FILE` | File with the [keys of data sources](#set-up-your-keys) |

| Profile | Depth | Requests/s per host | Request budget per host | Time limit per tool run | Endpoints opened as with `--probe` |
|---|---|---|---|---|---|
| `quick` | 2 | 5 | 500 | 5 min | None |
| `standard` | 3 | 10 | 5,000 | 20 min | None |
| `deep` | 5 | 10 | 50,000 | 90 min | 2,000 |

A program can set ceilings that no profile or option exceeds, and headers that some programs require. Keep secrets out of the file with `${VARIABLE}`:

```yaml
programs:
  acme:
    rate_per_host: 5
    headers:
      X-Bug-Bounty: your-handle
      Authorization: Bearer ${ACME_TOKEN}
```

Change how endpoints are scored, and where `orca monitor` sends its messages:

```yaml
scoring:
  weights: {group_payments: 25, new: 20}      # the example configuration lists all of them
  rules:
    - {name: beta features, pattern: '/beta/|[?&]preview=', score: 15, tag: beta}

notify:
  url: ${ORCA_WEBHOOK}      # a webhook of Slack or Discord, or an address of your own that takes JSON
  min_score: 20             # leave out new and changed endpoints with a lower score
```

## Build from source

You need [Go](https://go.dev/dl/) 1.26 or later and Git. ORCA itself needs no C compiler, and Go downloads all libraries.

```sh
git clone https://github.com/8GROPHY/orca.git
cd orca
go build -o orca ./cmd/orca          # on Windows: go build -o orca.exe ./cmd/orca
./orca version
```

`make build` does the same and stamps the version. To install ORCA without a clone, use [`go install`](#1-orca). To build for another system:

```sh
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o orca.exe ./cmd/orca
```

To build every release archive into `dist/`, install [GoReleaser](https://goreleaser.com/install/) and run `make snapshot`.

Main libraries: [cobra](https://github.com/spf13/cobra) for the command line, [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) for storage, [yaml](https://github.com/yaml/go-yaml) for configuration, and `golang.org/x/mod`, `x/net`, `x/sys`, `x/text` and `x/time`.

### Tests

```sh
go test ./...
make e2e        # the real crawlers against a local site; needs ports 80 and 443 on 127.77.0.1
```

### Project layout

```
cmd/orca/       program entry point
.env.example    names of all API keys, without values
configs/        example configuration
docs/manual/    user manual
docs/SPEC.md    architecture and design
docs/assets/    README artwork and the scripts that draw it
internal/       scope engine, proxy, tool adapters, external sources, job engine, storage, code reader, scoring, comparison, reports, exports, CLI
scripts/        maintenance scripts
```

## Roadmap

| Stage | What it brings | Status |
|---|---|---|
| **Standalone engine** | Scope proxy, three crawlers, one dataset, tree-shaped exports | **Built** |
| **External data sources** | [62 archives, certificate logs, DNS databases, scanners and search engines](#external-data-sources) | **Built** |
| **Endpoint intelligence** | [Security report](#security-report), [endpoints in code](#endpoints-in-code), [explained scores](#where-to-look-first) | **Built** |
| **History** | [Run comparison](#compare-runs), [monitoring with alerts](#watch-a-program), scope import and history | **Built** |
| Distributed workers | One coordinator, many machines | Designed |
| Hardening | OS-level sandbox and published benchmarks | Planned |

The full design is in [docs/SPEC.md](docs/SPEC.md).

## Limitations

- ORCA runs on one machine. Distributed workers are designed in [docs/SPEC.md](docs/SPEC.md) and **not built yet**.
- ORCA reads JavaScript, it does not run it. It misses addresses that code computes in ways it does not follow, and some text that looks like an address is none.
- `orca monitor --every` works while it runs. Start it with your system's service manager, or use `--once` with cron or the Windows Task Scheduler, if it has to survive a restart.
- The security report matches patterns. It misses leaks that no pattern describes, and some matches are harmless.
- The crawlers are not sandboxed by the operating system. ORCA gives them its proxy as their only route, but a tool that ignored its settings could connect directly.
- URLFinder's own archive queries are not limited by path rules, rate limits or headers. Its results are scope-checked.
- Most [external data sources](#external-data-sources) have been tested only against sample answers, because they need an account. What they report about hosts and ports is not verified by ORCA.
- With `--headless`, pages that load their content by POST, such as many GraphQL apps, stay incomplete unless you [allow such requests](docs/manual/scanning.md#requests-that-change-something). A link that changes something when it is opened is not recognized: exclude it.
- On Windows, result files get the permissions of the folder they are in.
- The full test with all three crawlers has only been run on Linux. The other tests also run on Windows and macOS.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

ORCA is released under the [MIT License](LICENSE). The licenses of the libraries in its binaries are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). Katana, GoSpider and URLFinder are separate projects with their own licenses.

<div align="center">
<br>
<img src="docs/assets/emblem.svg" width="132" alt="ORCA emblem: the orca inside a targeting reticle">
<br>
<b>Hunt deep. Stay in scope.</b>
</div>
