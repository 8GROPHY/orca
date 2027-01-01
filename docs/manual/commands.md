# 9. Command reference

Every command also explains itself with `--help`, for example `orca recon --help`.

| Command | Purpose |
|---|---|
| [`orca recon`](#orca-recon) | Scan targets |
| [`orca program`](#orca-program-create) | Create and list programs |
| [`orca scope`](#orca-scope-add) | Manage, import and test a scope |
| [`orca jobs`](#orca-jobs-list) | List, continue, stop and delete runs |
| [`orca results`](#orca-results-top) | Search, compare and export results |
| [`orca sources`](#orca-sources-list) | List and test the external data sources and their keys |
| [`orca monitor`](#orca-monitor) | Repeat runs and report changes |
| [`orca audit`](#orca-audit) | Show what ORCA did and refused |
| [`orca doctor`](#orca-doctor) | Check the installation |
| [`orca version`](#orca-version) | Print the version |
| [`orca -update`](#orca--update) | Update ORCA itself |
| [`orca completion`](#orca-completion) | Complete commands with the Tab key |

Words in capitals, such as `RUN_ID`, stand for your own values. An option that is called repeatable can be given several times.

## Global options

These work with every command:

| Option | Meaning |
|---|---|
| `--config FILE` | [Configuration file](configuration.md). Default: the variable `ORCA_CONFIG` |
| `--data-dir FOLDER` | Folder of the database. Default: `.local/share/orca` in your home directory |
| `--json` | Print the output of the command as JSON. For JSON result files, use `--format json` |
| `--log-level LEVEL` | `debug`, `info`, `warn` or `error` |
| `--no-banner` | Do not show [the orca](#the-banner) at the start |
| `-h`, `--help` | Explain the command |

`orca --version` prints the version.

### The banner

ORCA greets you with its orca at every start:

<img src="../assets/banner.png" width="640" alt="The banner: an orca in ASCII art with a red eye and open jaws, the word ORCA, the words Hunt deep, stay in scope, and the version.">

It never gets into your results. ORCA draws it on standard error, and only if that is a terminal: a file, a pipe, a schedule or another program gets no banner. In a window with fewer than 78 columns you see only the lettering.

To turn it off, add `--no-banner` to a command, or set the environment variable `ORCA_NO_BANNER=1` for all of them. With `NO_COLOR=1` it is drawn without colors.

## Shared options

### Filters

For `orca results urls`, `top`, `tree`, `wordlist`, `openapi` and `export`. If you give several, all have to match. [More about filters](results.md#filters).

| Option | Keeps |
|---|---|
| `--domain DOMAIN` | One registered domain |
| `--host HOST` | One host |
| `--group GROUPS` | Endpoints in one of these [groups](results.md#groups), separated by commas |
| `--tag TAGS` | Endpoints with one of these [tags](results.md#tags), separated by commas |
| `--status CODES` | Answers with these codes, such as `200,4xx`. `none` means not opened |
| `--param NAME` | Endpoints that take this parameter |
| `--parameterized` | URLs with a query |
| `--javascript` | Scripts |
| `--match PATTERN` | URLs that match a regular expression |
| `--tool NAME` | URLs that `katana`, `gospider`, `urlfinder`, `osint` or `orca` found |
| `--min-score N` | Endpoints with this score or more |
| `--new` | Endpoints that no earlier run of the program saw |

### Choice of the run

For the same commands, and for `orca results routes`. Without these options, they use the latest run.

| Option | Meaning |
|---|---|
| `--run RUN_ID` | This run |
| `--program NAME` | The latest run of this program |

### Output options

For `orca recon`, `orca jobs resume`, `orca monitor` and `orca results export`. `resume` and `monitor` use the choices of the run by default.

| Option | Meaning | Default |
|---|---|---|
| `--format FORMATS` | Formats of the result files: `txt`, `json`, `jsonl`, `csv`, separated by commas | `txt` |
| `--tree` | One folder per domain and host. The same as `--output-layout tree` | Off |
| `--output-layout LAYOUT` | `flat` or `tree` | `flat` |
| `--output-dir FOLDER` | Where to write | `results` |
| `--report` | Also write the [security report](report.md) | Off |
| `--report-format FORMATS` | Formats of the report: `html`, `md`, `json`, `csv`. Includes `--report` | `html` |
| `--include-secrets` | Write credentials and sensitive values in full | Off |

## orca recon

Scan targets and write the results. [Chapter 4](scanning.md) explains it.

```sh
orca recon --program acme --input targets.txt --tree --report
```

| Option | Meaning |
|---|---|
| `--target TARGET` | Domain, subdomain or URL (repeatable) |
| `--input FILE` | File with targets; `-` reads standard input (repeatable) |
| `--program NAME` | Program whose scope applies. Without it, ORCA creates one for exactly your targets |
| `--include-subdomains` | Also authorize all subdomains of the targets, when a program is created or with `--add-to-scope` |
| `--add-to-scope` | Authorize the targets in a program that already exists |
| `--profile NAME` | `quick`, `standard`, `deep` or your own |
| `--tools NAMES` | `katana`, `gospider`, `urlfinder`, `osint`, separated by commas |
| `--sources NAMES` | Ask only these [external sources](data-sources.md) or categories, separated by commas. Adds `osint` to the tools |
| `--exclude-sources NAMES` | Do not ask these external sources or categories |
| `--depth N` | How many links deep |
| `--rate N` | Requests per second for each host |
| `--timeout DURATION` | Time limit per tool and target, such as `10m` |
| `--workers N` | Crawlers that run at the same time |
| `--expand-hosts N` | How many discovered hosts in scope are crawled too. Default: the number of the profile |
| `--probe` | Open each endpoint that was found but not opened, once and with GET |
| `--headless` | Let Katana use an installed Chrome |
| `--no-export` | Keep the results in the database only |

Also: [output options](#output-options).

## orca program create

```sh
orca program create acme
```

Creates a program with an empty scope.

## orca program list

```sh
orca program list
```

## orca scope add

Adds rules. [Chapter 3](scope.md#add-rules-by-hand) explains them.

```sh
orca scope add --program acme --include "*.example.com" --exclude admin.example.com
```

| Option | Meaning |
|---|---|
| `--program NAME` | Program (required) |
| `--include RULE` | Rule for what is in scope (repeatable) |
| `--exclude RULE` | Rule for what is not (repeatable) |
| `--file FILE` | File with one rule per line; `!` marks exclusions, `-` reads standard input |

## orca scope import

Reads a file from HackerOne or Burp Suite, or a list of rules.

```sh
orca scope import --program acme --dry-run scope.csv
```

| Option | Meaning |
|---|---|
| `--program NAME` | Program (required). It is created if it does not exist |
| `--dry-run` | Show what would change, and change nothing |
| `--replace` | Remove the rules that are not in the file |
| `--bounty-only` | Leave out assets that pay no bounty (HackerOne) |

## orca scope check

Says whether a URL or host is in scope. The exit code is 0 if it is, and 4 if not.

```sh
orca scope check --program acme https://api.example.com/v1
```

`--program NAME` is required.

## orca scope list

```sh
orca scope list --program acme
```

`--program NAME` is required.

## orca scope remove

Removes one or more rules. Write them as `orca scope list` shows them.

```sh
orca scope remove --program acme admin.example.com
```

`--program NAME` is required.

## orca scope history

Shows every change of the scope.

```sh
orca scope history --program acme
```

`--program NAME` is required.

## orca jobs list

Lists the runs, newest first.

```sh
orca jobs list --program acme --limit 10
```

| Option | Meaning |
|---|---|
| `--program NAME` | Only this program |
| `--limit N` | At most this many. Default: 50 |

## orca jobs status

Shows a run with its tasks, and the reason if one of them failed.

```sh
orca jobs status RUN_ID
```

## orca jobs resume

Continues an interrupted run, or tries failed tasks again.

```sh
orca jobs resume RUN_ID
```

| Option | Meaning |
|---|---|
| `--no-export` | Keep the results in the database only |

Also: [output options](#output-options). `--include-secrets` has to be given again; everything else is remembered.

## orca jobs cancel

Stops a run for good. It keeps its results.

```sh
orca jobs cancel RUN_ID
```

## orca jobs delete

Deletes one or more runs from the database. This cannot be undone. Exported files stay.

```sh
orca jobs delete RUN_ID
```

## orca results top

Prints the endpoints with the highest scores, with the reasons.

```sh
orca results top --program acme --limit 50
```

`--limit N` sets how many. The default is 20. Also: [filters](#filters) and [choice of the run](#choice-of-the-run).

## orca results urls

Prints URLs, one per line. With `--json`, it prints one JSON record per line.

```sh
orca results urls --status 401,403 --endpoints
```

| Option | Meaning |
|---|---|
| `--endpoints` | Print each address once, without its query |
| `--include-secrets` | Print sensitive values in full |

Also: [filters](#filters) and [choice of the run](#choice-of-the-run).

## orca results tree

Prints the URLs as a tree.

```sh
orca results tree --host api.example.com
```

Also: [filters](#filters) and [choice of the run](#choice-of-the-run).

## orca results routes

Prints the endpoints that code, forms and API descriptions name.

```sh
orca results routes --match "^(POST|PUT|DELETE)"
```

| Option | Meaning |
|---|---|
| `--match PATTERN` | Only those whose method and address match a regular expression |
| `--source SOURCE` | Only from `javascript`, `source-map`, `form`, `api-description` or `graphql` |
| `--host HOST` | Only this host, of the page or of the endpoint |
| `--domain DOMAIN` | Only this registered domain |
| `--include-secrets` | Print sensitive values in full |

Also: [choice of the run](#choice-of-the-run).

## orca results assets

Prints the hosts, addresses and ports that [external sources](data-sources.md#use-the-results) know. ORCA did not check them.

```sh
orca results assets --source shodan
orca results assets --names > subdomains.txt
```

| Option | Meaning |
|---|---|
| `--names` | Print only the names of all hosts in scope, one per line, also of those that the crawlers found |
| `--source NAME` | Only what this source knows |
| `--all` | Also hosts that are not in scope |
| `--host HOST` | Only this host |
| `--domain DOMAIN` | Only this registered domain |

Also: [choice of the run](#choice-of-the-run).

## orca results wordlist

Prints a wordlist of the target's own names, the most frequent first.

```sh
orca results wordlist --kind params > params.txt
```

`--kind KIND` is `words` (folders and files, the default), `paths` or `params`. Also: [filters](#filters) and [choice of the run](#choice-of-the-run).

## orca results openapi

Prints an OpenAPI description of one host. If the run has several hosts, choose one with `--host`.

```sh
orca results openapi --host api.example.com > api.json
```

Also: [filters](#filters) and [choice of the run](#choice-of-the-run).

## orca results export

Writes the result files again, in other formats, filtered, or with a report.

```sh
orca results export --run RUN_ID --format csv --output-dir exports
```

`--force` replaces an earlier export of the same run. Also: [filters](#filters), [choice of the run](#choice-of-the-run) and [output options](#output-options).

## orca results diff

Compares two runs of a program. [Chapter 7](monitoring.md#compare-two-runs) explains the output.

```sh
orca results diff --program acme --min-score 30
```

| Option | Meaning |
|---|---|
| `--program NAME` | Compare the latest runs of this program |
| `--from RUN_ID`, `--to RUN_ID` | The earlier and the later run |
| `--list KIND` | Print only addresses: `hosts`, `new`, `changed`, `scripts`, `code` or `missing` |
| `--limit N` | At most this many of each kind; `0` shows all. Default: 20, or all with `--list` and `--json` |
| `--min-score N` | Only endpoints with this score or more |
| `--host HOST`, `--domain DOMAIN` | Only this host or registered domain |
| `--include-secrets` | Print sensitive values in full |

## orca sources list

Lists the [external data sources](data-sources.md), whether ORCA can ask them, and the names of their keys. It never shows a key.

```sh
orca sources list --missing
```

| Option | Meaning |
|---|---|
| `--ready` | Only sources that ORCA can ask now |
| `--missing` | Only sources with a key that is not set |

## orca sources check

Asks sources about a domain to test them and their keys. Without a name, it asks all that are ready. The exit code is 1 if one fails.

```sh
orca sources check virustotal shodan
```

| Option | Meaning |
|---|---|
| `--domain DOMAIN` | Domain to ask about. Default: `iana.org` |
| `--timeout DURATION` | Time limit for each source. Default: `1m` |

## orca sources template

Prints a file with the names of all keys, to fill in.

```sh
orca sources template > .env
```

## orca monitor

Repeats the latest run of a program and reports what changed. [Chapter 7](monitoring.md#repeat-a-run) explains it.

```sh
orca monitor --program acme --every 24h --keep 10
```

| Option | Meaning |
|---|---|
| `--program NAME` | Program to repeat (required, repeatable) |
| `--every DURATION` | Time from the start of one run to the start of the next, at least `10m` |
| `--once` | Do one round and end. Use either this or `--every` |
| `--keep N` | Keep only the latest runs in the database, at least 2. Default: keep all |
| `--limit N` | Show at most this many changes of each kind. Default: 20 |
| `--test-notification` | Send a test message and end |
| `--no-export` | Keep the results in the database only |

Also: [output options](#output-options).

## orca audit

Shows the log, newest first: scope changes, runs, and how many requests ORCA refused and why. [The reasons](scope.md#how-orca-enforces-the-scope) are in chapter 3.

```sh
orca audit --run RUN_ID
```

| Option | Meaning |
|---|---|
| `--run RUN_ID` | Only this run |
| `--limit N` | At most this many entries. Default: 50 |

## orca doctor

Checks the configuration, the database, the crawlers and the keys of external sources. The exit code is 1 if there is a problem.

```sh
orca doctor
```

## orca version

```sh
orca version
```

## orca -update

Updates ORCA itself to the latest release. [Chapter 1](install.md#update-orca) explains what happens. `--update` is the same.

```sh
orca -update
```

With `--json`, it prints the version before (`from`), the latest one (`latest`), and whether ORCA was `updated`. The exit code is 0 if ORCA is up to date afterwards, and 1 if the update failed.

## orca completion

Prints a script that completes commands with the Tab key, for `bash`, `zsh`, `fish` or `powershell`.

```sh
orca completion zsh --help
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Failure |
| 2 | Mistake in the command or the configuration |
| 3 | Partially completed; see `orca jobs status RUN_ID` |
| 4 | Nothing in scope |
| 130 | Interrupted |

---

[Configuration reference](configuration.md) · [Manual](README.md) · Next: [Solve problems](troubleshooting.md)
