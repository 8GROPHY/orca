# 8. Configuration reference

ORCA works without a configuration. You need one to set limits or headers for a program, to receive messages, or to change defaults.

## Use a configuration file

Create a file, for example `orca.yaml`, with only the settings that you want to change:

```yaml
profile: quick
output:
  layout: tree
programs:
  acme:
    rate_per_host: 3
```

Name it in each command with `--config orca.yaml`, or once with the environment variable `ORCA_CONFIG`:

```sh
orca --config orca.yaml recon --program acme --input targets.txt
```

ORCA does not look for a file by itself. [orca.example.yaml](../../configs/orca.example.yaml) is a complete example. A misspelled setting is an error, so a typing mistake never passes silently. `orca doctor` shows which file is in use.

If a setting comes from several places, the later one in this list wins: built-in default, configuration file, environment variable, command-line option. Only the limits under [`programs`](#programs) cannot be exceeded by anything.

## General settings

| Setting | Meaning | Default |
|---|---|---|
| `data_dir` | Folder of the database | `.local/share/orca` in your home directory |
| `profile` | Profile for runs without `--profile` | `standard` |
| `workers` | Crawlers that run at the same time, from 1 to 64. With 2 or more, URLFinder and the external sources run beside them | `2` |
| `log_level` | `debug`, `info`, `warn` or `error` | `warn` |
| `output.dir` | Folder for results | `results` in the current folder |
| `output.layout` | `flat`, or `tree` for folders per domain and host | `flat` |
| `output.by_tool` | Write the lists in `by-tool/` (tree layout, `txt` format) | `true` |

## Environment variables

| Variable | Same as |
|---|---|
| `ORCA_CONFIG` | `--config` |
| `ORCA_DATA_DIR` | `data_dir` |
| `ORCA_PROFILE` | `profile` |
| `ORCA_WORKERS` | `workers` |
| `ORCA_LOG_LEVEL` | `log_level` |
| `ORCA_OUTPUT_DIR` | `output.dir` |
| `ORCA_OUTPUT_LAYOUT` | `output.layout` |
| `ORCA_KEYS_FILE` | `sources.keys_file` |
| `ORCA_NO_BANNER` | `--no-banner`, if it has any value |

The keys of external sources have [variables of their own](data-sources.md#add-your-keys).

## tools

Where the crawlers are, if they are not on your `PATH`:

```yaml
tools:
  katana: {path: /opt/tools/katana}
  gospider: {path: /opt/tools/gospider}
  urlfinder: {path: /opt/tools/urlfinder}
```

On Windows, put the path in single quotes: `{path: 'C:\Tools\katana.exe'}`. In double quotes, a backslash has a special meaning.

## resolve

Fixed addresses for host names, for example for a test server that is not in the DNS:

```yaml
resolve:
  staging.example.com: 203.0.113.10
```

A private address also needs a rule in the scope, such as `10.20.0.0/16`.

## profiles

Change single values of `quick`, `standard` or `deep`, or write a profile of your own. A new profile starts with the values of `standard`:

```yaml
profiles:
  quick: {depth: 1}
  gentle:
    tools: [katana]
    rate_per_host: 1
    max_requests_per_host: 300
    timeout: 10m
```

```sh
orca --config orca.yaml recon --program acme --input targets.txt --profile gentle
```

| Setting | Meaning | `quick` | `standard` | `deep` |
|---|---|---|---|---|
| `tools` | Tools to use | katana, urlfinder, osint | all four | all four |
| `sources` | Names or categories of the [external sources](data-sources.md) that `osint` asks. Empty means all that are ready | | | |
| `depth` | How many links deep, from 1 to 20 | 2 | 3 | 5 |
| `concurrency` | Requests at the same time per crawler, from 1 to 100 | 5 | 10 | 10 |
| `rate_per_host` | Requests per second for each host | 5 | 10 | 10 |
| `rate_total` | Requests per second for the whole run | 20 | 50 | 50 |
| `max_requests_per_host` | Requests to each host in the whole run | 500 | 5000 | 50000 |
| `timeout` | Time limit per tool and target, from `10s` to `24h` | 5m | 20m | 90m |
| `retries` | New attempts after a failure, from 0 to 10 | 1 | 2 | 2 |
| `javascript` | Let the crawlers look for links in scripts, and open source maps | false | true | true |
| `headless` | Let Katana use Chrome | false | false | false |
| `expand_hosts` | New hosts in scope that are crawled too | 2 | 10 | 50 |
| `follow_urls` | Links from one host to another in scope that are opened | 20 | 200 | 2000 |
| `probe_urls` | Endpoints that are opened as with `--probe` | 0 | 0 | 2000 |
| `share_pages` | Request a page once for all crawlers of a run, see [Pages that several crawlers open](scanning.md#pages-that-several-crawlers-open) | true | true | true |

## programs

Limits and headers for one program. The name is that of `orca program create`:

```yaml
programs:
  acme:
    rate_per_host: 3
    max_requests_per_host: 2000
    headers:
      X-Bug-Bounty: your-handle
      Authorization: Bearer ${ACME_TOKEN}
```

| Setting | Meaning |
|---|---|
| `rate_per_host`, `rate_total` | Highest number of requests per second, per host and in total |
| `max_requests_per_host` | Highest number of requests to each host in a run |
| `concurrency` | Highest number of requests at the same time per crawler |
| `headers` | Headers for every request to a host in scope. They replace what the crawler would send, also `User-Agent` and `Cookie` |
| `allow_write_methods` | `true` lets the crawlers send POST, PUT, PATCH, DELETE and other requests that can [change something](scanning.md#requests-that-change-something). Without it, ORCA refuses them |

No profile and no option can go above these limits.

`${NAME}` is replaced by an environment variable, so that secrets stay out of the file. If the variable is not set, the run does not start.

Web archives and external sources do not receive these headers, and the limits do not apply to them.

## sources

How ORCA asks the [external data sources](data-sources.md). Keys do not belong here:

```yaml
sources:
  keys_file: ~/secrets/orca-keys.env
  disabled: [hudsonrock, search]
  timeout: 5m
  every: {virustotal: 1s}
```

| Setting | Meaning | Default |
|---|---|---|
| `keys_file` | The only [file with keys](data-sources.md#add-your-keys) that ORCA reads | `.env` in the current folder and `keys.env` in the configuration folder |
| `disabled` | Names or categories that are never asked | None |
| `limit` | Findings that ORCA takes from a source per domain | `100000` |
| `timeout` | Time for each source per domain. The `timeout` of the profile applies too | `10m` |
| `every` | Shortest time between two requests to a source, for example if your plan allows more than the free one | As the source asks for |
| `custom` | [Your own sources](data-sources.md#add-your-own-source), with `name`, `url`, `headers` and `every` | None |

## scoring

How endpoints get their [score](results.md#where-to-look-first). Name only what you change:

```yaml
scoring:
  weights: {group_payments: 25, new: 20}
  rules:
    - {name: beta features, pattern: '/beta/|[?&]preview=', score: 15, tag: beta}
```

A rule applies its `pattern`, a [regular expression](https://github.com/google/re2/wiki/Syntax), to the address and the names of the parameters. `score` can be negative. `tag` is optional; you can filter for it with `--tag beta`.

| Weight | Points | Given when the endpoint |
|---|---|---|
| `lead_high` | 40 | matches a pattern with high priority |
| `lead_medium` | 22 | matches a pattern with medium priority |
| `lead_low` | 8 | matches a pattern with low priority |
| `more_leads` | 4 | matches further patterns; for each one, up to three |
| `group_admin` | 14 | belongs to this group. Only the two best groups count |
| `group_payments` | 10 | |
| `group_authentication`, `group_management`, `group_api` | 8 | |
| `group_accounts`, `group_files` | 6 | |
| `parameters` | 5 | takes parameters |
| `write_method` | 6 | receives POST, PUT, PATCH or DELETE requests from code |
| `answered` | 8 | answered with a page |
| `protected` | 6 | answered with 401 or 403 |
| `only_in_code` | 8 | is only named by scripts or API descriptions |
| `archive_only` | 10 | is only known from archives and other external sources, and still answers |
| `new` | 10 | was not seen by any earlier run of the program |
| `static` | -20 | is an image, a style sheet or a font |
| `same_answer` | -25 | gives the same answer as many others of the host |
| `not_found` | -40 | answered with 404 or 410 only |

## notify

Where [`orca monitor`](monitoring.md#get-a-message) sends its messages:

| Setting | Meaning |
|---|---|
| `url` | Address of the webhook. Use `${NAME}`, because it is a secret |
| `format` | `slack`, `discord` or `json`. Without it, ORCA decides by the address |
| `min_score` | Leave out new endpoints with a lower score |

---

[Watch for changes](monitoring.md) · [Manual](README.md) · Next: [Command reference](commands.md)
