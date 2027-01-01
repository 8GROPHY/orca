# 5. Work with the results

You get the results in two ways: as files, which `orca recon` writes at the end, and with the commands `orca results …`, which read the database. The database keeps every run, so you can ask new questions later without another scan.

The commands use the **latest run**. Choose another one with `--run RUN_ID`, or the latest one of a program with `--program acme`.

## Where to look first

```sh
orca results top
```

```
 70  http://localhost:3000/rest/admin/application-version
     +22 Administration interface
     +14 belongs to the group Admin
     +10 no earlier run saw it
     +8 belongs to the group API
     +8 answered with 200
     +8 only scripts or API descriptions name it
```

Every endpoint has a score from 0 to 100. It is the sum of the reasons below it. Images, missing pages, and pages that look like many others lose points.

**A score says where to start, not what is vulnerable.** Open the endpoint yourself and see what it does.

Useful variants:

```sh
orca results top --limit 50
orca results top --new
orca results top --group admin,authentication
orca results top --tag only-in-code
```

You can change the weights and add your own rules in the [configuration](configuration.md#scoring). They also apply to earlier runs.

## Print and filter URLs

`orca results urls` prints one URL per line, ready for other tools:

```sh
orca results urls --status 401,403
orca results urls --group api --min-score 30
orca results urls --javascript
orca results urls --param redirect_uri
orca results urls --match "\.php\?"
orca results urls --endpoints --host api.example.com
```

### Filters

These work with `urls`, `top`, `tree`, `wordlist`, `openapi` and `export`. If you give several, all of them have to match.

| Filter | Keeps |
|---|---|
| `--host api.example.com` | One host |
| `--domain example.com` | A registered domain with all its hosts |
| `--status 200,4xx` | Answers with these codes. `none` stands for URLs that nobody opened |
| `--group admin,api` | Endpoints in one of these [groups](#groups) |
| `--tag protected` | Endpoints with one of these [tags](#tags) |
| `--param id` | Endpoints that take this parameter |
| `--parameterized` | URLs with a query |
| `--javascript` | Scripts |
| `--match PATTERN` | URLs that match a [regular expression](https://github.com/google/re2/wiki/Syntax), in upper or lower case |
| `--tool katana` | URLs that this tool found. `orca` stands for ORCA itself |
| `--min-score 30` | Endpoints with this score or more |
| `--new` | Endpoints that no earlier run of the program saw |

### Groups

`authentication`, `admin`, `management`, `api`, `accounts`, `payments`, `files`, `sensitive`, `javascript`, `static` and `other`. An endpoint can be in several groups. They follow from the words in the address, so they are a guess.

### Tags

| Tag | Meaning |
|---|---|
| `new` | No earlier run of the program saw it |
| `only-in-code` | Only scripts or API descriptions name it |
| `archive-only` | Only web archives and other external sources know it, and it still answers |
| `protected` | It answered with 401 or 403, so it exists |
| `write-method` | Code sends POST, PUT, PATCH or DELETE requests to it |
| `same-answer` | It gives the same answer as many other addresses |
| `not-found` | It answered with 404 or 410 only |

Your own scoring rules can add more tags.

## Endpoints in code

```sh
orca results routes
orca results routes --match "^(POST|DELETE)"
orca results routes --source form
```

```
METHOD  ADDRESS                             PARAMETERS                        SOURCE      NAMED IN
POST    {hostServer}/rest/2fa/setup         initialToken password setupToken  javascript  http://localhost:3000/main.js :6506
DELETE  {hostServer}/api/Cards/{param}                                        javascript  http://localhost:3000/main.js :6550
```

These are the endpoints that scripts, source maps, forms, API descriptions and GraphQL operations name, with the file and line. A name in braces is a part that is only known while the code runs. ORCA read them and did not send these requests. To open them, see [`--probe`](scanning.md#open-what-the-code-names).

`--source` takes `javascript`, `source-map`, `form`, `api-description` or `graphql`.

## See the structure

```sh
orca results tree --host example.com
```

```
example.com/run-20261231-211216
└── example.com
    └── example.com
        ├── api
        │   └── v2
        │       ├── profile
        │       └── upload
        └── search ?page&q
```

## Pass results to other tools

**A list of URLs** for a scanner or a proxy. Values such as tokens are replaced by `REDACTED`. If the other tool needs complete URLs, add `--include-secrets`:

```sh
orca results urls --parameterized --include-secrets > parameters.txt
```

**A wordlist** of the target's own names, the most frequent first:

```sh
orca results wordlist --kind params > params.txt
orca results wordlist --kind words > words.txt
orca results wordlist --kind paths > paths.txt
```

**An OpenAPI file** to import into a proxy or an API client. It describes one host:

```sh
orca results openapi --host api.example.com > api.json
```

**JSON** for a script. Every command accepts `--json`:

```sh
orca results top --json
```

> [!TIP]
> Windows PowerShell 5 writes files with `>` in UTF-16. ORCA can read them, but some other tools cannot. Use PowerShell 7, or `| Out-File -Encoding ascii urls.txt` instead of `>`.

## The result files

`orca recon` writes into `results/PROGRAM/RUN_ID/`. With `--tree`, it looks like this:

```
results/acme/run-20261231-211216/
├── summary.txt            state of the run and totals
├── hosts.txt              what became of every target host
├── out-of-scope.txt       seen, but never requested
├── subdomains.txt         every host in scope that the run knows of
├── assets.txt             hosts, addresses and ports from external sources
├── _all/                  the whole run
│   ├── urls.txt           every URL
│   ├── urls.tree.txt      the URLs as a tree
│   ├── priority.txt       up to 500 endpoints with a score, the best first
│   ├── routes.txt         the endpoints that code names
│   ├── javascript.txt     scripts
│   └── parameterized.txt  URLs with a query
└── example.com/
    ├── _all/              the same for this domain, without routes.txt
    └── api.example.com/   the same for this host
        └── by-tool/       the URLs that each tool found
```

Without `--tree`, the files from `_all/` are directly in the folder of the run, and there are no folders per domain and host.

`hosts.txt` answers the question "what happened to this subdomain?":

| Status | Meaning |
|---|---|
| `crawled` | At least one crawler finished |
| `no_answer` | Nothing answered. `orca jobs resume RUN_ID` tries again |
| `no_address` | The name does not exist, or it leads to a private address that the scope does not name |
| `failed`, `unfinished` | The crawlers failed, or the run was interrupted |
| `archives_only` | Only web archives and other external sources were asked |
| `skipped` | Out of scope, or no selected tool can work on it |

## Choose the format

ORCA writes `.txt` files unless you ask for something else. It writes only the formats that you name:

```sh
orca recon --program acme --input targets.txt --format json
orca recon --program acme --input targets.txt --format txt,csv
```

| Format | Good for | Files |
|---|---|---|
| `txt` | Reading, and lists for other tools | As shown above |
| `json` | Scripts that load a whole file | `urls`, `urls.tree`, `endpoints`, `routes`, `hosts`, `out-of-scope`, `summary`, `manifest` |
| `jsonl` | Large results, one record per line | `urls`, `endpoints`, `routes`, `hosts`, `out-of-scope` |
| `csv` | Spreadsheets | `urls`, `endpoints`, `routes`, `hosts`, `out-of-scope` |

`urls` has one record per URL. `endpoints` has one per address without its query, with the score and the reasons.

### Fields

The names are the same in JSON, JSON Lines and CSV. CSV leaves out nested fields such as `provenance`.

| File | Important fields |
|---|---|
| `urls` | `url`, `host`, `path`, `params`, `sources` (the tools that found it), `provenance` (where each tool found it), `observed` (the real answers with status, type, size and title), `first_seen`, `last_seen` |
| `endpoints` | `endpoint`, `score`, `reasons`, `groups`, `tags`, `params`, `title`, `observed_statuses`, `observed_methods`, `code_methods`, `url_variants` |
| `routes` | `method`, `target`, `params`, `source`, `found_on`, `file`, `line` |
| `hosts` | `host`, `status`, `urls`, `detail`, `discovered` |

A URL without `observed` was found but not opened, so nothing says that it still exists. In CSV, look at `observed_statuses`.

An example with [jq](https://jqlang.org/): all endpoints that answered and take parameters:

```sh
jq -r '.[] | select(.observed_statuses and (.params | length > 0)) | .endpoint' endpoints.json
```

## Write the files again

For another format, a part of the results, or a report from an earlier run, you do not have to scan again:

```sh
orca results export --run RUN_ID --format csv --output-dir exports
orca results export --run RUN_ID --group api --format txt,json --output-dir api-only
```

ORCA never overwrites results without asking. To replace an earlier export, add `--force`.

## Secrets in results

ORCA replaces passwords in URLs, and the values of parameters such as `token`, `password`, `key` or `code`, by `REDACTED`. With `--include-secrets`, it writes them in full. Keep such files private, and look through any file before you share it.

The database holds the complete values. It is in `.local/share/orca/orca.db` in your home directory. Protect it like your other work data.

---

[Run scans](scanning.md) · [Manual](README.md) · Next: [The security report](report.md)
