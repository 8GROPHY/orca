# 4. Run scans

`orca recon` does one scan, which ORCA calls a run:

```sh
orca recon --program acme --input targets.txt --tree
```

It uses the scope of the program `acme`, starts from the targets in `targets.txt`, and writes the results into folders per domain and host.

## Choose the targets

| Target | What ORCA does |
|---|---|
| `example.com` | Looks for a website on `https://example.com/`, then on `http://example.com/`, and starts at the one that answers |
| `https://example.com/app/` | Starts at this address |
| `http://example.com:8080/` | Starts at this address. Another port than 80 or 443 always needs the complete URL |

`--target` can be given several times:

```sh
orca recon --program acme --target example.com --target https://api.example.com/v1/
```

A target outside the scope is skipped with a message. A wildcard such as `*.example.com` is a rule for the scope and not a target.

### A list of subdomains

`--input` reads one target per line. Empty lines and lines that start with `#` are ignored:

```sh
orca recon --input subdomains.txt --tree
```

Without `--program`, ORCA creates a program whose scope is exactly this list. Its name is the registered domain, here `example.com`. Other subdomains that turn up are recorded in `out-of-scope.txt` and never requested.

Other tools can feed ORCA directly. `-` stands for standard input:

```sh
subfinder -d example.com -silent | orca recon --input - --tree
```

ORCA also reads JSON Lines, a JSON array, and CSV with a header, and takes the targets from the field `url`, `host` or `input`. So you can start a run from the `urls` and `hosts` files of an earlier one.

If the list has grown since the last run, ORCA skips the new names until you authorize them with `--add-to-scope`.

For a long list, `--workers 6` crawls more hosts at the same time. The limits per host and in total still hold. Hosts that do not answer do not hold up the others.

### All subdomains of a domain

```sh
orca recon --target example.com --include-subdomains --tree
```

This adds `*.example.com` to the scope of the new program. ORCA then also crawls subdomains that it finds on the way, up to the number that the [profile](#choose-a-profile) allows. Only do this if the program really includes all subdomains.

## Choose a profile

A profile says how much work a run does. The default is `standard`.

| | `quick` | `standard` | `deep` |
|---|---|---|---|
| Good for | A first look | Most runs | A small scope that you want to know well |
| Crawlers and archives | Katana, URLFinder | All three | All three |
| [External sources](data-sources.md) | Yes | Yes | Yes |
| Crawl depth | 2 | 3 | 5 |
| Requests per second and host | 5 | 10 | 10 |
| Requests per host, at most | 500 | 5,000 | 50,000 |
| Time limit per tool and target | 5 min | 20 min | 90 min |
| New hosts in scope that are crawled too | 2 | 10 | 50 |
| Opens endpoints that nobody linked to | No | No | Up to 2,000 |

```sh
orca recon --program acme --input targets.txt --profile quick
```

You can change a profile or write your own in the [configuration](configuration.md#profiles).

## Choose the tools

| You want | Option |
|---|---|
| All crawlers of the profile | No option |
| Only one crawler | `--tools katana` |
| Only archives and other sources, without contact to the target | `--tools urlfinder,osint` |
| No third parties, for example for internal systems | `--tools katana,gospider` |
| Only some external sources | `--sources archives,virustotal` or `--exclude-sources search` |

`osint` stands for the [external data sources](data-sources.md), such as certificate logs and passive DNS. GoSpider cannot crawl hosts without a normal domain name, such as `localhost`. URLFinder needs a complete host in scope, not only a path. If no selected tool can work on a target, ORCA skips it and says so.

## Limits

Programs often limit automated tools. These options replace the value of the profile:

| Option | Meaning | Example |
|---|---|---|
| `--rate` | Requests per second for each host | `--rate 2` |
| `--depth` | How many links deep the crawlers go, from 1 to 20 | `--depth 2` |
| `--timeout` | Time limit for each tool and target, from 10 seconds to 24 hours | `--timeout 10m` |
| `--workers` | Crawlers that run at the same time | `--workers 4` |
| `--expand-hosts` | How many new hosts in scope are crawled too, `0` for none | `--expand-hosts 50` |

The rate applies to all crawlers together. Two crawlers on one host share it.

The rate decides how long most runs take: 1,000 pages at 10 requests per second are 100 seconds, on any computer. If the program allows more than the profile sends, a higher `--rate` saves the most time.

### Pages that several crawlers open

Katana and GoSpider open mostly the same pages. ORCA requests such a page once and gives both the same answer, so the run is shorter and the target gets fewer requests. The summary counts these pages under `Saved`. Error pages and refusals, such as status 403 or 429, are requested by each crawler, because the target may answer the next one differently.

If a website gives every crawler another page on purpose, turn this off with `share_pages: false` in a [profile](configuration.md#profiles).

### Fixed limits for a program

To make sure that no run is ever faster than a program allows, write the limit into the [configuration](configuration.md#programs). No option can exceed it:

```yaml
programs:
  acme:
    rate_per_host: 3
    max_requests_per_host: 2000
```

## Headers and logins

Some programs want a header in every request. To scan the area behind a login, you also need headers, such as a session cookie. Both go into the configuration:

```yaml
programs:
  acme:
    headers:
      X-Bug-Bounty: your-handle
      Cookie: ${ACME_COOKIE}
```

`${ACME_COOKIE}` is an environment variable, so the secret does not have to be in the file. Set it in the terminal, then start the run:

```sh
export ACME_COOKIE="session=…"
orca --config orca.yaml recon --program acme --input targets.txt
```

In PowerShell, the first line is `$env:ACME_COOKIE = "session=…"`.

The headers go to hosts in scope only. They never appear in the results or in the list of running programs.

> [!CAUTION]
> A crawler follows every link that it finds. With a login, a link can change or delete something. Use a test account, and exclude addresses that change something, such as `https://example.com/logout`.

### Requests that change something

ORCA lets only requests through that read: GET, HEAD and OPTIONS. It refuses POST, PUT, PATCH, DELETE and all others, because they can change data on the target. Crawlers do send them: on websites that use [htmx](https://htmx.org/), Katana calls the address of a button such as `<button hx-post="/account/close">`, as if somebody had pressed it. With `--headless`, the scripts of a page can send anything.

You lose no address: the refused ones are in the results, and `--probe` does not open them. The summary counts the refused requests under `Not sent`, and `orca audit` lists them as `write_method`. The number can be higher than that of the addresses, because crawlers try again.

Some web apps load their content with POST, for example with GraphQL. With `--headless`, they stay partly empty. If the rules of the program permit it, and nothing important can be changed, allow such requests for that program in the [configuration](configuration.md#programs):

```yaml
programs:
  acme:
    allow_write_methods: true
```

> [!WARNING]
> With this setting, a crawler can press buttons that delete or send something. Use it only on a test system or with a test account.

## Find more

### Open what the code names

Scripts often name endpoints that no page links to. `orca results routes` lists them. With `--probe`, ORCA also opens them, once each and with GET:

```sh
orca recon --program acme --target https://app.example.com/ --probe
```

It leaves out addresses that suggest a change, such as `logout`, `delete` or `saveUser`, links that contain a credential, and endpoints that the code uses with other methods. At most 1,000 endpoints are opened per run. The profile `deep` probes by itself, and `--probe=false` turns that off.

### Pages that need a browser

Some pages are empty until their scripts have run. With `--headless`, Katana uses an installed Chrome:

```sh
orca recon --program acme --target https://app.example.com/ --headless
```

This is slower, and ORCA can read less of the content. Try `--probe` first: ORCA reads the scripts itself, so it finds the API of most single-page apps without a browser.

## Follow a run

ORCA prints a line whenever a tool finishes with a target, and a summary at the end. From another terminal:

```sh
orca jobs list
orca jobs status RUN_ID
```

`status` shows every task with its requests and, if something went wrong, the reason.

| State of a run | Meaning |
|---|---|
| `pending` | Created, but not started |
| `running` | Working |
| `paused` | Interrupted. Continue it with `orca jobs resume` |
| `completed` | Everything finished |
| `partially_completed` | Some tasks failed or reached their time limit. The results of the others are there |
| `failed` | No task succeeded |
| `cancelled` | Ended with `orca jobs cancel` |

For more details while it runs, add `--log-level info` or `--log-level debug`.

## Stop and continue

**Stop** with Ctrl+C. ORCA stops the crawlers, keeps what they found and writes the results so far. Press it again only if ORCA does not react.

**Continue** later:

```sh
orca jobs resume RUN_ID
```

This also works after a power failure; ORCA shows the run as `paused` within a minute. It also tries failed tasks again. Finished work is not repeated, and the results go to the same folder in the same formats. The limit of requests per host covers the whole run, so it does not start again from zero.

**End for good** from another terminal, without the option to continue:

```sh
orca jobs cancel RUN_ID
```

**Delete** a run from the database. Its exported files stay:

```sh
orca jobs delete RUN_ID
```

## Use ORCA in a script

`--json` prints the summary as JSON, and the exit code says how the run ended:

```sh
orca recon --program acme --input targets.txt --json > run.json
```

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | Failure |
| 2 | Mistake in the command or the configuration. Nothing was scanned |
| 3 | Partially completed |
| 4 | Nothing in scope |
| 130 | Interrupted |

---

[Programs and scope](scope.md) · [Manual](README.md) · Next: [Work with the results](results.md)
