# Changelog

This project follows [Semantic Versioning](https://semver.org).

## 0.2.0

Endpoint intelligence and history: ORCA now says where to look first and what changed since last time.

New:

- **Endpoints in code.** ORCA reads the scripts, source maps, forms, API descriptions and GraphQL operations that the crawlers open, and lists the endpoints that they name, with method, parameters, file and line. Complete addresses in scope become URLs of the run. See `orca results routes` and the `routes` files.
- **`--probe`** opens each endpoint that was found but not opened, once and with GET. It leaves out names that suggest a change, such as `logout` or `deleteUser`. Addresses that code only partly shows are tried too, and listed only if they exist. The profile `deep` does this by default.
- **Scores.** Every endpoint gets a score from 0 to 100 with its reasons. `orca results top` prints the best ones, `priority.txt` and the report have them too. Weights and rules of your own go into the section `scoring` of the configuration.
- **`orca results diff`** compares two runs: new and changed hosts and endpoints, scripts with other content, and addresses that are new in code.
- **`orca monitor`** repeats a program's run, once or on a schedule, and sends the changes to Slack, Discord or your own service.
- **`orca scope import`** reads scope files of HackerOne and Burp Suite. `orca scope history` shows how a scope changed. Exclusions may end in `*`, as in `https://example.com/app*`.
- **62 external data sources.** The new tool `osint` asks web archives, certificate logs, passive DNS, threat intelligence, search engines and internet scanners for URLs, hosts, addresses and ports. 15 of them need no key; `.env.example` and `orca sources template` have the names of all keys. It is active in all built-in profiles and never contacts the target, but it tells these services which domain you look at: leave it out with `--tools katana,gospider`. `--sources` and `--exclude-sources` choose the sources, `orca sources list` and `check` show and test them, and `orca results assets` prints what they know. Sources of your own go into the configuration.
- `--expand-hosts` sets how many discovered hosts are crawled too. Hosts without an address no longer count.
- **`orca results urls`**, `wordlist` and `openapi` prepare results for other tools. All commands for results have new filters, such as `--status`, `--group`, `--tag`, `--param` and `--min-score`, and use the latest run by default.
- `orca jobs delete` removes runs from the database.
- **`orca -update`** updates ORCA itself: it downloads the latest release, checks it and replaces the program. While there is no release, it builds the newest state of `main` with Go.
- An orca greets you at every start. Only terminals show it, never files or pipes. `--no-banner` or `ORCA_NO_BANNER=1` turns it off.
- `endpoints` and `routes` are written as CSV too.
- **A [user manual](https://github.com/8GROPHY/orca/blob/main/docs/manual/README.md)** explains every step, command and setting, and starts with an exercise on a practice site.

Better:

- **ORCA refuses requests that could change something on the target.** Only GET, HEAD and OPTIONS pass. Before, Katana could press the buttons of pages that use htmx, because it calls the addresses in `hx-post`, `hx-put` and `hx-patch`. The refused addresses are still in the results, and `orca audit` counts them. If an app needs POST to load its content, set `allow_write_methods: true` for the program in the configuration.
- Addresses in htmx attributes are read when they are relative or complete, too.
- A single-page app that answers every address with the same page no longer leads GoSpider into a loop that uses up the request budget. In a test with OWASP Juice Shop on a local machine, a crawl went from about 5,000 requests and 62 seconds to 230 requests and 3 seconds, although it opened the API too.
- **Runs are shorter and send fewer requests.** Katana and GoSpider open mostly the same pages. ORCA now requests such a page once and gives both the same answer; the summary counts them under `Saved`. On a test site with 400 pages, both crawlers together took 41 seconds and 414 requests, before 54 seconds and 537 requests, with the same results. `share_pages: false` in a profile turns it off.
- Hosts that do not answer no longer hold up the others. A list with four such hosts and four that answer took 30 seconds, before 63. URLFinder runs beside the crawlers when `workers` is 2 or more.
- **Large runs are read faster.** For a run with 100,000 URLs, `orca results top` takes 2 seconds, before 9; an export as text takes 4, before 12; an export in all formats with the report takes 8, before 21. The CPU time is about half, and the files are the same. Measured on a computer with four cores.
- The content of pages is read in every run, so `orca results export --report` works for any new run. Pages have titles in the results.
- A stack trace is one lead per page and no longer one per line.
- The report starts with the endpoints to look at first, and lists the endpoints named in code.

Before you update: the database moves to schema version 6 when you first use this version. ORCA 0.1 cannot open it afterwards, so keep a copy if you want to go back. Existing scripts keep working; the `.txt` results have more files: `priority.txt`, `routes.txt` and, when external sources were asked, `assets.txt` and `subdomains.txt`.

Not included yet: distributed workers and an OS-level sandbox. The [roadmap](https://github.com/8GROPHY/orca#roadmap) has the details.

## 0.1.0

First release: standalone mode.

- Runs Katana, GoSpider and URLFinder and enforces the program's scope on every crawler request.
- Crawls a list of subdomains from a file or standard input, limits the scope to exactly that list, and reports the outcome for each one.
- Stores every URL once, with the tools and pages that led to it.
- Writes flat or tree-shaped results as TXT, JSON, JSON Lines or CSV. `--format` chooses which; only TXT is written when nothing is chosen.
- Writes a security analysis report with `--report`, as HTML with graphs, Markdown, JSON or CSV. It sorts endpoints into groups, and lists leads to check by hand with their priority and the matching `grep` command. With a report, ORCA also looks for leaks in the responses that the crawlers receive, without extra requests.
- The report has 63 patterns. They recognize the credentials of 60 services by name, and find connection strings, password hashes, debug output, server code, open storage lists, exports with personal data, and more. Internal hosts, addresses and paths that pages give away are recorded, never requested.
- Resumes runs after an interruption or a crash, with the same output and within the same request budget.
- Opens in-scope links found on other hosts, up to a limit per run.
- Reports web archives that fail, instead of showing an empty result.
- Keeps an audit log of scope changes, runs and refused requests.

Not included yet: distributed workers, endpoint scoring, run comparison and schedules. The [roadmap](https://github.com/8GROPHY/orca#roadmap) has the details.
