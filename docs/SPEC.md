# ORCA architecture and technical specification

ORCA is one Go binary that runs Katana, GoSpider and URLFinder inside a scope-enforcing sandbox, stores every discovery once with full provenance, and exports the result as a flat or tree-shaped dataset. Phase 1 needs one machine and no services. Phase 2 adds remote workers behind the same task model.

Status: Phases 0, 1, 3 and 4 are done. Items marked **[P1]**, **[P3]** and **[P4]** are implemented; **[P2]** and **[P5]** are designed here and not built.

## 1. Requirements analysis

What drives the design:

| Requirement | Consequence |
|---|---|
| Scope must hold before every request and on redirects | Tool flags are not enough (section 6). All crawler traffic goes through an ORCA proxy that decides per request |
| Tasks may be delivered more than once | Every write is idempotent; correctness comes from unique keys, not delivery guarantees |
| Same data gives same output for any worker count | Exports read only from the canonical store, in a total order, with order-independent merges (min/max/set union) |
| Large datasets | Tool output is streamed line by line, batched, and written before the next batch is read. No stage holds the full dataset |
| Never fabricate metadata | HTTP status and method come only from responses the proxy saw, never from a tool's claim |

Ambiguities, and how they are resolved:

| Question | Decision |
|---|---|
| Does `*.example.com` include `example.com`? | No. Add both rules. This is the conservative reading of common program wording |
| `orca recon --target X` without `--program` | An implicit program is created whose scope is exactly X. Subdomains need `--include-subdomains` |
| `orca recon --input LIST` without `--program` | The same: the implicit program covers exactly the listed hosts and URLs. It is named after their registered domain, or `<first domain>-and-<n>-more` for several |
| The program already exists, but a target is not in its scope | The target is skipped. Only `--add-to-scope` extends a scope during a run, and exclusions still win |
| Is a subdomain that does not exist a failure? | No. Its crawl tasks are `skipped` and do not make the run partial. A host that exists but does not answer is a failure, because a later try may succeed |
| Job versus reconnaissance session | One run is one job. The run ID names both |
| How do discovered subdomains get crawled? | Each crawl task stays on one host. ORCA schedules newly found in-scope hosts itself, up to a profile limit |
| Is an execution timeout a failure? | With results: completed and flagged `timed_out`, so the job is partially completed. Without results: retried |

## 2. Technology stack

| Choice | Why | Rejected |
|---|---|---|
| Go | Static binary for VPS deployment, strong subprocess and concurrency control, same ecosystem as all three tools | Rust (slower to iterate, no reuse), Python (deployment and concurrency cost) |
| SQLite in WAL mode, `modernc.org/sqlite` | No service to run, crash-safe, also serves as the persistent task queue. The pure Go driver keeps cross-compilation trivial | CGO driver (faster, but breaks static cross-builds) |
| PostgreSQL for the coordinator **[P2]** | Concurrent writers and `SELECT … FOR UPDATE SKIP LOCKED` give a task queue without another service | Redis or Kafka: a second source of truth, with no throughput need that justifies it. Kubernetes: workers are plain processes |
| HTTPS with JSON for worker traffic **[P2]** | Debuggable, passes through proxies, no code generation | gRPC, unless result streaming measurably needs it |
| Subprocess adapters | Tool crashes, memory use and versions stay isolated; tools upgrade independently | Importing Katana as a library: couples ORCA to its API and dependency tree |

Libraries: `cobra` (CLI), `yaml` (config), `x/net` (Public Suffix List, IDNA), `x/time` (rate limiting), `modernc.org/sqlite`.

## 3. System architecture

```
 orca CLI
    |
 Engine ----- scope.Policy (checked at every arrow marked *)
    |
    |  targets -> normalize -> *scope -> job + tasks (persisted)
    v
 Local worker pool --claim--> task --*--> adapter -> tool process
    |                                                   |
    |                                            HTTP(S) requests
    |                                                   v
    |                                     scope proxy (per task) --*--> target
    |                                       scope, IP guard, rate limit,
    |                                       budget, observed responses,
    |                                       pages shared between crawlers
    v
 stdout lines -> parse -> normalize -> *scope -> batch -> store (dedup by key)
                                                             |
                    wave done: new in-scope hosts, links -> *new tasks
                               source maps, probes       -> *ORCA's own tasks
                                                             |
                                                          exporter
```

Distributed mode **[P2]** splits this at the task boundary. The coordinator owns the store, scheduler and exporter. A worker owns the adapters and the proxy, and re-checks scope from the policy attached to the task.

### Components

| Package | Responsibility |
|---|---|
| `internal/cli` | Commands, flags, exit codes, output formatting |
| `internal/banner` | The picture at the start, and what the terminal can show of it |
| `internal/config` | Defaults, YAML, environment, flags; validation; profiles |
| `internal/scope` | Rule parsing, policy decisions, reserved-address guard |
| `internal/target` | Input parsing: lists (UTF-8 or UTF-16), stdin, previous exports |
| `internal/urlx` | URL parsing, normalization, registered domain, redaction |
| `internal/adapter` | Tool interface, process runner, the three adapters |
| `internal/proxy` | Scope-enforcing forward proxy |
| `internal/engine` | Job lifecycle, worker pool, retries, host expansion |
| `internal/store` | Storage interface and SQLite implementation |
| `internal/analyze` | Endpoint groups, and the patterns of the security report for URLs and content |
| `internal/source` | External data sources: one entry per service, and the common client with keys, rate limits, retries and fallback (section 7) |
| `internal/mine` | Reads endpoints from scripts, source maps, forms, API descriptions and GraphQL operations (section 13) |
| `internal/intel` | Puts together what a run knows about each endpoint, and scores it (section 14) |
| `internal/diff` | Compares two runs (section 15) |
| `internal/update` | Replaces ORCA with the newest release |
| `internal/notify` | Webhook messages for Slack, Discord or a service of your own |
| `internal/scopefile` | Translates scope files of HackerOne and Burp Suite into rules |
| `internal/report` | The security report: totals, leads, and the HTML, Markdown, JSON and CSV writers |
| `internal/export` | Flat and tree layouts, formats, path trees |
| `internal/model` | Shared types with no dependencies |

Dependencies point one way: `cli` to `engine`, `export` and `diff`, those to `intel` and the `store` interface, everything to `model`. SQL exists only in `internal/store`.

## 4. Data model

| Entity | Key | Notes |
|---|---|---|
| Program | name | Holds the current scope revision number |
| ScopeRevision, ScopeRule | program + revision | Immutable full snapshot. Any change creates a revision |
| Asset | program + host | Registered domain, first and last seen |
| ReconJob (also the ReconSession) | run ID | Profile snapshot, scope revision, state, owner lease |
| Target | job + normalized target | Original input preserved, accepted or rejected with a reason |
| ReconTask | job + tool + seed | State, attempts, timestamps, statistics, error |
| URLRecord | program + normalized URL | Parsed components, first and last seen |
| DiscoveryEvent | job + URL + tool + source + original URL | Provenance, including parent URL |
| Observation | job + URL + method + status | Only from real responses. Has the title and a hash of the content, and says how much of it was read |
| Route | job + page + source + method + target | An endpoint that code or a description names, with its parameters, file and line. Not a URL when a part of it is unknown |
| ContentMatch | job + URL + rule + evidence | Line, count and a short extract. Never the content or a complete credential |
| Surface | job + host + address + port + source | What an external source knows about a host. Not verified; also names that are out of scope, marked as such |
| OutOfScope | job + URL + tool | Informational; never scheduled |
| AuditEvent | sequence | Scope changes, job transitions, blocked requests |
| Worker **[P2]** | | Not created in Phase 1 |

Endpoints are derived when they are needed by grouping on scheme, host, port and path. Their groups, leads and scores are derived too, so better URL patterns and other weights also apply to old runs. They become a stored entity when something needs to be attached to them, such as a review status.

`orca jobs delete` and `orca monitor --keep` remove a run with everything that belongs to it alone. URL records stay, so ORCA still knows when the program first had a URL. Migrations run when a newer ORCA opens the database; an older one refuses a schema that it does not know. Version 0.2 uses schema version 6.

## 5. URL normalization and deduplication

Normalized form, rule set v1:

1. Lowercase the scheme and host. Convert IDNs to A-labels. Drop one trailing dot from the host.
2. Drop the port when it is the scheme's default.
3. Use `/` when the path is empty.
4. Uppercase percent-encoding hex, and decode only unreserved characters (RFC 3986 section 2.3).
5. Drop the fragment and user information from the key. Both survive in the original URL.

Deliberately **not** done: reordering or removing query parameters, resolving `..`, collapsing `//`, decoding `%2F`, changing path case, merging `http` with `https`. Each of these can hide different application behavior.

| Level | Implementation |
|---|---|
| 1 Exact | Unique original URL per tool in `discoveries` **[P1]** |
| 2 Normalized | Unique program + normalized URL **[P1]** |
| 3 Endpoint | Group by scheme, host, port and path **[P1]**; path templates such as `/users/{id}` for leads and the OpenAPI export **[P3]** |
| 4 Parameters | Parameter names listed per endpoint **[P1]**, with those that code names **[P3]** |
| 5 Cross-tool | Tool set per URL, computed from provenance **[P1]** |

Grouping never deletes a variant.

## 6. Scope enforcement

### Rules

| Form | Matches |
|---|---|
| `example.com` | That host only, any port |
| `example.com:8443` | That host and port |
| `*.example.com` | Any depth of subdomain, not the apex |
| `https://example.com/app` | That scheme, host, port and path prefix on a segment boundary |
| `https://example.com/app*` | Exclusions only: also paths such as `/apple` that continue without a slash |
| `192.0.2.0/24` | IP-literal hosts in the range, and permission to connect to those addresses |

A wildcard over a public suffix that a registry sells names under, such as `*.co.uk`, is refused when it is added: nobody can authorize it.

Exclusions always win, and nothing is in scope by default. Path ambiguity is resolved against the researcher: an exclusion matches if **any** reading of the path matches (raw, decoded, dot-segments resolved, any case), an inclusion only if **every** reading does. Path exclusions ignore the scheme.

`orca scope import` translates the files of platforms into these rules **[P4]**. Translation errs on the side of less: an inclusion that has no exact equivalent becomes a narrower rule or is skipped with a reason, and an exclusion that has none is an error, so nothing is imported. A property test compares the rules from Burp Suite files with the original regular expressions and fails if a rule allows a URL that the file does not.

### Why tool flags are not enough

Reading the source of the supported versions showed four ways a correctly configured crawler still leaves scope:

- GoSpider fetches `<script src>` from any host; its JavaScript collector has no URL filter by default.
- GoSpider follows redirects to any host.
- GoSpider fetches `robots.txt` with Go's default client, which ignores its own `--proxy` flag.
- Katana follows out-of-scope redirects; it only strips custom headers and cookies first.

### The scope proxy

Every active tool runs with its proxy flag and the proxy environment variables pointing at a loopback proxy created for that task. For each request the proxy:

1. Rebuilds the full URL. HTTPS is terminated with an in-memory certificate authority generated for the process, so path rules apply to HTTPS too.
2. Checks the policy. A redirect is a new request, so redirects are checked the same way.
3. Refuses every method except GET, HEAD and OPTIONS, unless the program's configuration has `allow_write_methods: true`. Katana sends POST, PUT and PATCH to the addresses in `hx-post`, `hx-put` and `hx-patch`, which presses the buttons of a page that uses htmx, and a page in Chrome can send anything. The address stays in the results with the source `write-request`, and `--probe` leaves it out.
4. Resolves the host and refuses private, loopback, link-local and reserved addresses unless a CIDR rule authorizes them. It connects to the address it checked, which defeats DNS rebinding.
5. Applies the global and per-host rate limits and the per-host request budget, shared by all tasks in the run. Requests from before an interruption count towards the budget when a run is resumed; only those of tasks that ran when ORCA was killed are unknown.
6. Adds program headers, such as a required bug bounty header, so they never appear in process arguments.
7. Records method, status and content type of the real response.
8. Keeps a copy of the first 4 MiB of each body (32 MiB of a source map) while it passes it on, and reads it (section 13). This causes no extra request.
9. Keeps a crawler from getting lost. Single-page apps answer every address with the same page, and a relative link on it leads to ever longer addresses. A path that repeats the same one to three segments four times in a row is refused before it costs budget. A tool gets the same page under at most five addresses; further copies reach it without content, and so without links. Copies are recognized by a hash that leaves out the address and random values. ORCA itself still reads and records every answer.

10. Shares pages between the crawlers of a run (`share_pages`). Katana and GoSpider open mostly the same pages. The first one to ask gets a page from the target, and the other one gets the same bytes. That costs neither rate nor budget, and nothing is recorded or read twice. The policy is checked before, as for every request.

Refused requests are dropped, counted and audited (`orca audit`). The connection is closed without an answer, so a tool cannot report an ORCA error page as the target's response.

Not every answer is shared:

- Only answers to a GET without a body, `Range`, `Authorization` or a condition such as `If-None-Match`, and only with the status 200, 204, 301, 302, 303, 307, 308, 404 or 410. Refusals such as 403 and 429, and server errors, may be about the crawler or the moment, so each crawler asks for itself.
- Headers that the answer names in `Vary` have to be the same, except `User-Agent`, which crawlers choose at random. An answer that sets a cookie is shared only with a crawler that sent the same cookies.
- Only complete pages of up to 4 MiB (32 MiB of a source map).

A crawler that asks for a page while another one is loading it waits up to 10 seconds. The pages are in a temporary file of at most 512 MiB, so memory does not grow with the site. The file has no name on Linux and macOS and is gone when ORCA ends, even if it is killed. On Windows it is deleted at the end of the run, and stays in the folder for temporary files if ORCA is killed. ORCA's own requests never use shared pages, and no page is kept for a later run.

### Checkpoints

| Moment | Where |
|---|---|
| Before creating tasks | Engine, on every target |
| Before assignment | Engine, when a task is claimed |
| Before network requests and on redirects | Proxy |
| Before accepting results | Ingestion; failures go to `out_of_scope` |
| Before scheduling discovered hosts | Engine, at wave expansion |

A resumed job must satisfy both the scope revision it started with and the current one, so narrowing scope takes effect at once.

### Limits

- URLFinder queries third-party archives, not the target, so it does not use the scope proxy. Its results are scope-checked. Its requests pass through a separate loopback relay that notes which archives fail, because URLFinder does not say so. The relay verifies the archives' certificates and applies no scope.
- The proxy speaks HTTP/1.1 and refuses WebSocket upgrades.
- A refused method also stops requests that only read data, such as GraphQL queries by POST. The proxy cannot tell them apart. A GET request that changes something passes.
- Program headers and rate limits do not apply to URLFinder. The relay uses the operator's `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` when set.
- ORCA does not sandbox the tool at operating system level. A tool that ignored both its proxy flag and the environment could connect directly. Network namespaces are a Phase 5 item.

## 7. Tool adapters

```go
type Adapter interface {
    Name() string
    Mode() Mode                                  // Active or Passive
    RequiredFlags() []string                     // verified against the installed tool's -h
    VersionArgs() []string
    ParseVersion(output string) string
    Validate(spec Spec) error                    // refuse targets the tool cannot handle
    Command(spec Spec) ([]string, error)
    Parse(line []byte) ([]Finding, error)
}
```

The shared runner does everything else: detection, stopping the tool together with every program it started (a process group on Unix, a job object on Windows), timeout, cancellation, bounded line reading, stderr capture and statistics. Adding a tool means adding one file and one registry entry. Arguments are passed as an array; no shell is involved.

| Tool | Verified | Output used | Quirks handled |
|---|---|---|---|
| Katana | 1.9.0 | `-jsonl` without bodies | User config file replaced by an empty one, so runs are reproducible; `-disable-unique-filter` is set because Katana otherwise drops URLs whose page body equals an earlier one |
| GoSpider | 1.1.6 | `--json` | Prints plain `[url] - [code-N]` lines even in JSON mode; labels links as `form`; exits when the host has no registrable domain, so names such as `localhost` are refused |
| URLFinder | 0.0.3 | `-jsonl -cs` | Exits successfully when an archive fails, and hides most failures, so the relay reports them; prints only when finished, so it gets a `-max-time` below ORCA's timeout; URL-decodes Wayback results, so originals can be lossy |

### External sources

The tool `osint` is an adapter without a program. Its tasks go to `internal/source`, which asks up to 62 services about a domain.

- **One entry per service.** A source is a name, a category, its keys, a pace and a function that sends the requests and hands over what it finds. Everything else is common code. A service with one GET request needs only a few lines of configuration.
- **One question per domain.** All targets below one registered domain lead to one task for their closest common parent, because most services charge per question. The task runs only while one of these targets is in scope.
- **Passive.** ORCA only searches. Internal names, addresses and public suffixes are never sent. The requests use the operator's proxy variables and not the scope proxy.
- **Independent.** Up to 16 sources are asked at the same time, each with its own rate limit, time limit and number of findings. An answer 429 or 503 is tried again after the time that the service asks for, at most a minute. A source that keeps failing is left out for the rest of the run. The task fails only if no source answers.
- **Redirects** are followed only within the registered domain of the service, so that a key does not reach another one.
- **Keys** come from the environment or a file, in this order. They are removed from error messages and are not stored with the run.
- **Results** pass the same checks as those of a crawler. A URL in scope becomes a discovery with the source as its origin. Hosts, addresses and ports go to the table `surface`. Before such a host becomes a target, ORCA looks up its name, because these services remember many that are gone.

## 8. Job and task lifecycle

```
job:  pending -> running -> completed | partially_completed | failed
                   |  ^
       interrupt   v  | resume
                 paused          cancel (any unfinished state) -> cancelled

task: queued -> running -> completed
         ^         |-----> retrying -> running
         |         |-----> failed
         |         |-----> skipped
         +-- resume/expired lease           cancel -> cancelled
```

`assigned` and `expired` are reserved for remote workers **[P2]**.

- Task claims are atomic. `(job, tool, seed)` is unique, so a task cannot be scheduled twice.
- Failed tasks retry with exponential backoff up to the profile limit. Permanent errors, such as a missing tool, do not retry.
- Before a crawl of a host, ORCA looks for a scheme that answers, HTTPS first. All tools share the outcome, so a dead host is contacted once per attempt and not once per attempt and tool. If the name does not resolve, or only to reserved addresses that the scope does not authorize, the task is `skipped` without a retry.
- Tasks run tool by tool: every target with the first tool, then every target with the next. Tools running at the same time then work on different hosts and do not share one host's rate limit.
- `workers` is the number of crawlers that run at the same time. A host that does not answer keeps none of them busy: while up to 16 tasks look whether their host answers, others crawl. URLFinder and the external sources mostly wait for others, so one task of each runs beside the crawlers. With `workers: 1`, only one program runs at a time.
- The running process renews a lease on the job. If it crashes, the lease expires, the run is shown as `paused`, and `orca jobs resume` re-queues only unfinished tasks.
- The choices about output (folder, layout, formats, report) are stored with the job. Resuming uses them unless options replace them. `--include-secrets` is not stored: showing secrets is always an explicit choice.
- A task keeps its statistics across attempts: requests and refusals add up, also those of an interrupted attempt.
- Ctrl-C stops the tools, saves what they produced and pauses the job.
- Hosts are expanded in waves. When all tasks finish, new in-scope hosts are ranked (seen by an active crawler first, then by number of tools and of external sources, then by name), those without an address are dropped, and the first N are scheduled. This keeps selection independent of timing.
- Links between hosts are opened after that. A crawl stays on one host, so an in-scope link it finds to another host may never be opened by that host's own crawl. ORCA schedules such links once no new hosts remain, sorted by host and URL, up to `follow_urls` and at most 5 parameter variants per endpoint. Static files are skipped. The proxy answers pages the run already opened with an empty response, so they are not requested again.
- ORCA then opens some addresses itself, through the same proxy code, scope, limits and budget as the crawlers: the source maps that scripts name (when the profile reads JavaScript, up to 300 per run), and with `--probe` or `probe_urls` the endpoints that were found but not opened, the best patterns first (section 13). These tasks belong to the tool `orca`. ORCA leaves a host alone after five requests in a row without an answer.
- If no archive answers, the URLFinder task fails and is retried, and the run ends as partially completed. If only some archives fail, the task completes with a warning.

## 9. Profiles

| | quick | standard | deep |
|---|---|---|---|
| Tools | Katana, URLFinder, external sources | all four | all four |
| Crawl depth | 2 | 3 | 5 |
| Concurrency per tool | 5 | 10 | 10 |
| Requests per second per host | 5 | 10 | 10 |
| Requests per second, total | 20 | 50 | 50 |
| Request budget per host | 500 | 5,000 | 50,000 |
| Task timeout | 5 min | 20 min | 90 min |
| JavaScript parsing | off | on | on |
| Crawlers share pages | on | on | on |
| Hosts expanded | 2 | 10 | 50 |
| Links between hosts opened | 20 | 200 | 2000 |
| Endpoints probed | 0 | 0 | 2000 |
| Retries | 1 | 2 | 2 |

These are conservative starting values, not benchmarked optima. Continuous recon is a schedule on top of a run, see section 15. Program settings in the config file act as ceilings that no profile or flag can raise.

## 10. Configuration

Precedence, lowest to highest: built-in defaults, config file, `ORCA_*` environment variables, command-line flags. Program ceilings are applied last. Unknown keys are errors. Header values and the address of the webhook may reference `${ENV_VAR}`, so secrets stay out of the file.

## 11. CLI

| Command | Purpose |
|---|---|
| `orca program create NAME`, `list` | Manage programs **[P1]** |
| `orca scope add --program P --include R --exclude R`, `remove`, `list`, `check URL` | Manage and test scope **[P1]** |
| `orca scope import FILE`, `history` | Import scope files and show changes **[P4]** |
| `orca recon` | Run reconnaissance **[P1]** |
| `orca jobs list`, `status`, `cancel`, `resume` | Manage runs **[P1]** |
| `orca results export`, `tree` | Regenerate output from storage **[P1]** |
| `orca results urls`, `top`, `routes`, `wordlist`, `openapi` | Search a run and convert it for other tools **[P3]** |
| `orca results diff` | Compare two runs **[P4]** |
| `orca monitor` | Repeat runs and report changes **[P4]** |
| `orca jobs delete` | Remove runs from the database **[P4]** |
| `orca audit` | Show the audit log **[P1]** |
| `orca doctor`, `version` | Check tools and environment **[P1]** |
| `orca --update` | Replace ORCA with the latest release |
| `orca coordinator start`, `worker start`, `workers list` | **[P2]** |

Every command accepts `--json`, which prints its own output as JSON. Result files are chosen with `--format` (section 12), and the security report with `--report` and `--report-format` (section 13). Exit codes: 0 success, 1 failure, 2 usage or configuration error, 3 partially completed, 4 target refused by scope, 130 interrupted.

A banner is drawn at every start on standard error, and only if that is a terminal, so it cannot get into results, logs or pipes. Shell completion never draws it. `--no-banner` and `ORCA_NO_BANNER` turn it off.

`--update` also works as `-update`, like in the crawlers. It installs the latest published release, or builds the newest commit of `main` with Go while there is none, so drafts are never installed. Only numbered versions are compared as numbers. For all other builds, GitHub says whether the target contains their commit, because Go numbers builds of `main` as `0.0.0` and a comparison of numbers would replace them with older code, which cannot open their database. The new program is written beside the old one, checked against `checksums.txt`, started once, and then renamed over the old one. Windows does not overwrite a running program, so the old one is renamed first and deleted at the next start.

## 12. Output layout

Two independent choices shape the output. The layout decides the folders, and the format decides the files in them.

Tree layout follows the requested structure. Flat layout writes the same files as the run-level `_all` directory directly into the run directory.

```
results/<program>/<run>/
  <files about the run>
  _all/                  <result files>
  <registered domain>/
    _all/                <result files>
    <host>/              <result files>
      by-tool/<tool>.txt
```

| `--format` | Result files | Files about the run |
|---|---|---|
| `txt` (default) | `urls.txt` `urls.tree.txt` `priority.txt` `routes.txt` `javascript.txt` `parameterized.txt` `by-tool/` | `summary.txt` `hosts.txt` `out-of-scope.txt` |
| `json` | `urls.json` `urls.tree.json` `endpoints.json` `routes.json` | `manifest.json` `summary.json` `hosts.json` `out-of-scope.json` |
| `jsonl` | `urls.jsonl` `endpoints.jsonl` `routes.jsonl` | `hosts.jsonl` `out-of-scope.jsonl` |
| `csv` | `urls.csv` `endpoints.csv` `routes.csv` | `hosts.csv` `out-of-scope.csv` |

The `routes` files exist once per run, because most routes have no host of their own: beside the run's `urls` files.

- **Only what was asked for:** every file has the extension of a selected format. The exceptions are the security report, which has its own option, and `.orca-run`, a marker with the run ID and state. It lets ORCA recognize its own directories.
- **Accounted for:** the `hosts` file has one entry for every target host, with its outcome, the reason if it was not crawled, and its number of URLs.
- **Deterministic:** the store is read in a total order, and output contains no export timestamp. Exporting the same run twice gives identical bytes.
- **Atomic:** files are built in a staging directory that is renamed into place. An existing run directory is never replaced without `--force`.
- **Safe names:** directory names come from validated A-label hosts. Reserved names, over-long names and IPv6 literals get a hash suffix.
- **Honest:** `summary.txt`, `summary.json` and `.orca-run` carry the job state and mark interrupted runs. `manifest.json` adds the settings, the targets and a SHA-256 for each file.
- **Readable by ORCA:** `--input` accepts the `urls` and `hosts` files in every format.
- **Safe to open:** a CSV cell that a spreadsheet would run as a formula gets a leading apostrophe. URLs never start like one, so they are unchanged.
- **Redacted:** passwords in URLs and values of sensitive parameters are replaced by `REDACTED` unless `--include-secrets` is given.

## 13. Reading content and the security report

ORCA reads what the crawlers receive, in every run. `--report` writes an analysis of a run beside its results.

```
responses -> scope proxy --copy--> content patterns ----> content_matches --+
                              |                                             |
                              +--> scripts, maps, forms -> routes ----------+
                                                             |              |
                                              *scope -> URLs of the run --> endpoints -> scores, leads -> html, md, json, csv
```

### Endpoints in code

- **A reader, not a browser.** `internal/mine` splits JavaScript into tokens and looks at strings, templates and sums near calls such as `fetch`, `axios.post` or `xhr.open`. It never runs code. It reads about 20 MB per second and core, stays fast for scripts that are made to slow it down, and the same input always gives the same result.
- **Names.** Constants such as `API_URL = "/api/v1"` and the fields of classes are followed. A part whose value the code does not show stays as a name in braces: `{API_URL}/users/{id}`. Such a route is listed and never treated as a URL.
- **Source maps** are read file by file, so a route or a lead has the name and line of the original file.
- **Scripts of another host**, such as a CDN, talk to the site that runs them. Relative addresses in them are resolved against the page that includes the script.
- **Scope.** An address in code is checked like every discovery. What is out of scope is recorded and never requested.
- **Probing (`--probe`) sends one GET request per endpoint.** It leaves out endpoints that code uses with other methods, static files, links with a credential, and names that suggest a change, such as `logout` or `deleteUser`.
- **Addresses without a known start.** For `{API_URL}/users`, probing uses the value that another script of the same site gives the name, or else the site itself. ORCA also requests a random name in the same folder, once. The endpoint becomes a result only if its answer differs from the answer to that name and is not 404 or 410. What does not exist is thus never listed.

### Report

| Term | Meaning |
|---|---|
| Group | A kind of endpoint: Authentication, Admin, Management, API, User accounts, Payments and orders, Files and transfers, Sensitive files, JavaScript, Static files, Other. An endpoint can be in several |
| Rule | One pattern, with the text it applies to (path, query, content or status), a priority, the reason and a way to check it |
| Lead | One thing to check by hand: a URL, or a folder or host for rules about whole areas. URLs that differ only in numbers give one lead |
| Priority | What to look at first: high, medium or low. It is not a severity |
| Internal detail | A value that a page or script gives away about the systems behind the website: internal hosts, private addresses, test hosts, internal paths, file paths of the server and cloud resources |

Decisions:

- **No unsupported claims.** Every report says that leads are untested. ORCA never opens a lead again, changes a parameter or uses a credential.
- **Useful patterns, few false ones.** 63 rules and 11 groups that a researcher would check, not every possible name. Credentials count only when their format is known, or when a random value is assigned to a telling name. In 41,000 files of public JavaScript packages, no rule about the credentials of a service matched. The words of the registered domain are ignored, so `payments.example` does not make every URL a payment.
- **Repeatable.** Patterns use only syntax that Go and `grep -E` read the same way. The report prints the `grep` command of every rule, and a test compares both.
- **Seen, not assumed.** Leads show the status codes of real responses. Pages that answered only with 404 or 410 drop to low priority, unless the match is a credential. A coverage section lists what was not requested, not readable or not crawled.
- **Content without extra requests.** The proxy already terminates TLS for the scope check, so ORCA can search what the crawlers receive. One pass finds the fixed texts of all rules, and a pattern runs only near its own, in parts of a few KiB. This keeps the search at tens of megabytes per second and core, also for pages that are made to slow it down. gzip and deflate are decoded; Brotli and Zstandard are counted as unreadable.
- **Internal details are recorded, never requested.** The values of these rules are also listed together, once each, with the page and line. They do not become discoveries, so no crawl can start from them. Test hosts count only when they share the registered domain of the page. Names that end like internal hosts are common in scripts (`e.private`, `this.state.local`), so a name without a scheme needs more evidence, such as a port, a setting name or a string of its own.
- **Nothing to steal.** Credentials are shortened before they are stored, and URLs are redacted like all exports. The report also hides personal data in parameters. Of the content itself, only the title and a hash are kept. The rules about personal data and comments store the name of the field or the word that matched, never the value. Text from websites is escaped for each format, including spreadsheet formulas. The HTML page has a content security policy that allows no requests and only its own script.
- **Same rules as other output.** Deterministic, atomic, and in bounded memory: endpoints are streamed, and a rule keeps at most 2,000 leads.
- **One file, no libraries.** The graphs are SVG and HTML from Go's template engine. A chart library or a separate report service would have added a dependency without a need.

## 14. Scores

A score says where to look first. It is the sum of factors, between 0 and 100, and every output that shows a score also shows its factors.

| Factors | Points |
|---|---|
| The most important lead: high, medium, low; each further one, up to three | 40, 22, 8; 4 |
| The two best groups, from admin to files | 14 to 6 |
| Takes parameters; code sends POST, PUT, PATCH or DELETE requests to it | 5; 6 |
| Answered with a page; answered with 401 or 403 | 8; 6 |
| Only code names it; only archives and other outside sources know it, and it still answers | 8; 10 |
| No earlier run of the program saw it | 10 |
| Static file; same answer as many other endpoints of the host; 404 or 410 only | -20; -25; -40 |

- The weights are judgment, not measurement. The section `scoring` of the configuration replaces any of them and adds rules of your own.
- Scores are computed when they are needed, from facts in the store. The same run and configuration always give the same scores.
- Some factors are also tags, such as `only-in-code` or `new`, which `--tag` filters by.

## 15. History

**Comparison.** `orca results diff` reads both runs in the same order and merges them, so memory grows with the number of changes and not with the size of the runs. It reports new and missing hosts, new endpoints, endpoints whose status or leads changed, scripts with other content, new routes, and endpoints that were not found again. Notes say why two runs may not be comparable: other settings, another scope, or tasks that failed. Without `--from`, it takes the latest earlier run with the same targets and settings, if there is one. "Not found again" is deliberately not called "removed", because a crawl never sees everything.

**Monitoring.** `orca monitor` creates a run with the targets and settings of the latest one, under the scope that applies now, and then compares. It is a loop in the foreground or a single round (`--once`), so the operating system's own scheduler can start it; ORCA installs no service. An unfinished run is continued first.

**Messages** go to one webhook and hold the changes with a minimum score, with secrets removed. The address must use HTTPS, except on the same machine, is never printed, and redirects are not followed. Nothing is sent when nothing changed.

## 16. Security model

| Threat | Control |
|---|---|
| Hostile page steers a crawler out of scope or to internal addresses | Scope proxy and address guard |
| Crawler presses a button and changes data on the target | Only GET, HEAD and OPTIONS pass, unless the program's configuration allows more |
| Command injection through a target | No shell; validated targets; targets passed as flag values |
| Path traversal through a hostname | Validated host alphabet and safe directory names |
| Terminal or log injection through tool output | URLs with control characters are rejected |
| Memory exhaustion through tool output | Line cap, bounded batches, stderr ring buffer |
| Secrets in exports or logs | Redaction; database and exports readable only by the owner |
| Hostile text in the security report | Escaping per format; content security policy; evidence is cut short and holds only printable characters |
| Script or page made to slow ORCA down | One pass over the content; bounds for size, groups and matches; tests with hostile input |
| Mentions, links or commands in a chat message through text from a website | Escaping for Slack; Discord messages without mentions and previews |
| Rogue worker **[P2]** | Mutual TLS, per-worker identity, server-side scope check on every result |

## 17. Testing strategy

- **Unit:** scope, normalization, parsing, naming, configuration.
- **Integration:** engine with scripted adapters covering retry, crash, resume, duplicates and worker counts; the proxy against local servers.
- **End to end:** the real Katana and GoSpider against a controlled local site that contains out-of-scope traps, and the real URLFinder against a canned archive response. A second site is a single-page app that answers every address; the test probes its API, changes it and expects one alert.
- **Order and sharing:** a run read by several goroutines gives the same results in the same order; crawlers that share pages find the same as crawlers that do not; the limits hold for both.
- **External sources:** each of them against a sample answer made from its documentation, with the requests that it has to send; the common client against servers that fail, redirect, stall, limit and answer nonsense. They are not part of the automatic tests against the real services.
- **Property tests and fuzzing:** imported scope is never wider than the file; the search for fixed texts before a pattern loses no match; the code reader takes any input.
- **Fixtures:** adapter tests use output captured from the verified versions.

## 18. Roadmap and acceptance

| Phase | Delivers | Accepted when |
|---|---|---|
| 1 Standalone MVP | Sections marked [P1] | Acceptance scenarios 1, 2, 3, 5, 6, 7, 8 and 9 pass, and 4 passes for local crashes |
| 2 Distributed | Coordinator, workers, leases, authentication, PostgreSQL | Scenario 4 passes with a worker killed mid-task, with the same export as standalone |
| 3 Endpoint intelligence (built) | Classification and leads, JavaScript pipeline (section 13), explained scoring (section 14) | Every score lists its factors |
| 4 Programs and history (built) | Scope import and history, diff, monitoring (section 15) | Scenario 10 |
| 5 Hardening | Benchmarks, CI/CD, packaging, OS-level sandbox | Measured, published benchmarks |
