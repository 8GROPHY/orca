# Changelog

This project follows [Semantic Versioning](https://semver.org).

## Unreleased

- `--report` and `--report-format` write a security analysis report of a run as HTML with graphs, Markdown, JSON or CSV. It sorts endpoints into groups, and lists leads to check by hand with their priority and the matching `grep` command. With a report, ORCA also looks for leaks in the responses that the crawlers receive, without extra requests.
- The report has 63 patterns. They recognize the credentials of 60 services by name, and find connection strings, password hashes, debug output, server code, open storage lists, exports with personal data, and more.
- The report lists internal details that pages and scripts give away: internal hosts, private addresses, test hosts, internal paths, file paths of the server and cloud resources. They are recorded only, never requested.
- The database gets a new schema version when this version opens it. Older versions of ORCA cannot open it afterwards.

## 0.1.0

First release: standalone mode.

- Runs Katana, GoSpider and URLFinder and enforces the program's scope on every crawler request.
- Crawls a list of subdomains from a file or standard input, limits the scope to exactly that list, and reports the outcome for each one.
- Stores every URL once, with the tools and pages that led to it.
- Writes flat or tree-shaped results as TXT, JSON, JSON Lines or CSV. `--format` chooses which; only TXT is written when nothing is chosen.
- Resumes runs after an interruption or a crash.
- Opens in-scope links found on other hosts, up to a limit per run.
- Reports web archives that fail, instead of showing an empty result.
