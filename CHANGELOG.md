# Changelog

This project follows [Semantic Versioning](https://semver.org).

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
