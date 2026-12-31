# Changelog

This project follows [Semantic Versioning](https://semver.org).

## 0.1.0

First release: standalone mode.

- Runs Katana, GoSpider and URLFinder and enforces the program's scope on every crawler request.
- Crawls a list of subdomains from a file or standard input, limits the scope to exactly that list, and reports the outcome for each one.
- Stores every URL once, with the tools and pages that led to it.
- Exports flat or tree-shaped results as TXT, JSONL, JSON and CSV.
- Resumes runs after an interruption or a crash.
- Opens in-scope links found on other hosts, up to a limit per run.
- Reports web archives that fail, instead of showing an empty result.
