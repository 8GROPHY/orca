# ORCA user manual

This manual shows how to install ORCA, scan a target that you are allowed to test, and work with the results. It describes version 0.2.0.

> [!IMPORTANT]
> **Only scan systems that you are authorized to test.** Read the rules of the program first. ORCA keeps its crawlers inside the scope that you give it, but only you can know whether that scope is right.

## Chapters

| Chapter | What you learn |
|---|---|
| [1. Install ORCA](install.md) | Get ORCA and the crawlers running on Linux, macOS or Windows |
| [2. Your first scan](first-scan.md) | A complete exercise in 15 minutes, on a practice site on your own computer |
| [3. Programs and scope](scope.md) | Say what ORCA may touch, and check it before you start |
| [4. Run scans](scanning.md) | Targets, profiles, limits, login headers, and how to stop and continue a run |
| [5. Work with the results](results.md) | The result files, scores, filters, and lists for other tools |
| [6. The security report](report.md) | Create the report and work through its leads |
| [7. Watch for changes](monitoring.md) | Compare runs, repeat them on a schedule, and get messages |
| [8. Configuration reference](configuration.md) | Every setting of the configuration file |
| [9. Command reference](commands.md) | Every command and option |
| [10. Solve problems](troubleshooting.md) | What the messages mean and what to do |
| [11. External data sources](data-sources.md) | Ask archives, certificate logs, passive DNS, scanners and search engines, and set up their keys |

New to ORCA? Read chapters 1 to 3 in order. The others work on their own.

## How ORCA works

1. You create a **program** and give it a **scope**: the hosts and paths that you may test.
2. `orca recon` starts a **run**. It sends the crawlers [Katana](https://github.com/projectdiscovery/katana) and [GoSpider](https://github.com/jaeles-project/gospider) through ORCA's own proxy, which refuses everything outside the scope. [URLFinder](https://github.com/projectdiscovery/urlfinder) asks web archives and never contacts the target. Nor does `osint`, the part of ORCA that asks up to 62 other [data sources](data-sources.md).
3. ORCA reads the pages and scripts that the crawlers open, and finds more **endpoints** in them.
4. Everything goes into one database, with one record per URL. ORCA writes the result files from it.
5. You ask for what you need: the best endpoints, a filtered list, a report, or the changes since last time.

ORCA finds and sorts. It does not attack anything, and nothing that it prints is a confirmed vulnerability.

## Words used in this manual

| Word | Meaning |
|---|---|
| Program | A name for one job, such as a bug bounty program, with its scope and its runs |
| Scope | The rules that say which hosts and paths may be requested |
| Target | A host or URL where a run starts |
| Run | One scan. Its ID looks like `run-20261231-211216` and contains the start time in UTC |
| Endpoint | An address without its query, so `/search?q=a` and `/search?q=b` are one endpoint |
| Route | An endpoint that code, a form or an API description names. ORCA has read it, not opened it |
| Lead | A match that deserves a check by hand |
| Score | A number from 0 to 100 that says where to look first |

## Find a task

| I want to… | Command | Read more |
|---|---|---|
| Check my installation | `orca doctor` | [Install](install.md#3-check-the-installation) |
| Update ORCA | `orca -update` | [Install](install.md#update-orca) |
| Scan one site | `orca recon --target example.com --tree` | [Run scans](scanning.md#choose-the-targets) |
| Scan a list of subdomains | `orca recon --input subdomains.txt --tree` | [Run scans](scanning.md#a-list-of-subdomains) |
| Load the scope of a program | `orca scope import --program acme scope.csv` | [Scope](scope.md#import-a-scope-file) |
| Ask whether a URL is in scope | `orca scope check --program acme https://api.example.com/v1` | [Scope](scope.md#check-the-scope) |
| Use my API keys | `orca sources template > .env` | [Data sources](data-sources.md#add-your-keys) |
| List all known subdomains | `orca results assets --names` | [Data sources](data-sources.md#use-the-results) |
| Scan more gently | `orca recon --program acme --input targets.txt --profile quick --rate 2` | [Limits](scanning.md#limits) |
| See where to start | `orca results top` | [Results](results.md#where-to-look-first) |
| See the API of a web app | `orca results routes` | [Results](results.md#endpoints-in-code) |
| Get a report | `orca results export --report --output-dir reports` | [Report](report.md) |
| Continue a stopped run | `orca jobs resume RUN_ID` | [Run scans](scanning.md#stop-and-continue) |
| See what is new since last time | `orca results diff` | [Watch](monitoring.md#compare-two-runs) |
| Scan every day and get a message | `orca monitor --program acme --every 24h` | [Watch](monitoring.md#repeat-a-run) |

The commands in this manual are written so that they work in Linux and macOS shells, in PowerShell and in the Windows command prompt. `example.com`, `acme` and `RUN_ID` stand for your own target, program and run.

---

Next: [Install ORCA](install.md)
