# 10. Solve problems

Start with these three commands. They answer most questions:

```sh
orca doctor
orca jobs status RUN_ID
orca audit --run RUN_ID
```

The first one checks the installation. The second one shows what each tool did and why it failed. The third one shows which requests ORCA refused.

## Installation

| Message or problem | What to do |
|---|---|
| `orca: command not found`, or Windows does not know `orca` | The folder with the program is not on your `PATH`. [Add it](install.md#add-a-folder-to-path) and open a new terminal |
| `no permission to replace …` after `orca -update` | The program is in a folder of the system. Use `sudo orca -update`, or a terminal that you open as administrator on Windows |
| `this ORCA was built from commit …, which main does not contain` | You built it from code that is not on GitHub, and an update would drop those changes. Update your copy of the code with Git and build it again |
| `GitHub has answered too many requests from your address` | GitHub allows 60 questions per hour and address. Try again later |
| `katana was not found; install it…` | Install the crawler, add `go/bin` to your `PATH`, name its location in the [configuration](configuration.md#tools), or leave it out with `--tools` |
| `katana at … lacks options that ORCA needs` | Install the version from [chapter 1](install.md#2-install-the-crawlers) |
| Katana does not compile | It needs a C compiler and Go 1.27.4 or later. Or take a ready-made binary from the [Katana project](https://github.com/projectdiscovery/katana/releases) |
| An antivirus program blocks a crawler | Do not simply allow it. Check with the authors or your antivirus vendor. Until then, scan with the others, for example `--tools gospider,urlfinder` |
| An older ORCA cannot open the database | A newer version has updated it. Use the newer version, or another database with `--data-dir` |

## Scope and targets

| Message | Meaning and solution |
|---|---|
| `no include rule matches` | Nothing in the scope covers this address. `example.com` does not cover subdomains, and `*.example.com` does not cover `example.com` |
| `Program … does not include … of your targets` | If you are authorized to test them, run the command again with `--add-to-scope` |
| `no target is in scope` | All targets were refused. The lines above say why |
| `only specific paths of this host are in scope; use a full URL` | The scope has a rule with a path. Give a URL as the target, such as `https://example.com/app/` |
| `has a port but no scheme; did you mean https://…` | Write the complete URL with `http://` or `https://` |
| `wildcards are scope rules, not targets` | Use `example.com` as the target and add `*.example.com` to the scope |
| `refusing a wildcard over …` | Anyone can register a domain there, so nobody can authorize it. Name the domains |
| `program … already exists, so --include-subdomains also needs --add-to-scope` | Add `--add-to-scope` if you want to extend the scope of this program |
| `none of the selected tools can process this target` | GoSpider cannot crawl hosts such as `localhost`. Use `--tools katana` |

## During a scan

| Message or problem | Meaning and solution |
|---|---|
| `the target did not answer` | Open the address in a browser. If it works there, look at `orca audit --run RUN_ID`. With `reserved_address`, the host has a private address: [add its range to the scope](scope.md#internal-systems) |
| `connection refused` on ports 443 and 80 | The website uses another port. Give the complete URL, such as `http://example.com:8080/` |
| `private or reserved address without a CIDR rule` | The name leads to an internal address. [Add its range](scope.md#internal-systems) if you may test it |
| `the name does not resolve` | The host does not exist, or your DNS does not know it |
| `no source answered` | None of the [external sources](data-sources.md) could be reached, or all refused. `orca jobs status RUN_ID` has the reasons. Check your connection and keys with `orca sources check` |
| `… of … sources failed: …` | A warning. The others answered. `orca jobs status RUN_ID` says why, for example a wrong key or a quota that is used up |
| `the source … needs …` | You named a source whose key is not set. [Add it](data-sources.md#add-your-keys), or leave the source out |
| `none of these sources can be asked without a key` | The same for a whole category |
| `no archive answered` | URLFinder could not reach the web archives. Check your connection, wait, and use `orca jobs resume RUN_ID` |
| `time limit reached` | The results so far are there. Allow more time with `--timeout 60m`, or start deeper in the site |
| `request budget reached` | The host has received the number of requests that the profile allows. Use another profile, or change `max_requests_per_host` |
| The site answers with 403 or 429 to everything | It may block the scan. Stop, wait, and continue later with a lower `--rate`. Ask the program if you are not sure |
| `Run …: partially completed` | Some tasks failed. `orca jobs status RUN_ID` names them, and `orca jobs resume RUN_ID` tries them again |
| `…; if that process crashed, try again in 30 seconds` | Another ORCA works on this run, or it ended a moment ago |
| `environment variable … is not set` | The configuration uses `${NAME}`. Set this variable in the terminal, then resume the run |

## Results

| Problem | Solution |
|---|---|
| Few URLs on a modern web app | Add `--probe`. If that is not enough, try `--headless` |
| Few URLs with `--headless`, and `Not sent` in the summary | The app loads its content with POST. See [Requests that change something](scanning.md#requests-that-change-something) |
| Pages behind the login are missing | [Send a session cookie](scanning.md#headers-and-logins) |
| Strange addresses such as `/a.number/t.do` | Crawlers guess addresses from the text of scripts. Look at `orca results top`, or use `--status 200` |
| Values are `REDACTED` | ORCA hides secrets. `--include-secrets` shows them |
| `results directory already exists; use --force to replace it` | Choose another `--output-dir`, or add `--force` |
| `unexpected argument "json"; separate formats with commas` | Write `--format txt,json`, without a space |
| `the run has several hosts; choose one with --host` | An OpenAPI file describes one host. Add `--host` |
| `No endpoint of … matches` | The filters leave nothing. Remove one, or check with `orca jobs list` that you are looking at the right run |

## Configuration and monitoring

| Message or problem | Solution |
|---|---|
| `field … not found in type` | A setting is misspelled or in the wrong place. Compare with the [reference](configuration.md) |
| `cannot unmarshal` or `did not find expected` | The file is not valid YAML. Use spaces, not tabs, and check the indentation |
| `program … has no run to repeat` | Do one `orca recon` for this program first |
| No message arrives | `orca --config orca.yaml monitor --test-notification` shows whether the webhook works. Remember that ORCA sends nothing if nothing changed |
| It works in the terminal, but not on a schedule | Use complete paths, name the crawlers in the configuration, and set the environment variables for the schedule too. See [chapter 7](monitoring.md#run-it-on-a-schedule) |

## Questions

**Does ORCA attack the target?** No. It opens pages, like a browser that follows links. It does not send exploits, guess passwords or submit forms, and it [refuses requests that could change something](scanning.md#requests-that-change-something), such as POST, unless you allow them.

**Can a scan do harm?** Opening an address can trigger something, above all when you are logged in, and many requests can slow down a weak server. Exclude dangerous addresses and use a low rate.

**Can I scan without contact to the target?** Yes, with `--tools urlfinder,osint`. ORCA then asks only web archives and other [external sources](data-sources.md).

**Is a high score a vulnerability?** No. It says where to look first.

**Where is my data?** In `.local/share/orca/orca.db` in your home directory, and in the folder `results`. ORCA sends nothing to anyone except requests to your targets, questions about your target domains to web archives and the [external sources](data-sources.md#what-the-sources-learn), and messages to the webhook that you configure.

**Can several computers share the work?** Not yet. This is planned; see the [roadmap](../../README.md#roadmap).

## Report a bug

Open an [issue](https://github.com/8GROPHY/orca/issues) with the output of `orca version` and `orca doctor`, the command, and the complete message. Leave out the names of your targets, cookies and tokens. Report security problems in ORCA itself as [SECURITY.md](../../SECURITY.md) describes.

---

[Command reference](commands.md) · [Manual](README.md) · Next: [External data sources](data-sources.md)
