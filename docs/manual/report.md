# 6. The security report

The report is a guide for your work by hand. It sorts the endpoints of a run into groups, points out what deserves a check, and says how to check it.

## Create a report

During a scan:

```sh
orca recon --program acme --input targets.txt --tree --report
```

Or later, from any run in the database:

```sh
orca results export --run RUN_ID --report --output-dir reports
```

The second command also writes the usual result files beside the report. Both print where it is.

| Format | File | Good for |
|---|---|---|
| `html` | `report.html` | Reading, with graphs and filters. One file that works offline and prints well. This is the default |
| `md` | `report.md` | Notes and tickets, with a checkbox for every lead |
| `json` | `report.json` | Scripts |
| `csv` | `report.csv` | Spreadsheets, one row per endpoint |

```sh
orca recon --program acme --input targets.txt --report-format html,md
```

## Read it

<img src="../assets/report.png" width="760" alt="Top of an ORCA security report of OWASP Juice Shop, with the number of leads by priority and bar charts of endpoints by group and leads by pattern.">

Work from the top to the bottom:

1. **Look at these first** lists the endpoints with the highest [scores](results.md#where-to-look-first).
2. **Leads** are matches with a pattern, sorted by priority. Each one has the reason, a way to check it, and the answers that ORCA saw.
3. **Internal details** are names, addresses and paths of internal systems that the website gives away.
4. **Endpoints by group** shows the login, admin, API and payment parts of the site at a glance.
5. **Endpoints named in code** lists what scripts and forms name, with methods and parameters.
6. **What this report covers** says what ORCA did not open, could not read or did not crawl. Read it before you conclude that something is not there.
7. **Patterns** has the `grep` commands to repeat the search in other files.

The [README](../../README.md#what-it-looks-for) lists what the patterns look for.

## Work through the leads

> [!IMPORTANT]
> A lead is **not** a vulnerability. ORCA has not tested it. The priority says what to look at first, and not how severe a problem is.

| Priority | Typical examples | What to do |
|---|---|---|
| High | A backup file, a private key, a token in a script, a `.git` folder | Check it today. If it is real, report it soon |
| Medium | An admin page, API documentation, an error message with details, a parameter that takes a URL | Understand what it does, then test it as the program's rules allow |
| Low | A debug switch, a number that identifies an object, an old interface | Keep it in mind while you work on the higher ones |

For each lead:

1. Open the address yourself. Does it still exist? Does it show anything that it should not?
2. Follow the check that the report suggests, within the rules of the program.
3. If you find a real problem, write down the request, the answer and what an attacker gains. Program teams want this proof, not a list of scanner results.

**If you find a credential,** do not use it unless the rules clearly permit that. ORCA itself never tries one, and shows only its first and last characters. The report names the page and the line where you find it.

## Before you share a report

ORCA replaces credentials and personal data in parameters by `REDACTED` or shortens them. It can miss some. Read the report once more before you send it to anyone.

---

[Work with the results](results.md) · [Manual](README.md) · Next: [Watch for changes](monitoring.md)
