# 3. Programs and scope

A program holds a scope and all runs that belong to it. The scope decides which requests ORCA sends. Nothing is in scope until you add it.

## Create a program

```sh
orca program create acme
orca program list
```

A name has 1 to 64 lowercase letters, digits, `.`, `_` and `-`.

You can also skip this step. `orca recon --target example.com` without `--program` creates a program with the name of the target, whose scope is exactly that target. This is handy for a single site. For a real bug bounty program, write the scope down first, so that its exclusions are respected too.

## Import a scope file

Many platforms offer the scope of a program as a file. Look at what would change, then import it:

```sh
orca scope import --program acme --dry-run scope.csv
orca scope import --program acme scope.csv
```

```
Read 3 rules from a HackerOne CSV.
  + include example.com
  + include *.example.com
  + exclude admin.example.com
  skipped com.example.app: not a website: GOOGLE_PLAY_APP_ID
Note: The program has instructions for 1 of these assets. Read them on HackerOne: they can forbid more than the rules show.
Program acme is at scope revision 1 with 3 rules.
```

ORCA recognizes three kinds of files:

| File | Where it comes from |
|---|---|
| HackerOne CSV | The download on a program's scope page |
| Burp Suite JSON | A project configuration, which several platforms offer |
| Text | One rule per line; see [Rules in a text file](#rules-in-a-text-file) |

- The program is created if it does not exist.
- New rules are added to the scope. With `--replace`, the scope becomes exactly what the file says.
- `--bounty-only` leaves out assets that pay no bounty. This works with files from HackerOne.
- ORCA lists what it skips, such as mobile apps.
- If ORCA cannot express an exclusion with its rules, it stops and imports nothing.

> [!WARNING]
> Compare the result with the program's page. A file can be out of date, and rules in plain text, such as "do not test the checkout", are not in it.

## Add rules by hand

```sh
orca scope add --program acme --include example.com --include "*.example.com"
orca scope add --program acme --exclude admin.example.com --exclude "https://example.com/logout"
```

Put rules with a `*` in quotes, or the shell may replace them.

| Rule | Matches |
|---|---|
| `example.com` | That host only, on any port |
| `example.com:8443` | That host on that port |
| `*.example.com` | All subdomains at any depth, but **not** `example.com` itself |
| `https://example.com/app` | That scheme, host and port, and the path `/app` with everything below it |
| `https://example.com/app*` | The same, and every path that starts with `/app`, such as `/apple`. Only for exclusions |
| `192.0.2.0/24` | The addresses in the range. This also permits private addresses |

Three things to remember:

- **Exclusions always win,** no matter in which order you add the rules.
- **`example.com` and `*.example.com` are two rules.** Add both if both are in scope.
- **ORCA refuses wildcards that nobody can authorize,** such as `*.com` or `*.co.uk`.

### Rules in a text file

A line that starts with `!` is an exclusion, and one that starts with `#` is a comment:

```
# staging is off limits
example.net
*.example.net
!staging.example.net
```

```sh
orca scope add --program acme --file rules.txt
```

## Check the scope

Test it before the first run, also with addresses that must be refused:

```sh
orca scope list --program acme
orca scope check --program acme https://api.example.com/v1
orca scope check --program acme https://admin.example.com/
```

```
in scope: included by rule *.example.com
OUT OF SCOPE: excluded by rule admin.example.com
```

In a script, use the exit code: 0 means in scope, 4 means out of scope.

## Change the scope later

```sh
orca scope remove --program acme admin.example.com
orca scope history --program acme
```

Every change creates a new revision, and `history` shows them all with their dates. A new rule applies to the next run. A run that you resume has to satisfy the scope from its start and the current one, so a new exclusion counts at once.

If `orca recon` says that some of your targets are not included, and you are authorized to test them, add them with the same command:

```sh
orca recon --program acme --input targets.txt --add-to-scope
```

Exclusions still win over `--add-to-scope`.

## Internal systems

ORCA refuses private, local and reserved addresses, even if the name is in scope. To test an internal application, add its address range:

```sh
orca program create intranet
orca scope add --program intranet --include app.corp.example --include 10.20.0.0/16
orca recon --program intranet --target https://app.corp.example/ --tools katana,gospider
```

Leave URLFinder out, as in this example. Otherwise it asks public archives about your internal name. The [external sources](data-sources.md) are left out too; ORCA would not ask them about a name that cannot exist on the internet, but `app.corp.example.com` looks like a public one.

## How ORCA enforces the scope

Katana and GoSpider reach the network only through a proxy that ORCA starts for them. The proxy checks every request, and also every redirect, before it leaves your computer. `orca audit` shows how many requests were refused and why:

| Reason | Meaning |
|---|---|
| `out_of_scope` | No rule includes the address, or a rule excludes it |
| `reserved_address` | The host leads to a private or reserved address that no rule names |
| `host_budget` | The host has received as many requests as the run allows |
| `write_method` | The request could [change something](scanning.md#requests-that-change-something), such as POST. The address is in the results |
| `loop` | The path repeats itself, as in `/a/b/a/b/a/b/a/b` |
| `websocket` | The crawler tried to open a WebSocket, which ORCA does not support |
| `malformed` | The address is not a valid web address |

Two limits you should know: the operating system does not lock the crawlers in, so a crawler that ignored its settings could connect directly. And URLFinder does not use this proxy, because it never contacts the target. It tells the archives which host you are interested in, and so does `osint` with the [external sources](data-sources.md#what-the-sources-learn). ORCA checks the results of both against the scope.

---

[Your first scan](first-scan.md) · [Manual](README.md) · Next: [Run scans](scanning.md)
