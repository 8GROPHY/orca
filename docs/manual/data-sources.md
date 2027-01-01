# 11. External data sources

Web archives, certificate logs, passive DNS, threat intelligence, search engines and internet scanners have looked at your target before you. The tool `osint` asks them what they know: URLs, hostnames, addresses and open ports. It is a part of ORCA, so there is nothing to install, and all built-in profiles use it.

The README has the [list of all sources](../../README.md#all-sources) with their names and keys. 15 of the 62 work without a key.

## Use them

```sh
orca recon --target example.com --include-subdomains --tree
```

ORCA asks all sources that are ready, beside the crawlers. To ask only the sources, without any contact to the target:

```sh
orca recon --target example.com --include-subdomains --tools osint
```

`--include-subdomains` matters here. Most sources know subdomains, and ORCA only uses what is in scope. Without a rule such as `*.example.com`, you get what the sources know about `example.com` itself.

What happens with an answer:

| The source knows | ORCA |
|---|---|
| A URL in scope | Adds it to the run, like a URL from a crawler. Several sources that know it make one record |
| A host in scope | Lists it in `subdomains.txt` and `assets`. If its name has an address, it can become a target, up to the number of new hosts that the [profile](scanning.md#choose-a-profile) allows |
| An address or a port | Lists it in `assets`. ORCA does not connect to it |
| A host that is not in scope | Lists its name in `assets`, marked as out of scope, and never requests it |
| Anything about another domain | Ignores it |

If the targets of a run have a common parent domain, such as `www.example.com` and `shop.example.com`, ORCA asks once about `example.com`. This saves your quota.

## Add your keys

Get a key on the website of the source. Many have a free plan. Then:

```sh
orca sources template > .env
```

This writes a file with every variable, sorted by category and source, with the address where you get each key. It is the same as [`.env.example`](../../.env.example). Fill in what you have and leave the rest empty:

```
VIRUSTOTAL_API_KEY=your-key
SHODAN_API_KEY=your-key
```

ORCA looks for each key in these places and takes the first one that it finds:

1. an environment variable
2. the file `.env` in the folder where you run ORCA
3. the file `keys.env` in your configuration folder. `orca sources list` shows where: `~/.config/orca/` on Linux, `Library/Application Support/orca/` in your home directory on macOS, `%AppData%\orca\` on Windows

If you set `ORCA_KEYS_FILE`, or `sources.keys_file` in the [configuration](configuration.md#sources), ORCA reads only that file instead of 2 and 3.

> [!CAUTION]
> Treat the file like a password. Do not commit it, and let only your user read it: `chmod 600 .env`. ORCA warns you if others can. It sends a key only to the service it belongs to, and never writes one into its output, its results or its database.

## Check the sources

```sh
orca sources list
orca sources list --ready
orca sources list --missing
```

`list` shows every source with its category, whether it is ready, and the names of its keys. It never shows a key.

```sh
orca sources check
orca sources check virustotal certificates --domain example.org
```

`check` asks the sources about a domain, by default `iana.org`, which belongs to the organization behind `example.com`, and shows what came back. Do this after you add a key. It counts against your quota like any other request.

| Result | Meaning |
|---|---|
| `answered` | The source knows something |
| `nothing` | It answered, but knows nothing about the domain |
| `partial` | It gave something and then stopped, for example because the quota is used up |
| `failed` | It gave nothing. The note says why |
| `left out` | It failed several times in this run, so ORCA stopped asking it |

After a run, `orca jobs status RUN_ID` shows the same table with the numbers of the run. `ONLY HERE` counts what no other source knew. This helps you decide which keys are worth their price.

## Choose the sources

`--sources` and `--exclude-sources` take names and categories, separated by commas:

```sh
orca recon --program acme --input targets.txt --sources archives,certificates,virustotal
orca recon --program acme --input targets.txt --exclude-sources search,hudsonrock
```

| Category | Sources | Mostly gives |
|---|---|---|
| `archives` | URL archives and web scanners | URLs |
| `threat-intelligence` | Threat intelligence | URLs and hosts |
| `search` | Search engines and code search | URLs |
| `certificates` | Certificate transparency | Hosts |
| `dns` | Passive DNS and subdomains | Hosts and addresses |
| `scanners` | Internet scanners and asset discovery | Hosts, addresses, ports and services |

A source that you name must have its key, or the run does not start. To choose for every run, set `sources` in a [profile](configuration.md#profiles), or turn sources off with `sources.disabled` in the [configuration](configuration.md#sources). `orca jobs resume` and `orca monitor` ask the same sources as the first run.

The Wayback Machine and Common Crawl are also asked by URLFinder. When URLFinder is part of the run, `osint` leaves them to it, unless you name them.

## Use the results

```sh
orca results assets
orca results assets --source shodan
orca results assets --names > subdomains.txt
orca results urls --tool osint
orca results top --tag archive-only
```

`assets` prints hosts with their addresses, ports and what the sources say about the service. `--names` prints every host in scope that the run knows of, also from the crawlers. Both are in the [result files](results.md#result-files) too.

ORCA did not check this information. A host may be gone, an address may belong to somebody else today, and a port may be closed.

## Limits and failures

- **Rate limits.** Each source has its own pace. If one answers that there were too many requests, ORCA waits as long as the source asks for, up to a minute, and tries again.
- **Failures.** A source that is down, slow or refuses your key does not stop the others or the run. If a run gets no answer from any source, the task fails, and `orca jobs resume RUN_ID` tries again.
- **Quota.** One run sends each source one question per domain, and up to a few dozen requests for long answers. Some paid services charge per page; the notes in the [list](../../README.md#all-sources) say where ORCA stops. `orca monitor` asks again in every round: with `--every 24h`, that is once a day.
- **Size.** ORCA takes at most 100,000 findings from a source and asks it for at most 10 minutes per domain. You can [change both](configuration.md#sources).

## What the sources learn

They see your address and the domain that you ask about, and with a key they know your account. ORCA sends them nothing else about you or the program: no headers, no results, and no URLs that it found. It does not ask about internal names such as `db.corp.internal`, or about IP addresses. It only searches, and never submits the target to a scanner.

If a program does not allow third-party services, leave out both tools that use them:

```sh
orca recon --program acme --input targets.txt --tools katana,gospider
```

Some sources know credentials that were stolen from users. ORCA takes only the address of the login page from them, and hides credentials in URLs as in all [results](results.md).

## Add your own source

Any service that answers a GET request can be added in the configuration:

```yaml
sources:
  custom:
    - name: our-inventory
      url: https://inventory.example.net/api/search?q={domain}
      headers:
        Authorization: Bearer ${INVENTORY_TOKEN}
      every: 2s
```

`{domain}` is replaced by the domain, and `${NAME}` by a key with this name from the places [above](#add-your-keys). The address has to start with `https://`. ORCA takes every URL and hostname of the domain from the answer, whatever its format is. `every` is the shortest time between two requests.

Test it, then use it like the others:

```sh
orca --config orca.yaml sources check our-inventory --domain example.com
```

To build a source into ORCA, for example one that needs several requests, see [CONTRIBUTING.md](../../CONTRIBUTING.md#add-a-data-source).

---

[Solve problems](troubleshooting.md) · [Manual](README.md)
