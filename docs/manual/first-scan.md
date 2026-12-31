# 2. Your first scan

This exercise takes about 15 minutes. You scan [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a web shop with security holes that was made for practice. It runs on your own computer, so you need nobody's permission and can do no harm.

You need ORCA, Katana, and [Docker](https://docs.docker.com/get-started/get-docker/).

## 1. Start the practice site

In a terminal of its own:

```sh
docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Wait until it says `Server listening on port 3000`, then open <http://localhost:3000> in a browser. Leave the terminal open. Ctrl+C in it stops the site.

## 2. Create a program and its scope

In a second terminal:

```sh
orca program create practice
orca scope add --program practice --include localhost:3000 --include 127.0.0.1/32
```

The first rule allows the site, on that port only. The second one allows the address of your own computer. ORCA refuses private and reserved addresses unless a rule names them, so internal systems never get crawled by accident. For a public website, you do not need such a rule.

Check it:

```sh
orca scope check --program practice http://localhost:3000/rest
orca scope check --program practice http://localhost:8080/
```

```
in scope: included by rule localhost:3000
OUT OF SCOPE: no include rule matches
```

## 3. Scan

```sh
orca recon --program practice --target http://localhost:3000/ --tools katana --tree --report
```

After some seconds, ORCA prints a summary like this. Your numbers will differ a little.

```
Started run-20261231-211216 for program practice (profile standard, scope revision 1)
  completed katana    http://localhost:3000/  227 findings, 80 requests

Run run-20261231-211216: completed
  Target hosts  1 crawled
  Unique URLs   124 (123 endpoints on 1 hosts)
    input       1
    katana      87
    orca        37
  Multi-tool    0 URLs found by more than one tool
  In code       151 endpoints named by scripts, forms and API descriptions
  Requests      80 sent, 0 blocked
  Out of scope  118 URLs recorded, not crawled
  Results       results/practice/run-20261231-211216
  Format        txt
  Report        results/practice/run-20261231-211216/report.html
  Leads         4 high, 12 medium and 3 low priority, to check by hand
  Internal      1 internal hosts, addresses, paths and other details
Where to look first: orca results top --run run-20261231-211216
```

| Line | Meaning |
|---|---|
| Unique URLs | What the run found, and which tool found it. `orca` stands for addresses that ORCA read from scripts itself |
| In code | Endpoints that scripts name. Many of them are not linked from any page |
| Requests | How many requests the target received, and how many ORCA refused to send. With several crawlers, `Saved` counts the pages that ORCA did not have to request again |
| Out of scope | Links to other sites. ORCA wrote them down and did not open them |
| Leads | Things that deserve a check by hand |

## 4. See where to look first

```sh
orca results top --limit 2
```

```
 60  http://localhost:3000/ftp/coupons_2013.md.bak
     "Error: Only .md and .pdf files are allowed!"
     +40 Backup or database dump
     +10 belongs to the group Payments and orders
     +6 answered with 403, so it exists
     +4 Technical error message
 52  http://localhost:3000/rest/admin/application-configuration
     +22 Administration interface
     …
```

The first line has the score and the address. Below it are the reasons. Here, ORCA found a folder with a backup file that the site refuses to hand out, and an administration address that only a script names.

Open both in your browser. The backup answers with an error. The configuration opens without a login: this is a real finding, and you made it by hand, from a lead.

## 5. Look at the rest

Print the site as a tree, then only what refused to answer, then the requests that change something:

```sh
orca results tree
orca results urls --status 401,403
orca results routes --match "^(POST|PUT|DELETE)"
```

Then open `report.html` in the folder that the summary named. It has the same leads with explanations and graphs.

## 6. Go one step further

Scripts named many endpoints that nobody opened. With `--probe`, ORCA sends one harmless GET request to each of them:

```sh
orca recon --program practice --target http://localhost:3000/ --tools katana --tree --report --probe
orca results diff
```

The second command compares both runs and shows what the probing added, such as `/rest/admin/application-version` and `/rest/order-history`.

## What to do on a real program

1. Read the program's rules. Look for limits on automated scanning, required headers, and excluded areas.
2. [Import or write down the scope](scope.md), with every exclusion.
3. Test a few addresses with `orca scope check`, also some that must be refused.
4. Start with `--profile quick` and a low `--rate`. Go deeper when you know how the target reacts.
5. Begin with `orca results top`. Check each lead by hand before you report it.

---

[Install ORCA](install.md) · [Manual](README.md) · Next: [Programs and scope](scope.md)
