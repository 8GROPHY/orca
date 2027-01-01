# 7. Watch for changes

New endpoints are often the least tested ones. ORCA can compare runs, repeat them on a schedule, and tell you what changed.

## Compare two runs

```sh
orca results diff
```

This compares the latest finished run with the one before it. If there is one with the same targets and settings, ORCA prefers that.

```
Program practice: run-20261231-211236 compared with run-20261231-211216
45 new endpoints, 2 changed endpoints, 4 new leads on known endpoints.
Note: The runs used different settings, such as the profile, the tools or the depth.

New endpoints, the most promising first
  (the first 20 of 45)
   70  http://localhost:3000/rest/admin/application-version  (Administration interface; belongs to the group Admin)
   62  http://localhost:3000/rest/order-history  (Technical error message; belongs to the group Payments and orders)
   …

Changed endpoints
   68  http://localhost:3000/rest/admin/application-configuration  (new lead: Internal host in a response, Private address in a response)
   …
```

Read the notes. They say when a difference may come from your settings and not from the target. "Not found again" does not mean that something is gone: crawlers do not take the same way every time.

```sh
orca results diff --program acme --min-score 30
orca results diff --from RUN_ID --to RUN_ID --limit 0
orca results diff --list new > new-endpoints.txt
```

`--limit 0` shows everything. `--list` prints only the addresses of one kind: `hosts`, `new`, `changed`, `scripts`, `code` or `missing`.

## Repeat a run

First, do a normal run. It decides the targets, the settings and the output:

```sh
orca recon --program acme --input targets.txt --tree
```

Then let ORCA repeat it:

```sh
orca monitor --program acme --every 24h
```

ORCA repeats the latest run of the program and prints what changed. It uses the scope that applies at that time. It runs until you press Ctrl+C. The time counts from the start of the latest run, so right after a scan it waits first. The shortest interval is 10 minutes. Each round also asks the [external sources](data-sources.md) again, which counts against your quota there.

To change the targets or settings later, do a new `orca recon`; from then on, ORCA repeats that one.

To watch several programs, repeat the option: `--program acme --program other`.

Each run stays in the database. `--keep 10` deletes older ones and keeps the latest ten. ORCA still remembers which URLs it has seen, so an old endpoint never counts as new again.

## Get a message

ORCA can send the changes to Slack, Discord or a service of your own.

1. Create a webhook. In Slack, this is an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/). In Discord, open the settings of the channel, then Integrations > Webhooks.
2. Add it to your [configuration file](configuration.md):

   ```yaml
   notify:
     url: ${ORCA_WEBHOOK}
     min_score: 20
   ```

   `min_score` leaves out new endpoints with a lower score.
3. Set the environment variable `ORCA_WEBHOOK` to the address. It is a secret: whoever has it can write to your channel.
4. Send a test message:

   ```sh
   orca --config orca.yaml monitor --test-notification
   ```

5. Start the monitor with the same configuration:

   ```sh
   orca --config orca.yaml monitor --program acme --every 24h
   ```

ORCA sends nothing if nothing changed. It writes if a run fails. Secrets in URLs are removed, but the messages name hosts and endpoints of the target. Use a private channel.

A service of your own gets JSON with the fields `title`, `lines` and `data`. Its address must start with `https://`, unless it is on the same computer.

## Run it on a schedule

`orca monitor --every` works as long as it runs. If it should survive a restart, let your system start one round at a time with `--once`.

Three things are different when the system starts ORCA:

- It may not find the crawlers, because your `PATH` does not apply. Name them in the [configuration](configuration.md#tools).
- It does not know the environment variables of your terminal, such as `ORCA_WEBHOOK`.
- Use complete paths for the program and the configuration.

**Linux and macOS, with cron.** Run `crontab -e` and add these lines for a round every day at 6:00:

```
ORCA_WEBHOOK=https://hooks.slack.com/services/…
0 6 * * * /usr/local/bin/orca --config /home/you/orca.yaml monitor --program acme --once --keep 30 >> /home/you/orca.log 2>&1
```

**Windows, with the Task Scheduler:**

```powershell
schtasks /Create /SC DAILY /ST 06:00 /TN "ORCA acme" /TR "C:\Tools\orca\orca.exe --config C:\Tools\orca\orca.yaml monitor --program acme --once --keep 30"
```

Set `ORCA_WEBHOOK` as an environment variable of your account, in the same window as [`PATH`](install.md#add-a-folder-to-path).

The task runs while you are signed in. Try it once with `schtasks /Run /TN "ORCA acme"`, then look at `orca jobs list`.

If the previous round was interrupted, the next one continues it first.

---

[The security report](report.md) · [Manual](README.md) · Next: [Configuration reference](configuration.md)
