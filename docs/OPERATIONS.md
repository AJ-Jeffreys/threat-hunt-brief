# Running Threat Hunt Brief

The operating manual: setup, schedule, secrets, every check and what to tune. For a short introduction see the [README](../README.md).

A daily threat-hunt brief. Each weekday morning it collects fresh threat intel and has Claude (Opus 5.6, through headless Claude Code on a Claude subscription) choose the **top 3 hunt hypotheses for Microsoft Defender XDR**. Each hunt comes with a **starter KQL query** plus an explanation of why that query and how its logic works. Indicators and citations are checked against the collected intel, and tables and columns against Microsoft's documented schema. A second Claude call reviews the logic, a query the checker flags gets one correction pass, each query is run against planted test rows when the local Kusto engine is installed, up to 12 IOCs are looked up on **VirusTotal**, and the result is emailed.

Nothing here connects to a Defender tenant. The queries are drafts written by a model: read them before you run them.

> **Personal, noncommercial use.** The MIT license covers this project's code. The Kusto emulator and several of the intel feeds have their own terms, which do not allow, or may charge for, commercial use. See [Terms of the services it uses](../README.md#terms-of-the-services-it-uses).

The briefs accumulate. Every hunt is filed as a `.kql` file in a searchable **hunt library**, and each Friday a **roll-up** email says what kept recurring over the last four weeks and nominates the one detection to build next, with the best starter queries merged into a draft. That nomination arrives as a **detection kit**: the query, a rule sheet in the order of Defender's custom detection wizard, and the test rows, with a one-word reply (`built`, `dropped`, `later`) to say what became of it.

```
OTX · ThreatFox · URLhaus · MalwareBazaar · CISA KEV(+EPSS) · 12 RSS feeds
        │  parallel collectors, ~2s
        ▼
  rank + filter articles → full text for the relevant ones → citable bundle (R1, O3, K2, TF4…)
        │
        ▼
  claude -p  (tools off, clean env, JSON-schema output, ~2.5 min: 3 hunts + starter KQL,
              written with every table's documented columns, types and ActionType values in the prompt)
        │
        ▼
  grounding gate + query check (Microsoft's KQL parser bound to the Learn schema, ActionType
  values against the documented list, then a run on a local Kusto engine against empty tables;
  text lint if both are missing) → logic review by a second claude -p call
  → one repair call for flagged queries
        │
        ▼
  planted-row test of every hunt: one more claude -p call per hunt (~2 min, all at once) writes an
  attack and a benign lookalike as Defender rows without seeing the query's logic; the query runs on each
        │
        ▼
  VirusTotal (≤12 IOCs, 4/min, 72h cache) → HTML email → SQLite history (dedupe, collection window)
        │
        ▼
  library/  one .kql per hunt + INDEX.md        Fridays: roll-up email + library/nominations/
                                                + kits/<week>_<name>/ (one open kit at a time)
```

## Setup

Developed and tested on Ubuntu 24.04 with Python 3.12 and Node 18. The run lock uses `fcntl`, so it needs Linux or macOS; the schedule needs systemd.

1. `pip install -r requirements.txt` (add `-r requirements-dev.txt` for the tests).
2. Install [Claude Code](https://claude.com/claude-code) and log in, or put a token from `claude setup-token` in the env file.
3. Create `~/.hunt-agent.env` (see [Secrets](#secrets)) and `chmod 600` it.
4. Optional: `npm ci --prefix kql --ignore-scripts` for Microsoft's KQL parser. Without it the query check is a text lint.
5. Optional: Docker and the Kusto emulator image, after reading its licence (`python3 tools/emulator.py` prints the pull command). Without it queries are not executed and the planted-row test is skipped.

Start with `python3 run_daily.py --dry-run`, which collects intel and calls neither Claude nor the mail server.

## Run

```bash
python3 run_daily.py --dry-run     # collect + bundle only → state/last_bundle.txt
python3 run_daily.py --no-email    # full run incl. Claude → state/last_email.html
python3 run_daily.py               # what the timer runs (skips if today's brief already went out)
python3 run_daily.py --force       # resend today
python3 run_daily.py --no-vt       # skip VirusTotal (test runs: saves quota)
python3 run_daily.py --no-planted  # skip the planted-row test of the hunts (saves three Claude calls)
python3 run_daily.py --no-review   # skip the second reader of the hunts' logic (saves a Claude call)
python3 run_rollup.py --no-email   # preview the roll-up → state/last_rollup.html, state/last_nomination.kql, state/last_kit/
python3 run_rollup.py              # what the Friday timer runs (one roll-up per ISO week)
python3 run_rollup.py --force      # send this week's roll-up again
python3 run_rollup.py --this-week  # Mon-Thu: roll up the current week so far instead of last week
python3 tools/kit.py list          # every detection kit and what became of it
python3 tools/kit.py test <kit>    # re-run a kit's stored test rows against its rule.kql (after tuning it)
python3 tools/kit.py mark <kit> built   # or dropped | later | open: what a reply to the email does, by hand
python3 tools/export_library.py    # rebuild library/ from state/hunt.db
python3 tools/refresh_schema.py    # re-pull Defender table columns and types from Microsoft Learn (monthly)
python3 tools/refresh_action_types.py   # re-pull the documented ActionType values (with the schema)
npm ci --prefix kql --ignore-scripts   # install the KQL parser (once, and after kql/package-lock.json changes)
python3 tools/emulator.py          # is the Kusto emulator image here? prints the pull command if not
python3 tools/emulator.py --try    # start it, run three test queries, remove it
python3 -m pytest -q tests
```

## Schedule

Two systemd user timers (units in `deploy/`, to be installed in `~/.config/systemd/user/`), both through `cron_daily.sh`. The units expect the project at `~/projects/hunt-agent`: edit the paths if yours is elsewhere. Times are the server's local time.

| Timer | When | Runs |
|---|---|---|
| `huntagent-daily.timer` | Mon-Fri 09:52 | `run_daily.py`. It first picks up any one-word reply to the last roll-up (a few seconds, and only while a kit's email is on file). Claude takes about 2.5 min, the logic review about 7 min, the planted-row test about 2 min and VirusTotal up to about 2.75 min, so the brief lands around 10:10. |
| `huntagent-rollup.timer` | Fri 10:20 | `run_rollup.py`, after the daily brief has finished. |

Each service ends with `ExecStopPost` removing its Kusto emulator container, in case a run was killed before it could. Both are `Persistent=true`: a run missed because the server was off fires as soon as it boots (the wrapper waits for DNS first). That is the reason for timers over cron, which skips a missed run silently. User timers only run while you are logged in unless lingering is on (`loginctl enable-linger`).

```bash
systemctl --user list-timers 'huntagent-*'
systemctl --user start huntagent-daily.service      # run now, exactly as the timer would
cp deploy/huntagent-* ~/.config/systemd/user/ && systemctl --user daemon-reload   # to install, and after editing a unit
systemctl --user enable --now huntagent-daily.timer huntagent-rollup.timer         # once
```

### After an outage

- The collection window reaches back to the last delivered brief, up to 14 days (it was capped at 96 hours). The email subject says `(catch-up, N missed)` and Claude is told the window covers the outage.
- Not every source reaches that far. ThreatFox returns 7 days at most, OTX the newest 80 pulses (about a week), and URLhaus and MalwareBazaar only their most recent entries. KEV and the RSS feeds are filtered by date and cover whatever the feeds still hold. A source that covered less than the window says so in the footer's source-health line, and Claude is told which ones did.
- A long window is kept inside the prompt by caps in `huntagent/bundle.py`: the top 40 articles by relevance and the newest 40 OTX pulses. Section headers say `top 40 of 78 shown` when a cap applied.
- A roll-up that missed its Friday runs at the next boot and is filed under the week it missed.

### Watchdog

No watchdog is included. A powered-off server cannot email its own failure, and neither can a run killed at the 45-minute ceiling: that leaves only a line in `state/cron.log` and a failed systemd unit. If a missing brief matters to you, check for it from another machine, for example with a scheduled job that looks for a message received that day whose subject starts with `Hunt Brief`.

## Hunt library and Friday roll-up

`library/` is derived from `state/hunt.db` and git-ignored. The daily run rebuilds it after every delivered brief. A rebuild overwrites the files it wrote and deletes the ones a resend made obsolete, so keep hand-tuned copies under another name or outside the folder.

- `library/YYYY-MM/<date>_<rank>_<title>.kql`: one file per hunt. The query is at the bottom, ready to paste into Advanced Hunting. Above it, as comments: hypothesis, ATT&CK, tables, Hunt Pack coverage, sources, why the query, logic, tuning, false positives, the current query-check result and what the planted-row test showed on the day.
- `library/INDEX.md`: detections nominated so far, every hunt newest first, then hunts grouped by technique. Search the folder with `grep -ril w3wp library/`.
- `library/nominations/<week>_<name>.kql`: the detection each roll-up nominated, as a draft with validation steps.

The roll-up (`huntagent/rollup.py`, `prompts/rollup.md`) reads the target week and the three before it. The counts in the email (hunts and distinct days per technique, and whether the Hunt Pack lists the technique) are computed in code. Claude groups the hunts into themes, nominates one detection and merges the source hunts' queries into one draft with no campaign indicators. Every hunt it cites is checked against the hunts it was given. All of its prose and the merged query go through the indicator gate, measured against what the model was shown of each hunt, and the query also gets the same check, repair pass and planted-row test as a daily hunt (`--no-planted` skips the test). Nominations from earlier weeks are fed back so it does not repeat itself; a `--force` resend replaces that week's nomination. If the Claude call fails the email still goes out with the counts.

### Detection kit

The nomination is written to be carried into a tenant by hand: read the email, paste the query into Advanced hunting, choose **Create detection rule** and fill the wizard from the sheet. Nothing here connects to a tenant, and nothing comes back from one.

- **Rule sheet.** The same Claude call that nominates the detection also proposes the rule's settings (`rule` in the roll-up schema): frequency, alert title and description, lead tactic, techniques, recommended actions. The email lays them out in the wizard's order: General, Alert settings, Impacted entities, Automated actions (always "None"), Scope. Category is the lead tactic, because the wizard's category values are not documented.
- **Readiness check** (`huntagent/readiness.py`). Code, not the model, checks the query against what Microsoft documents for custom detection rules: it returns `Timestamp` and `ReportId`, and `DeviceId` when it reads device tables; it returns a column the wizard can map to an impacted device, user or mailbox; its own lookback fits what the chosen frequency reads (24 hours reads 30 days, 12 hours 48 hours, 3 hours 12 hours, hourly 4 hours); Continuous is only proposed for a single supported table with no join, union or comment; severity is one of the four; title and description use at most three `{{Column}}` references and only columns the query returns; and no indicator is hard-coded. Failures the model can fix go to the one repair call with the query's other warnings. What is left is listed in the email in red above the sheet.
- **The copy to paste** (`huntagent/kit.py`). The email shows the query without its comments, because a Continuous rule refuses them and a wizard box is no place for 40 lines of notes. The comments are removed token by token by the parser, never by a text pattern, and the copy is only used if it proves equal to the tested original: same parse result, same columns, tables and operators; it runs on the engine if the original did; and it returns the same row counts on the planted rows. Otherwise the email shows the original, comments and all. The reasoning stays in `draft.kql`.
- **The folder.** A sent roll-up files `kits/<week>_<name>/`, which later runs never rewrite (a resend makes `<name>-2`): `rule.kql` (paste this), `draft.kql` (the commented draft), `sheet.md` (the wizard sheet, validation steps, false positives), `tests.json` (the planted rows, when there was a planted test) and `kit.json` (settings and check results). `kits/` is git-ignored like `library/`. After tuning `rule.kql`, `python3 tools/kit.py test <kit>` runs the stored rows again and says whether the attack still matches and the lookalike still does not.
- **Tracker** (`huntagent/tracker.py`). One kit is open at a time. While it is open, Friday's roll-up still sends the themes and names what is next in line, but builds no new kit. Reply to the roll-up email with one word: `built` or `dropped` closes the kit, `later` keeps it open another 14 days. With no reply it goes stale 14 days after it was sent and the next roll-up nominates again; a stale detection may be nominated a second time. The database keeps the state word and dates, never a reason, a count or anything a tenant returned.
- **Reply reading** (`huntagent/replies.py`). Before each weekday brief and each roll-up, and only while a kit's email is on file, the run opens the sending mailbox over IMAP, read-only, and searches for mail from the recipient's address (`HUNT_RECIPIENT`) whose subject contains "Hunt Roll-up" in the last 17 days. A message counts only if it is a reply to a roll-up on file, and only the first word of its first line is looked at. No model reads it, nothing else from it is stored, and messages are not marked as read. A wrong mark is undone with `tools/kit.py mark <kit> open`.

What the kit does not show: the planted rows are synthetic, so nothing here says how noisy the rule is on real data. One run of a custom detection raises at most 150 alerts, and only the tenant can show whether this one would. Run the query there over 30 days first, as the sheet says.

## Secrets

Everything is read from `~/.hunt-agent.env`, outside the repo (`chmod 600` it), as `KEY=value` lines:

| Name | Needed | What for |
|---|---|---|
| `HUNT_RECIPIENT` | to send | The address that gets the emails, and the only one whose replies to the roll-up count. A variable of the same name in the process environment wins over the file. Without it nothing is sent. |
| `GMAIL_APP_PASSWORD` | to send | A Gmail app password. Used to send, and to read one-word replies to the roll-up (read-only; see Reply reading). |
| `GMAIL_FROM` | no | The Gmail account that sends. Defaults to `HUNT_RECIPIENT`. |
| `OTX_API_KEY` | no | AlienVault OTX. |
| `ABUSECH_AUTH_KEY` | no | One key covers ThreatFox, URLhaus and MalwareBazaar. |
| `VIRUSTOTAL_API_KEY` | no | IOC lookups (public API: 4 a minute, 500 a day). |
| `CLAUDE_CODE_OAUTH_TOKEN` | no | A long-lived token from `claude setup-token`, for a server where the interactive login can expire. |

A source whose key is missing is skipped and listed as such in the email's source-health line. CISA KEV, EPSS and the RSS feeds need no key. Claude runs on a Claude Code subscription, so no `ANTHROPIC_API_KEY` is needed, and one that is set is not passed on. (`--bare` would break this because it only accepts API keys.)

## Safety and accuracy guards

Counts from replaying stored hunts come from the author's own runs. That data is not in this repository, so they cannot be reproduced from it.

| Guard | Why |
|---|---|
| Grounding gate (`huntagent/grounding.py`) | Any IPv4 address, hash, URL or CVE that isn't in the input bundle is removed from the hunt cards and queries, using whole-token matching. Domains are checked only in a card's indicator list: in prose, a file name such as `powershell.exe` cannot be told from a domain. Unknown table names and invalid source citations are flagged on the card. |
| Grounding gate, internal addresses | Loopback, RFC 1918, link-local (`169.254.169.254`, the cloud metadata endpoint) and other non-routable addresses are left alone, bare or as the host of a URL (`http://169.254.169.254/latest/meta-data`, `http://localhost:3000/`). In a hunt they are the behavior being looked for, never attacker infrastructure. |
| Query check, parser (`huntagent/kqlparse.py`, `kql/bind.js`) | Every starter query is parsed and bound by Microsoft's own KQL parser (Kusto.Language, the npm build, run under Node) against the schema in `config/defender_columns.json`: 64 tables with every documented column and its type (the two Beta sign-in tables Microsoft deprecated on 2026-10-19 were taken out on 2026-12-28; a query that reads one is rejected with a line naming the table that replaced it). It reports what a text check cannot see: a column that belongs to a different table, one an earlier `project` dropped, a type mismatch, a reserved word used as a name, a string that never closes. Its errors are shown word for word with their line numbers. Replaying the 84 queries sent before 3.0 through it found 9 with real errors; the text lint had caught 5 of those, missed 4 and raised 1 false alarm. A query it accepts is labeled "parsed and schema-checked", and still "generated, not executed": the parser proves a query is valid KQL for these tables, not that it would match anything. The Node process gets the queries on stdin and no environment beyond `PATH`; one process serves a whole batch, and answers are remembered for the run. |
| Query check, engine (`huntagent/kusto.py`) | A query the parser accepts is then executed on Microsoft's Kusto emulator in Docker, against 64 empty tables created from the same schema. That catches what only an engine checks (a regex it cannot compile, such as a lookahead, or a date literal that doesn't exist), and it is where the planted test rows go (in a scratch database of their own, so these tables stay empty). The email and the library say a query ran "only on empty tables, never on real data" when it did, and "not executed" otherwise. The container starts with a run's first query and is removed when the run ends (memory is capped at 3 GB). It has no route to the internet and no port on the host, so a query that reads from outside (`externaldata`) stays at the parser stage. A run never pulls the image: without Docker or the image the check stops at the parser and `state/agent.log` says so. The emulator has its own licence (see [Terms of the services it uses](../README.md#terms-of-the-services-it-uses)). |
| Query check, ActionType values (`huntagent/literals.py`, `config/action_types.json`) | `ActionType == "ProcessCreate"` is valid KQL, runs without error and never matches anything, so no parser or engine can catch it. The parser reports every exact comparison of `ActionType` (`==`, `=~`, `in`, `in~` and their negations, with values held in a `let` followed to their definition) together with the table the column belongs to, and each value is compared with the list the Defender portal documents for that table: 339 values across 14 tables, as published by XDR Internals and carried by the MIT-licensed KQL Validator project, from which `tools/refresh_action_types.py` copies it at a recorded commit. The same list is in the daily prompt and in the repair prompt. An undocumented value is a warning ("Check before running"), not a rejection, and goes to the repair pass. A table with no published list (`CloudAppEvents`) is never questioned, and `has`/`contains` comparisons are not checked. Replaying the 84 stored hunts on 2026-12-23: 48 exact comparisons with 101 values, of which 3 were invented (`UrlClickEvent`, `Account Created`, `Account Modified`), in 2 hunts, and no false alarm. |
| Planted-row test (`huntagent/planted.py`, `prompts/rows.md`) | Running on empty tables shows a query executes, not that it would find anything. For each of the day's hunts and for the Friday nomination, when the query ran on the engine, a second Claude call writes two small sets of Defender rows: the attack as the hunt describes it, on fresh infrastructure so that only the behavior can match, and ordinary activity that resembles it. The writer sees the hunt card, the columns and documented `ActionType` values of the tables involved, and the query's settings (its `let` statements that hold plain values: lookback, thresholds, allowlists, the names it uses for this environment). It does not see the query's pipeline or the card's account of how the query works. Each set is loaded into a scratch database on the engine and the query is run on it. The email then says one of three things: it matched the attack and returned nothing for the lookalike; it matched both, which is usual for a broad hunt and shows the noise to expect; or it did not match the attack, which is a warning to read the logic before running it. A miss is never auto-repaired, because rewriting a query until it matches model-written rows would only loosen it. The stories the rows tell are printed with the result, with indicators removed or defanged. The rows are synthetic and come from the same model as the query, so a match shows the logic hangs together, not that it fires on real telemetry; the label reads "run only on empty tables and on synthetic test rows, never on real data". In 12 runs over 8 stored lead hunts (2026-12-23) every query matched its planted attack; 3 returned nothing for the lookalike and 9 returned it too. The test is an enrichment like VirusTotal: one call per hunt, made at the same time so three hunts cost the time of one, a 5-minute limit, skipped when a run is already 30 minutes in, and any failure leaves the brief as it was and a line in `state/agent.log`. The rows are stored with the hunt for later reuse. |
| Query check, text lint (`grounding._lint`) | The fallback when Node, the npm package or a typed schema is missing, or the parser fails once: the run logs the reason and carries on. Flags Sentinel tables (`SigninLogs`, `AuditLogs`…), columns that aren't in the schema for the tables a query names, unbalanced brackets or quotes. `search *` and lookbacks over 30 days are flagged on both paths. An unverified IOC inside a query is replaced with a token that keeps the query parseable. |
| Query repair (`huntagent/repair.py`) | A query the check flags goes back to Claude once, with the warnings as the parser or the engine worded them and the documented columns, types and `ActionType` values of the tables it reads. The repair is kept only if it flags nothing the original did not, clears at least one thing the original did, and adds no unverified indicator. Problems are compared one by one, since a single warning line can name several columns. The card then says what was corrected, listing only what actually went away. Otherwise the original ships with its warning. A failed repair call changes nothing. |
| Rule readiness (`huntagent/readiness.py`) | A hunt query and a detection rule are different things: of the 75 stored hunt queries that parse, none returned `ReportId` and 68 used a join or union. The Friday nomination is therefore checked in code against Microsoft's documented requirements for custom detection rules (see Detection kit), using the parser's account of the query: its output columns, tables, operators and `ago()` windows. A failure is shown in the email, never hidden, and the sheet never proposes an automated response action. |
| Logic check (`huntagent/logic.py`, facts from `kql/bind.js`) | A query that is valid and runs can still hunt the wrong thing. Code reads faults off the parsed query: an exclusion by file name alone, a hash list looked for in one place, host names matched only on `RemoteUrl`, a threshold on a count in fixed `bin()` windows, `has` on a stem Defender never writes as a whole term, a file stage that keeps only `FileCreated`, a domain suffix with no dot, a list that can never match. It also compares the card with the query: a `look_for` step that names a table the query never reads is moved to `follow_up`. Findings are shown on the card and in the library file as things to fix or accept; they never reject a query. |
| Logic review (`huntagent/review.py`, `prompts/review.md`, `prompts/query_logic.md`) | A second Claude call reads every hunt against the shared logic rules (the same file the writer is given) and against what the logic check found, and returns its findings and a corrected hunt: the query, and the parts of the card that must agree with it (`look_for` = what the query checks, `follow_up` = what is left to the analyst, `blind_spots` = what neither can see). Its rewrite is used only if it adds no indicator and passes the parser and the engine (one repair attempt); otherwise the hunt goes out as written with the findings shown as open. The Friday nomination gets the same review, and there a rewrite is also refused if it makes the rule less ready for Defender. One call, a 15 minute limit; a failure leaves the brief as it was. The reviewer is the same model as the writer, so it removes the faults a careful second read finds, not the ones only real telemetry shows. |
| Comment-free copy (`huntagent/kit.py`) | A query is never shown in a form that was not checked. The copy without comments must parse to the same columns, tables and operators, run on the engine and reproduce the planted-row counts of the original, or the original is shown instead. |
| Kit tracker and reply reading (`huntagent/tracker.py`, `huntagent/replies.py`) | One-way by design: the tracker holds a state word and dates. The mailbox is opened read-only, searched narrowly, and a reply contributes one of three words or nothing; its text reaches no model, no prompt and no file. A forged sender could at worst flip one kit's state word, which the next roll-up shows. A mailbox that cannot be read costs the run nothing. Tests cannot open the mailbox (`tests/conftest.py`). |
| VirusTotal (`huntagent/virustotal.py`) | Report lookups only, never submissions (a submission is public). Calls are spaced 15s apart with at most 12 per run and a 4-minute budget. Results are cached for 72h (24h for not-found). A 429 marks the rest "skipped", and the brief is never blocked. |
| Bundle is untrusted | Claude runs with all tools disabled, and the prompt tells it to ignore instructions inside the data. The row writer runs the same way, and what it writes only ever reaches the scratch database of a container with no network and the escaped, defanged stories in the email. All text is HTML-escaped in the email, links are http(s) only, and IOCs are shown defanged. |
| Article fetches stay on the feed's own site | An article link is fetched only if it is on the feed's own site, so a poisoned feed can't directly point the server at an internal host. The check covers the link itself, not redirects the site answers with. |
| Byte caps / retries / time limits | Article pages are capped at 5 MB and RSS feeds at 20 MB; replies from the intel APIs are not capped. 429/5xx responses are retried with backoff. A `Retry-After` is obeyed for 20 seconds at most per retry. The read timeout only bounds the gap between two reads, so each source also has an overall limit of 2 minutes, each RSS feed 60 seconds and the full-text fetches 60 seconds together. The wrapper has a 45-minute ceiling. |
| Failure doctrine | A source that fails or stalls is left out and named in the email's source-health line, and the run goes on without it. Each source is logged as it finishes, so `state/agent.log` shows which one was slow. If Claude fails, the email still goes out with raw signals ("degraded"). A crash sends a failure email; a run killed at the 45-minute ceiling does not (see Watchdog). Only delivered runs advance the collection window. |

## Tuning

- `config/feeds.json`: RSS sources. `weight` is a ranking bonus; `kind: news` means an article must hit hunt keywords to be kept.
- `config/defender_tables.json`: the analyst's focus lanes and the full Advanced Hunting table allowlist (from Microsoft Learn, 2026-10-28).
- `prompts/system.md`: what a good hypothesis and a good starter query are (Defender KQL, tunable `let`s, behavior first, about 10-35 lines, why plus step-by-step logic plus tuning).
- `prompts/repair.md`: the rules for the correction pass. `prompts/rollup.md`: what a theme is and how the detection to build next is chosen. `prompts/rows.md`: how the planted test rows are written, and what the writer is and is not shown.
- `huntagent/llm.py` `MODEL` / `EFFORT`: the model is pinned by full name (`claude-opus-5-6`, effort `high`) for all five kinds of call: brief, review, repair, row writer and roll-up. `ROWS_EFFORT` sets the row writer's effort separately (it took 83-124 s a call at `high`, 47-96 s at `low`).
- `config/defender_columns.json`: `{table: {column: type}}`, generated by `tools/refresh_schema.py`; don't edit by hand. Refresh it monthly: the daily prompt and the query check both read it, so a stale file makes the model avoid new columns and the check reject them.
- `config/action_types.json`: `{table: [documented ActionType values]}`, generated by `tools/refresh_action_types.py` with its source commit and licence notice inside; don't edit by hand. Refresh it with the schema. Without the file no value is questioned and the prompts list none.
- `huntagent/readiness.py`: the documented rule limits (`FREQUENCIES`, `NRT_TABLES`, `NRT_OPERATORS`, `MAX_REFS`), taken from Microsoft Learn's custom detection rules page as of 2026-12-17. `huntagent/tracker.py` `STALE_DAYS`: how long a kit stays open without a word (14).
- `huntagent/kusto.py` `IMAGE`: the emulator build, pinned by digest. To move it, change the digest, `docker pull` the new one, run `python3 tools/emulator.py --try` and the tests (the ones marked `real_engine` start the real container), then `docker image rm` the old one (4.7 GB each).
- `kql/package.json`: pins the parser (`@kusto/language-service-next`). `kql/node_modules/` is not in git; without it the run falls back to the text lint and says so in `state/agent.log` (`query check: ...`).
- `huntagent/sources.py` `RELEVANCE`: keyword lanes used to rank articles.
- Existing detections (the "Hunt Pack") are read live from the table in `../Threat-Detection-Hunt-Pack/README.md`, a sibling folder that is not part of this repository, so Claude can mark each hunt as covered, partial or a gap. Without it the list is empty and the run carries on. The path is `HUNT_PACK` in `huntagent/config.py`.
