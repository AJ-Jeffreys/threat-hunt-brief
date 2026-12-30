# Threat Hunt Brief

I built Threat Hunt Brief to start each weekday with three threat hunts worth running. It reads fresh threat intel, has Claude pick the three best hunts for Microsoft Defender XDR, writes a KQL query for each one, checks the queries and emails me the result.

**Why it helps a detection engineer.** Turning a new threat report into a hunt takes time, and this does the first draft. Each hunt says what to look for, which tables it reads, likely false positives and what the query can't see. On Fridays it looks back over four weeks of hunts and drafts the one detection to build next.

```
  Threat intel: OTX, abuse.ch, CISA KEV, 12 RSS feeds
                        |
        Claude picks 3 hunts and writes the KQL
                        |
     Checks: sources, schema, logic, test attack rows
                        |
      Email  +  a searchable library of .kql files
```

## How the queries get checked

A model wrote these queries, so I don't take them at face value. Each one goes through four checks:

1. **Sources.** IPv4 addresses, hashes, URLs and CVEs that aren't in the day's intel are removed.
2. **Schema.** Microsoft's own KQL parser checks the syntax, tables and columns against the documented Defender schema.
3. **Logic.** Code looks for common mistakes, like excluding a program by file name alone. Then a second Claude call reviews the hunt and can rewrite it.
4. **A test run.** The query runs on a local Kusto engine against a made-up attack and a harmless lookalike. The email says which ones it matched.

If a query still has problems, the email shows them. The parser and the local engine are optional installs, and the email says when a query wasn't run.

These checks can't show how a query behaves on real data. Nothing here connects to a Defender tenant, so read each query before you run it.

## Try it

You need Python 3.12, Linux or macOS, and [Claude Code](https://claude.com/claude-code) for the full run.

```bash
pip install -r requirements-dev.txt
python3 -m pytest -q tests             # no email, no Claude calls
python3 run_daily.py --dry-run         # collects intel only
python3 run_daily.py --no-email        # full run, writes state/last_email.html
```

API keys and the email address live in `~/.hunt-agent.env`, outside the repo. A source with no key is skipped. A source that stalls is dropped after two minutes and named in the email, so one slow feed can't hold up the brief.

[docs/OPERATIONS.md](docs/OPERATIONS.md) covers setup, the schedule, every setting, the Friday roll-up and each check in detail. The code still uses the project's first name, `hunt-agent`, in file and package names.

> **Personal, noncommercial use.** The MIT license covers this project's code. The Kusto emulator and several of the intel feeds have their own terms, which do not allow, or may charge for, commercial use.

## Terms of the services it uses

This was built as a personal, noncommercial project, and the services below are why it should stay one unless you arrange otherwise. This is a summary as of 2026-12-30, not legal advice: read the terms yourself.

| Service | Terms |
|---|---|
| Kusto emulator (optional) | [Microsoft's licence](https://aka.ms/adx.emulator.license) rules out commercial, non-profit and revenue-generating use, a live operating environment, and disclosing benchmark results. Starting the container accepts it. |
| ThreatFox, URLhaus, MalwareBazaar | Free under abuse.ch's [fair use principles](https://abuse.ch/terms-of-use/), meant for not-for-profit volumes. Commercial or for-profit use may need a paid subscription. |
| VirusTotal | The [public API](https://docs.virustotal.com/reference/public-vs-premium-api) must not be used in commercial products or services, nor in business workflows that do not contribute new files. This project never submits files. |
| OTX and the RSS feeds | Each publisher's own terms apply. Article text is fetched for the day's prompt and is not redistributed here. |

## License

MIT, see [LICENSE](LICENSE). Bundled data and the software it relies on keep their own terms: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
