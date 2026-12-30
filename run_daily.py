#!/usr/bin/env python3
"""hunt-agent daily driver: collect threat intel -> Claude picks the top 3
Defender XDR hunt hypotheses -> grounding gate -> HTML email.

  python3 run_daily.py               # normal run (timer: weekdays 09:52 ET, catches up after an outage)
  python3 run_daily.py --no-email    # full run, write state/last_email.html, send nothing
  python3 run_daily.py --dry-run     # collect + bundle only (no Claude, no email)
  python3 run_daily.py --force       # run even if today's brief already went out
  python3 run_daily.py --no-vt       # skip VirusTotal enrichment (test runs: saves quota)
  python3 run_daily.py --no-planted  # skip the planted-row test of the hunts (saves three Claude calls)
  python3 run_daily.py --no-review   # skip the second reader of the hunts' logic (saves a Claude call)

Failure doctrine: a dead feed is a footer line; a failed Claude call still
sends the raw top signals (status 'degraded'); a crash sends a plain-text
failure email. Only delivered runs advance the collection window or enter the
dedupe history, so test runs never hide intel from the next real brief.
"""

import argparse
import fcntl
import logging
import sys
import traceback
from datetime import datetime, timezone

from huntagent import (bundle, config, grounding, kqlparse, kusto, library, llm, mailer, planted, render, repair, replies, review,
                       sources, state, virustotal)

config.STATE_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)s  %(name)s  %(message)s",
                    handlers=[logging.FileHandler(config.LOG_FILE), logging.StreamHandler(sys.stdout)])
log = logging.getLogger("run_daily")


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-email", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--no-vt", action="store_true", help="skip VirusTotal enrichment (saves quota)")
    ap.add_argument("--no-planted", action="store_true", help="skip the planted-row test of the hunts")
    ap.add_argument("--no-review", action="store_true", help="skip the review of the hunts' logic")
    return ap.parse_args(argv)


def text_version(result, registry, error):
    if error:
        return f"Claude analysis failed: {error}\nSee the HTML version for raw signals."
    lines = [f"Landscape: {result['landscape']}", ""]
    for h in sorted(result["hypotheses"], key=lambda h: h["rank"]):
        lines += [f"#{h['rank']} {h['title']} [{h['lane']}, {h['priority']}]", f"  {h['hypothesis']}",
                  "  Tables: " + ", ".join(h["tables"])]
        sq = h.get("starter_query") or {}
        if sq.get("kql"):
            lines += [f"  Starter query ({render.provenance(sq)}):", *("    " + ln for ln in sq["kql"].splitlines()),
                      f"  Why: {sq.get('why_this_query', '')}"]
            if sq.get("planted"):
                lines.append(f"  Planted-row test: {planted.summary(sq['planted'])}")
            lines += [f"  Logic check: {finding}" for finding in sq.get("logic_check") or []]
        lines += [f"  Follow up by hand: {step}" for step in h.get("follow_up") or []]
        lines += [f"  Cannot see: {gap}" for gap in h.get("blind_spots") or []]
        lines.append("")
    return "\n".join(lines)


def finish_hunts(hyps, haystack, all_tables, columns, args):
    """What happens to the hunts between the grounding gate and the planted-row test, in the order
    that matters. A second call reads each hunt for logic faults and may rewrite it
    (huntagent/review.py); queries the checker still flags get one correction pass; and last,
    because both of those can change the query, each card is made to agree with its query: a
    `look_for` step the query does not perform moves to `follow_up`. `hyps` is changed in place.
    None of it can stop the brief."""
    if not args.no_review:
        try:
            for note in review.run(hyps, haystack, all_tables, columns):
                log.info("logic review %s", note)
        except Exception as ex:  # noqa: BLE001  the hunts go out as written
            log.error("logic review failed: %s: %s", type(ex).__name__, ex)
    for note in repair.run(hyps, haystack, all_tables, columns):
        log.info("query repair %s", note)
    for h in hyps:
        for note in grounding.settle_card(h, all_tables, columns):
            log.info("card [#%s] %s", h.get("rank"), note)


def kit_replies(con, today, args):
    """Pick up one-word replies to the Friday roll-up (huntagent/replies.py) on the way in, so a
    kit is closed the next weekday and not the next Friday. A side job: a test run skips it, and
    nothing it does can stop the brief."""
    if args.dry_run or args.no_email:
        return
    try:
        replies.sweep(con, today, log)
    except Exception as ex:  # noqa: BLE001
        log.error("kit replies not read: %s: %s", type(ex).__name__, ex)


def run(args):
    """One daily run. Queries the parser accepts are also run on a local Kusto
    engine (huntagent/kusto.py): its container starts with the first of them
    and is removed when the run ends, however it ends. Each hunt's query is
    then run there on planted rows (huntagent/planted.py)."""
    with kusto.session(config.load_columns(), "daily"):
        return _run(args)


def _run(args):
    started = datetime.now(timezone.utc)
    local = datetime.now()                      # server TZ is America/New_York
    run_date, day_label = local.date().isoformat(), local.strftime("%a %b %d")
    con = state.connect(config.DB_PATH)

    if not (args.force or args.dry_run or args.no_email) and state.already_delivered(con, run_date):
        log.info("brief for %s already delivered; nothing to do (use --force to resend)", run_date)
        return 0

    kit_replies(con, local.date(), args)
    since = state.window_start(con, started)
    missed = state.missed_weekdays(since.astimezone().date(), local.date())   # >0: a catch-up brief after an outage
    log.info("collecting intel %s -> %s%s", since.isoformat(timespec="minutes"), started.isoformat(timespec="minutes"),
             f" (catch-up: {missed} weekday brief(s) missed)" if missed else "")
    env = config.load_env(config.HUNT_ENV)
    results = sources.collect_all(env, since, started, config.load_feeds())
    for r in results.values():
        log.info("source %-14s ok=%s %s %s", r.name, r.ok, r.note, r.error)
    if not any(r.ok for r in results.values()):
        raise RuntimeError("every intel source failed: " + "; ".join(f"{r.name}: {r.error}" for r in results.values()))

    b = bundle.build(results)
    config.LAST_BUNDLE.write_text(b.text)
    log.info("bundle %s", b.stats)
    if args.dry_run:
        print(b.text[:3000])
        log.info("dry run: bundle written to %s", config.LAST_BUNDLE)
        return 0

    focus, all_tables = config.load_tables()
    other = all_tables - {t for ts in focus.values() for t in ts}
    gaps = [f"{r.name}: {r.partial}" for r in results.values() if r.ok and r.partial]
    columns = config.load_columns()
    prompt = llm.build_prompt(run_date, since, started, focus, other, config.load_hunt_pack(),
                              state.recent_hypotheses(con, run_date), b.text, missed_days=missed, gaps=gaps,
                              columns=columns, action_types=config.load_action_types())

    result, meta, error = None, {}, None
    try:
        result, meta = llm.analyze(prompt)
        haystack = grounding.normalize(b.text)
        cleaned, n_issues = [], 0
        for h in result["hypotheses"]:
            h2, issues = grounding.check_hypothesis(h, haystack, b.registry, all_tables, columns)
            h2["_grounding"] = issues
            n_issues += len(issues)
            for i in issues:
                log.info("grounding [%s]: %s", h.get("title"), i)
            cleaned.append(h2)
        finish_hunts(cleaned, haystack, all_tables, columns, args)
        queries = [h["starter_query"] for h in cleaned if (h.get("starter_query") or {}).get("kql")]
        log.info("query check: %s; engine: %s; %d of %d starter queries flagged after repair, %d ran on the engine, "
                 "%d logic finding(s) left",
                 kqlparse.status(), kusto.status(), len(repair.flagged(cleaned)), len(queries),
                 sum(1 for sq in queries if grounding.ran(sq)), sum(len(sq.get("logic_check") or []) for sq in queries))
        if not args.no_planted:   # enrichment only: it returns a note whatever happens
            for note in planted.run(cleaned, columns, config.load_action_types(), haystack,
                                    elapsed_s=(datetime.now(timezone.utc) - started).total_seconds()):
                log.info("planted rows %s", note)
        result["hypotheses"] = cleaned
        result["also_notable"] = [n for n in result.get("also_notable", [])
                                  if any(i in b.registry for i in n.get("source_ids", []))]
        log.info("claude ok: %s in %ss (attempt %s), %d grounding issue(s)",
                 meta.get("model"), meta.get("seconds"), meta.get("attempt"), n_issues)
    except llm.LLMError as ex:
        error = str(ex)
        log.error("claude failed: %s", error)

    vt_note = ""
    if result and env.get("VIRUSTOTAL_API_KEY") and not args.no_vt:
        try:   # enrichment only: VT trouble must never cost the brief
            vt = virustotal.enrich(result["hypotheses"], env["VIRUSTOTAL_API_KEY"], con)
            vt_note = (f" · VirusTotal: {vt['looked_up']} looked up, {vt['cached']} cached, "
                       f"{vt['not_found']} not found, {vt['skipped']} skipped"
                       + (f" ({vt['error']})" if vt["error"] else ""))
            log.info("virustotal %s", vt)
        except Exception as ex:  # noqa: BLE001
            vt_note = f" · VirusTotal failed: {type(ex).__name__}"
            log.error("virustotal enrichment failed: %s", ex)

    window = f"{since.astimezone():%a %b %d %H:%M} → {started.astimezone():%a %b %d %H:%M} ET"
    if missed:
        window += f" · catch-up brief: {missed} weekday brief(s) were missed while the server was off"
    footer = (f"Bundle {b.stats['chars']:,} chars · {b.stats['articles']} articles "
              f"({b.stats['fulltext_articles']} full text) · {b.stats['otx']} OTX pulses · {b.stats['kev']} KEV"
              + (f" · {meta.get('model')} {meta.get('seconds')}s" if meta else "") + vt_note)
    html = render.email_html(day_label, window, result, b.registry, results, footer, error=error)
    config.LAST_EMAIL.write_text(html)

    status = "degraded" if error else "sent"
    if args.no_email:
        log.info("--no-email: wrote %s", config.LAST_EMAIL)
        state.record_run(con, run_date, started, "dry", since, started, b.stats["chars"], meta.get("seconds"),
                         notes=error or "")
        return 0
    subject = (f"Hunt Brief — {day_label}" + (f" (catch-up, {missed} missed)" if missed else "")
               + (" (raw signals only)" if error else ""))
    mailer.send_html(subject, html, text_version(result, b.registry, error))
    state.record_run(con, run_date, started, status, since, started, b.stats["chars"], meta.get("seconds"),
                     notes=error or "")
    if result:
        state.save_hypotheses(con, run_date, result["hypotheses"])
        try:   # the brief is already out: a library problem must not turn the run into a failure
            n = library.rebuild(con, config.LIBRARY_DIR, all_tables, config.load_columns())
            log.info("hunt library: %d queries in %s", n, config.LIBRARY_DIR)
        except Exception as ex:  # noqa: BLE001
            log.error("hunt library export failed: %s", ex)
    log.info("brief %s for %s", status, run_date)
    return 0


def main(argv=None):
    args = parse_args(argv)
    lock = open(config.STATE_DIR / "run.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.info("another run holds the lock; exiting")
        return 0
    try:
        return run(args)
    except Exception:  # noqa: BLE001
        tb = traceback.format_exc()
        log.error("run crashed:\n%s", tb)
        if not (args.no_email or args.dry_run):
            try:
                mailer.send_failure("Hunt Brief — run FAILED",
                                    "hunt-agent crashed before the brief went out.\n\n" + tb)
            except Exception as ex:  # noqa: BLE001
                log.error("failure email also failed: %s", ex)
        try:
            con = state.connect(config.DB_PATH)
            state.record_run(con, datetime.now().date().isoformat(), datetime.now(timezone.utc), "failed",
                             notes=tb[-1500:])
        except Exception:  # noqa: BLE001
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
