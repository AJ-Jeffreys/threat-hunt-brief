#!/usr/bin/env python3
"""hunt-agent Friday roll-up: the last four weeks of hunts -> what keeps
recurring -> the one detection to build next, with the best starter queries
merged into a draft.

  python3 run_rollup.py               # normal run (timer: Fridays 10:20 ET, after the daily brief)
  python3 run_rollup.py --no-email    # preview: write state/last_rollup.html, send nothing
  python3 run_rollup.py --force       # send even if this week's roll-up already went out
  python3 run_rollup.py --this-week   # Mon-Thu: roll up the current week so far, not last week

One roll-up per ISO week. A run on Monday to Thursday belongs to the week
before (the timer only fires then when the server was off on Friday). If the
Claude call fails the email still goes out with the counts, which are computed
here and not by the model.
"""

import argparse
import fcntl
import logging
import sys
import traceback
from datetime import datetime, timedelta, timezone

from huntagent import (config, grounding, kit, kqlparse, kusto, library, llm, mailer, planted, readiness, render,
                       replies, rollup, state, tracker)

log = logging.getLogger("run_rollup")


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-email", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--no-planted", action="store_true", help="skip the planted-row test of the nominated query")
    ap.add_argument("--no-review", action="store_true", help="skip the review of the nominated query's logic")
    ap.add_argument("--this-week", action="store_true",
                    help="Mon-Thu: roll up the current week so far instead of last week")
    return ap.parse_args(argv)


def text_version(result, error):
    if error:
        return f"Claude analysis failed: {error}\nSee the HTML version for the counts."
    n, held = result.get("nomination"), result.get("held") or {}
    lines = [result.get("summary", ""), ""]
    if n:
        sq = n.get("starter_query") or {}
        lines += [f"Build this next: {n.get('name')} [{n.get('severity')} severity]",
                  f"  {n.get('rationale')}", f"  Starter query ({render.provenance(sq)}):",
                  *("    " + ln for ln in kit.pasted(sq).splitlines()),
                  *([f"  Planted-row test: {planted.summary(sq['planted'])}"] if sq.get("planted") else []),
                  *([""] + ["  " + ln for ln in readiness.sheet_lines(n)] if n.get("rule") else [])]
        if n.get("kit_due"):
            lines += ["", f"  Kit on the server: hunt-agent/{n.get('kit')}/",
                      f"  Reply to this email with one word: {render.REPLY_WORDS}. Only the word and the date are "
                      f"kept. With no reply the kit goes stale on {n['kit_due']}."]
    elif held:
        k, nxt = held.get("kit") or {}, held.get("next") or {}
        lines += [f"Still open: {k.get('name')} (kit {k.get('id')}, day {held.get('day')} of {tracker.STALE_DAYS}).",
                  f"  Nothing new is nominated while it is open. Reply to this email with one word: "
                  f"{render.REPLY_WORDS}. With no reply it goes stale on {k.get('due')}.",
                  f"  Next in line: {nxt.get('name')} [{nxt.get('severity')} severity]"]
    lines += ["", "What keeps recurring:"]
    lines += [f"  - {t.get('name')} ({len(t.get('hunt_ids') or [])} hunts): {t.get('why_recurring')}"
              for t in result.get("themes") or []]
    return "\n".join(lines)


def run(args, today=None):
    """One roll-up. A nominated query the parser accepts is also run on a local
    Kusto engine (huntagent/kusto.py), in a container of the roll-up's own, and
    then on planted rows there (huntagent/planted.py)."""
    with kusto.session(config.load_columns(), "rollup"):
        return _run(args, today)


def _run(args, today=None):
    started = datetime.now(timezone.utc)
    today = today or datetime.now().date()               # server TZ is America/New_York
    monday = rollup.target_monday(today, args.this_week)
    week, week_label = rollup.week_id(monday), f"week of {monday:%b %d}"
    con = state.connect(config.DB_PATH)

    if not (args.force or args.no_email) and state.rollup_sent(con, week):
        log.info("roll-up for %s already sent; nothing to do (use --force to resend)", week)
        return 0

    live = not args.no_email
    if live:      # one-word replies first, then the 14-day deadline; a preview reads no mail and changes nothing
        replies.sweep(con, today, log)
    held = tracker.holding(con, today)     # one kit is open at a time (huntagent/tracker.py)
    if held and args.force and held["week"] == week:
        held = None                        # a resend of the week that made the open kit replaces it

    first, last = rollup.window(monday)
    hunts = rollup.label(state.hunts_between(con, first, last))
    if not hunts:
        log.info("no hunts between %s and %s; nothing to roll up", first, last)
        return 0

    focus, all_tables = config.load_tables()
    other = all_tables - {t for ts in focus.values() for t in ts}
    columns, pack = config.load_columns(), config.load_hunt_pack()
    stats = rollup.stats(hunts, monday, pack)
    log.info("rolling up %s: %d hunts from %d briefs, %s -> %s (%d this week)", week, stats["n_hunts"],
             stats["n_days"], first, last, len(stats["this_week"]))
    prompt = rollup.build_prompt(today.isoformat(), hunts, monday, pack,
                                 state.past_nominations(con, exclude_week=week), focus, other, fates=tracker.fates(con))

    result, meta, error, issues = None, {}, None, []
    try:
        raw, meta = rollup.ask(prompt)
        result, issues = rollup.check(raw, hunts, all_tables, columns)
        for i in issues:
            log.info("roll-up check: %s", i)
        if held:
            result = rollup.hold(result, held, today)
            log.info("kit %s is still open (day %d of %d): nothing new nominated; next in line '%s'", held["id"],
                     result["held"]["day"], tracker.STALE_DAYS, result["held"]["next"].get("name"))
        else:
            if not args.no_review:    # a second call reads the rule's logic; whatever happens, the roll-up goes out
                try:
                    for note in rollup.review_nomination(result["nomination"], hunts, all_tables, columns):
                        log.info("logic review %s", note)
                except Exception as ex:  # noqa: BLE001
                    log.error("logic review failed: %s: %s", type(ex).__name__, ex)
            for note in rollup.repair_nomination(result["nomination"], hunts, all_tables, columns):
                log.info("query repair %s", note)
            sq = result["nomination"].get("starter_query") or {}
            log.info("query check: %s; engine: %s; nominated query %s%s", kqlparse.status(), kusto.status(),
                     "flagged" if sq.get("warnings") else "clean", ", ran on the engine" if grounding.ran(sq) else "")
            if not args.no_planted:   # enrichment only: it returns a note whatever happens
                log.info("planted rows: %s", rollup.plant_nomination(result["nomination"], hunts, columns,
                                                                     config.load_action_types()))
            sq["paste"], note = kit.paste_copy(sq, columns)     # what the email and the kit give to paste
            log.info("query to paste: %s", note)
            log.info("rule readiness: %s",
                     readiness.verdict_line(result["nomination"].get("readiness")) or "no rule settings")
        log.info("claude ok: %s in %ss (attempt %s), nominated '%s', %d check issue(s)", meta.get("model"),
                 meta.get("seconds"), meta.get("attempt"), (result["nomination"] or {}).get("name"), len(issues))
    except llm.LLMError as ex:
        error = str(ex)
        log.error("claude failed: %s", error)

    nom = result["nomination"] if result else None
    srcs = rollup.sources(nom.get("source_hunt_ids"), hunts) if nom else []
    if nom:   # where the draft lands: a preview must not add to the library
        nom["file"] = ("state/last_nomination.kql" if args.no_email
                       else "library/" + library.nomination_path(week, nom))
    files = None
    if nom:   # the kit (huntagent/kit.py) is an extra: the roll-up goes out without it if it cannot be built
        try:
            where = ("state/" + config.LAST_KIT.name if args.no_email
                     else "kits/" + kit.free_id(config.KITS_DIR, kit.kit_id(week, nom)))
            files = kit.build(week, dict(nom, kit=where), srcs, today)
            nom["kit"], nom["kit_due"] = where, (today + timedelta(days=tracker.STALE_DAYS)).isoformat()
        except Exception as ex:  # noqa: BLE001
            log.error("detection kit not built: %s: %s", type(ex).__name__, ex)
    footer = (f"Window {first} to {last} · {len(hunts)} hunts read"
              + (f" · {meta.get('model')} {meta.get('seconds')}s" if meta else "")
              + (f" · {len(issues)} citation or indicator issue(s) removed" if issues else ""))
    kits = {"counts": tracker.counts(con), "history": tracker.history(con, 6)}
    html = render.rollup_html(week_label, stats, result, hunts, footer, error=error, kits=kits)
    config.LAST_ROLLUP.write_text(html)
    payload = dict(result, week=week, window=[first, last], sources=srcs) if result else {}

    if args.no_email:
        if nom:
            (config.STATE_DIR / "last_nomination.kql").write_text(library.render_nomination(week, nom, srcs)[1])
        if files:
            kit.write_preview(config.LAST_KIT, files)
        state.record_rollup(con, week, started, "dry", nom.get("name") if nom else None, payload)
        log.info("--no-email: wrote %s", config.LAST_ROLLUP)
        return 0

    subject = f"Hunt Roll-up — {week_label}" + (" (numbers only)" if error else "")
    sent_id = mailer.send_html(subject, html, text_version(result, error), trackable=True)
    state.record_rollup(con, week, started, "degraded" if error else "sent", nom.get("name") if nom else None,
                        payload)
    try:   # the email is already out: a kit or tracker problem must not turn the run into a failure
        if files:
            filed = kit.write(config.KITS_DIR, kit.kit_id(week, nom), files)
            tracker.add(con, filed, week, nom.get("name") or filed, today)
            tracker.record_mail(con, sent_id, filed, subject, today)
            log.info("detection kit filed and open: kits/%s", filed)
        elif held and result and result.get("held"):
            tracker.record_mail(con, sent_id, held["id"], subject, today)     # a reply to this reminder counts too
    except Exception as ex:  # noqa: BLE001
        log.error("detection kit not filed: %s: %s", type(ex).__name__, ex)
    if nom:
        try:   # the email is already out: a library problem must not turn the run into a failure
            library.rebuild(con, config.LIBRARY_DIR, all_tables, columns)
        except Exception as ex:  # noqa: BLE001
            log.error("hunt library export failed: %s", ex)
    log.info("roll-up %s for %s", "degraded" if error else "sent", week)
    return 0


def main(argv=None):
    args = parse_args(argv)
    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)s  %(name)s  %(message)s",
                        handlers=[logging.FileHandler(config.LOG_FILE), logging.StreamHandler(sys.stdout)])
    # Its own lock: sharing the daily's would make a brief that starts meanwhile exit as "already running".
    lock = open(config.STATE_DIR / "rollup.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.info("another roll-up holds the lock; exiting")
        return 0
    try:
        return run(args)
    except Exception:  # noqa: BLE001
        tb = traceback.format_exc()
        log.error("roll-up crashed:\n%s", tb)
        if not args.no_email:
            try:
                mailer.send_failure("Hunt Roll-up — run FAILED",
                                    "hunt-agent crashed before the weekly roll-up went out.\n\n" + tb)
            except Exception as ex:  # noqa: BLE001
                log.error("failure email also failed: %s", ex)
        return 1


if __name__ == "__main__":
    sys.exit(main())
