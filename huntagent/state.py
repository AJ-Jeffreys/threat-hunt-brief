"""SQLite state: run ledger (idempotency + collection window), hypothesis
history (so Claude can be told what it already proposed; also the source for
the hunt library and the Friday roll-up), the roll-up ledger, and the tables
of the build tracker (huntagent/tracker.py)."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    run_date TEXT NOT NULL,            -- local YYYY-MM-DD
    started_at TEXT NOT NULL,          -- UTC ISO
    window_since TEXT,                 -- UTC ISO: intel collected from here...
    window_until TEXT,                 -- ...to here
    status TEXT NOT NULL,              -- sent | degraded | failed | dry
    bundle_chars INTEGER,
    llm_seconds REAL,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY,
    run_date TEXT NOT NULL,
    rank INTEGER,
    title TEXT,
    hypothesis TEXT,
    attack_ids TEXT,                   -- json list
    tables TEXT,                       -- json list
    priority TEXT,
    payload TEXT                       -- full json as emailed
);
CREATE TABLE IF NOT EXISTS vt_cache (
    ioc_key TEXT PRIMARY KEY,          -- "<file|domain|ip|url>:<value>"
    fetched_at TEXT NOT NULL,          -- UTC ISO
    status TEXT NOT NULL,              -- ok | not_found (skips/errors are never cached)
    summary TEXT                       -- json
);
CREATE TABLE IF NOT EXISTS rollups (
    id INTEGER PRIMARY KEY,
    week TEXT NOT NULL,                -- ISO week, e.g. 2026-W52
    created_at TEXT NOT NULL,          -- UTC ISO
    status TEXT NOT NULL,              -- sent | degraded | dry | failed
    nomination TEXT,                   -- name of the detection nominated (NULL if none)
    payload TEXT                       -- full json as emailed
);
CREATE TABLE IF NOT EXISTS kits (       -- the build tracker (huntagent/tracker.py): a state word and dates, nothing else
    id TEXT PRIMARY KEY,               -- the kit's folder under kits/
    week TEXT NOT NULL,
    name TEXT NOT NULL,
    created TEXT NOT NULL,             -- local YYYY-MM-DD its roll-up went out
    state TEXT NOT NULL,               -- open | built | dropped | stale | replaced
    state_date TEXT NOT NULL,          -- local date the state last changed
    due TEXT NOT NULL                  -- local date an open kit goes stale without a word
);
CREATE TABLE IF NOT EXISTS kit_mail (   -- the roll-up emails a one-word reply can answer
    key TEXT PRIMARY KEY,              -- the Message-ID, or a made-up key when the mailer gave none
    message_id TEXT,
    kit_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    sent TEXT NOT NULL                 -- local date
);
CREATE TABLE IF NOT EXISTS kit_replies (-- replies already acted on: which mail, the word, the day; never its text
    message_id TEXT PRIMARY KEY,
    kit_id TEXT NOT NULL,
    word TEXT NOT NULL,
    seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_runs_date ON runs(run_date);
CREATE INDEX IF NOT EXISTS ix_hyp_date ON hypotheses(run_date);
"""

DELIVERED = ("sent", "degraded")


def connect(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    return con


def already_delivered(con, run_date):
    q = f"SELECT 1 FROM runs WHERE run_date=? AND status IN ({','.join('?' * len(DELIVERED))}) LIMIT 1"
    return con.execute(q, (run_date, *DELIVERED)).fetchone() is not None


def window_start(con, now, min_hours=24, max_hours=14 * 24):
    """Collect intel since the last delivered run, clamped to [min, max] hours.
    Monday's run therefore covers Fri 10:00 -> Mon 10:00 (72h). After an outage
    the window covers the whole gap, up to 14 days (the Dec 2026 outage lost six
    days under the old 96h cap). Not every source reaches that far: ThreatFox
    returns 7 days at most and OTX the newest 80 pulses; each says so in its
    SourceResult.partial, which goes into the prompt and the email footer. The
    bundle caps keep a long window inside the prompt."""
    row = con.execute(
        f"SELECT window_until FROM runs WHERE status IN ({','.join('?' * len(DELIVERED))}) "
        "AND window_until IS NOT NULL ORDER BY id DESC LIMIT 1", DELIVERED).fetchone()
    lo, hi = now - timedelta(hours=max_hours), now - timedelta(hours=min_hours)
    if not row:
        return hi
    last = datetime.fromisoformat(row["window_until"])
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    return max(lo, min(hi, last))


def missed_weekdays(last_date, today):
    """Weekday briefs lost between the last delivered run and today (0 on a
    normal day or weekend). More than 0 makes today's a catch-up brief."""
    return sum(1 for i in range(1, (today - last_date).days)
               if (last_date + timedelta(days=i)).weekday() < 5)


def record_run(con, run_date, started_at, status, since=None, until=None,
               bundle_chars=None, llm_seconds=None, notes=""):
    con.execute(
        "INSERT INTO runs (run_date, started_at, window_since, window_until, status, bundle_chars, llm_seconds, notes) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (run_date, started_at.isoformat(), since.isoformat() if since else None,
         until.isoformat() if until else None, status, bundle_chars, llm_seconds, notes[:2000]))
    con.commit()


def save_hypotheses(con, run_date, hyps):
    for h in hyps:
        con.execute(
            "INSERT INTO hypotheses (run_date, rank, title, hypothesis, attack_ids, tables, priority, payload) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (run_date, h.get("rank"), h.get("title"), h.get("hypothesis"),
             json.dumps([a.get("id") for a in h.get("attack", [])]), json.dumps(h.get("tables", [])),
             h.get("priority"), json.dumps(h)))
    con.commit()


def recent_hypotheses(con, today, days=21):
    cutoff = (datetime.fromisoformat(today) - timedelta(days=days)).date().isoformat()
    rows = con.execute(
        "SELECT run_date, title, attack_ids FROM hypotheses WHERE run_date >= ? AND run_date < ? "
        "ORDER BY run_date DESC, rank", (cutoff, today)).fetchall()
    return [{"date": r["run_date"], "title": r["title"], "attack": json.loads(r["attack_ids"] or "[]")} for r in rows]


def hunts_between(con, start, end):
    """Emailed hunts with start <= run_date <= end (ISO dates), oldest first:
    each stored payload plus its `run_date`. A day resent with --force keeps
    only its last send."""
    rows = con.execute("SELECT run_date, rank, payload FROM hypotheses WHERE run_date >= ? AND run_date <= ? "
                       "ORDER BY id", (start, end)).fetchall()
    latest = {(r["run_date"], r["rank"]): dict(json.loads(r["payload"]), run_date=r["run_date"]) for r in rows}
    return [latest[k] for k in sorted(latest, key=lambda k: (k[0], k[1] or 0))]


def rollup_sent(con, week):
    q = f"SELECT 1 FROM rollups WHERE week=? AND status IN ({','.join('?' * len(DELIVERED))}) LIMIT 1"
    return con.execute(q, (week, *DELIVERED)).fetchone() is not None


def record_rollup(con, week, created_at, status, nomination, payload):
    con.execute("INSERT INTO rollups (week, created_at, status, nomination, payload) VALUES (?,?,?,?,?)",
                (week, created_at.isoformat(), status, nomination, json.dumps(payload)))
    con.commit()


def past_nominations(con, limit=12, exclude_week=None):
    """Detections already nominated in emailed roll-ups, newest week first, one per week
    (a week resent with --force counts as its last send). `exclude_week` leaves out the
    week being rolled up, so a resend is not steered away from its own first choice."""
    rows = con.execute("SELECT week, nomination FROM rollups WHERE status='sent' AND nomination IS NOT NULL "
                       "ORDER BY id").fetchall()
    latest = {r["week"]: r["nomination"] for r in rows if r["week"] != exclude_week}
    return [{"week": w, "name": latest[w]} for w in sorted(latest, reverse=True)][:limit]


def sent_rollups(con):
    """Emailed roll-ups that nominated a detection, oldest week first, with what was
    emailed. A week resent with --force keeps only its last send."""
    rows = con.execute("SELECT week, payload FROM rollups WHERE status='sent' AND nomination IS NOT NULL "
                       "ORDER BY id").fetchall()
    latest = {r["week"]: {"week": r["week"], "payload": json.loads(r["payload"] or "{}")} for r in rows}
    return [latest[w] for w in sorted(latest)]
