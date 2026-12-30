"""The build tracker: what became of each detection kit.

A kit is open from the Friday it is emailed until the analyst says `built` or
`dropped`, or until 14 days pass without a word and it goes stale. One kit is
open at a time: while one is, the roll-up nominates nothing new, so the list
of things to build never grows faster than they are built. `later` buys an
open kit another 14 days.

One-way by design. The tracker records what the analyst said about their own
kit, as one word and a date. It never asks why, never stores a reason, a count
or anything a tenant returned, and nothing in hunt-agent reads a tenant.
"""

from datetime import date, timedelta

STALE_DAYS = 14
WORDS = ("built", "dropped", "later")          # what a reply may say
OPEN, STALE, REPLACED = "open", "stale", "replaced"
_ORDER = ("built", "dropped", STALE, OPEN)     # how the counts are listed; a replaced kit is not counted


def _iso(d):
    return d.isoformat() if isinstance(d, date) else str(d)


def _due(today):
    return (today + timedelta(days=STALE_DAYS)).isoformat()


def _one(con, kit_id):
    row = con.execute("SELECT * FROM kits WHERE id=?", (kit_id,)).fetchone()
    return dict(row) if row else None


def open_kit(con):
    """The kit that holds the slot, or None."""
    row = con.execute("SELECT * FROM kits WHERE state=? ORDER BY created DESC, rowid DESC LIMIT 1", (OPEN,)).fetchone()
    return dict(row) if row else None


def holding(con, today):
    """The open kit, unless it is due today or earlier. Reads only, so a preview can ask."""
    kit = open_kit(con)
    return kit if kit and kit["due"] > _iso(today) else None


def add(con, kit_id, week, name, today):
    """A kit whose roll-up has just gone out. A kit still open (a forced resend) is replaced by it."""
    con.execute("UPDATE kits SET state=?, state_date=? WHERE state=?", (REPLACED, _iso(today), OPEN))
    con.execute("INSERT INTO kits (id, week, name, created, state, state_date, due) VALUES (?,?,?,?,?,?,?)",
                (kit_id, week, name, _iso(today), OPEN, _iso(today), _due(today)))
    con.commit()


def expire(con, today):
    """Open kits whose 14 days are up go stale -> the kits that did."""
    rows = [dict(r) for r in con.execute("SELECT * FROM kits WHERE state=? AND due<=?", (OPEN, _iso(today)))]
    con.execute("UPDATE kits SET state=?, state_date=? WHERE state=? AND due<=?", (STALE, _iso(today), OPEN, _iso(today)))
    con.commit()
    return rows


def mark(con, kit_id, word, today):
    """Apply one word to a kit -> a line saying what happened. `built` and `dropped` close it,
    whatever state it was in. `later` (and `open`, the server command's undo) keeps or puts it
    open for another 14 days, unless another kit holds the slot."""
    word = str(word or "").strip().lower()
    kit = _one(con, kit_id)
    if not kit:
        return f"{kit_id}: no kit by that name"
    if word in ("built", "dropped"):
        con.execute("UPDATE kits SET state=?, state_date=? WHERE id=?", (word, _iso(today), kit_id))
        con.commit()
        return f"{kit_id}: {word}"
    if word in ("later", OPEN):
        other = open_kit(con)
        if other and other["id"] != kit_id:
            return f"{kit_id}: not reopened, another kit is open ({other['id']})"
        con.execute("UPDATE kits SET state=?, state_date=?, due=? WHERE id=?", (OPEN, _iso(today), _due(today), kit_id))
        con.commit()
        return f"{kit_id}: kept open until {_due(today)}"
    return f"{kit_id}: '{word[:20]}' is not a word the tracker takes ({', '.join(WORDS)})"


def history(con, limit=8):
    """Kits, newest first."""
    return [dict(r) for r in con.execute("SELECT * FROM kits ORDER BY created DESC, rowid DESC LIMIT ?", (limit,))]


def counts(con):
    """{state: number of kits}, in the order built, dropped, stale, open; states with none are left out."""
    found = dict(con.execute("SELECT state, COUNT(*) FROM kits GROUP BY state").fetchall())
    return {s: found[s] for s in _ORDER if found.get(s)}


def fates(con):
    """{week: what became of that week's kit}, for telling the model which nominations were built."""
    rows = con.execute("SELECT week, state FROM kits WHERE state<>? ORDER BY created, rowid", (REPLACED,)).fetchall()
    return {r["week"]: r["state"] for r in rows}


def day(kit, today):
    """How many days a kit has been open."""
    return (today - date.fromisoformat(kit["created"])).days


def record_mail(con, message_id, kit_id, subject, today):
    """A roll-up email that a reply can answer: the kit's own, or a later reminder of it."""
    key = message_id or f"no-id:{kit_id}:{_iso(today)}"
    con.execute("INSERT OR REPLACE INTO kit_mail (key, message_id, kit_id, subject, sent) VALUES (?,?,?,?,?)",
                (key, message_id, kit_id, subject, _iso(today)))
    con.commit()


def mail(con):
    """Those emails, oldest first."""
    return [dict(r) for r in con.execute("SELECT message_id, kit_id, subject, sent FROM kit_mail ORDER BY sent, rowid")]


def seen(con, message_id):
    return con.execute("SELECT 1 FROM kit_replies WHERE message_id=?", (message_id,)).fetchone() is not None


def remember(con, message_id, kit_id, word, today):
    """A reply that was acted on: its id (so it is acted on once), the word and the day. Not its text."""
    con.execute("INSERT OR REPLACE INTO kit_replies (message_id, kit_id, word, seen) VALUES (?,?,?,?)",
                (message_id, kit_id, word, _iso(today)))
    con.commit()
