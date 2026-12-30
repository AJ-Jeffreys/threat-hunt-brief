"""One-word replies to the Friday roll-up.

The analyst answers the roll-up email with `built`, `dropped` or `later`
(huntagent/tracker.py). The next run looks in the mailbox the roll-up was sent
from, which is the only mail hunt-agent ever reads, and it reads as little as
it can:

  - the mailbox is opened read-only, and messages are fetched without being
    marked as read;
  - the search asks only for recent mail from the analyst's own address whose
    subject says "Hunt Roll-up";
  - a message counts only if it is a reply (it has In-Reply-To) to a roll-up
    on file, matched by Message-ID or else by subject;
  - of that reply, the first word of the first line is looked at, and it must
    be one of the three. Nothing else in it is kept: no model reads it, it goes
    into no prompt, and the database gets the word and the day.

A From address can be forged, so the worst a stranger can do with this is flip
one kit's state word; the next roll-up shows the state, and
`python3 tools/kit.py mark <kit> open` puts it back.
"""

import email
import email.policy
import html
import imaplib
import re
import ssl
from datetime import timedelta
from email.utils import parseaddr

from . import mailer, tracker
from .config import RECIPIENT

HOST = "imap.gmail.com"
TIMEOUT = 60
LOOKBACK_DAYS = 17            # a kit lives 14 days; replies older than this were read by an earlier run
SUBJECT = "Hunt Roll-up"      # every roll-up's subject starts with it (run_rollup.py)
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_WORD = re.compile(r"\s*([A-Za-z]+)(?=$|[\s.,!:;])")
_IDS = re.compile(r"<[^<>\s]+>")
_PREFIX = re.compile(r"^(?:\s*(?:re|fw|fwd)\s*:\s*)+", re.I)
_LIST = re.compile(rb'\((?P<flags>[^)]*)\)\s+(?:"[^"]*"|NIL)\s+(?P<name>.+)')


def _connect():
    sender, password = mailer._creds()
    box = imaplib.IMAP4_SSL(HOST, 993, ssl_context=ssl.create_default_context(), timeout=TIMEOUT)
    box.login(sender, password)
    return box


def _all_mail(box):
    """The folder that holds every message (Gmail flags it \\All, whatever its name), else INBOX.
    A reply the analyst has archived is then still found."""
    try:
        _status, lines = box.list()
    except Exception:  # noqa: BLE001
        return "INBOX"
    for line in lines or []:
        m = _LIST.match(line if isinstance(line, bytes) else str(line).encode())
        if m and b"\\All" in m.group("flags").split():
            name = m.group("name").decode("utf-8", "replace").strip()
            return name if name.startswith('"') else f'"{name}"'
    return "INBOX"


def _subject(text):
    return " ".join(_PREFIX.sub("", str(text or "")).split()).casefold()


def first_word(msg):
    """The word a reply opens with, if it is one the tracker takes; else None."""
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is None:
        return None
    text = part.get_content()
    if part.get_content_type() == "text/html":
        text = html.unescape(re.sub(r"<[^>]+>", "", re.sub(r"(?i)<br\s*/?>|</(?:div|p|li|tr|h\d)>", "\n", text)))
    for line in str(text).splitlines():
        if not line.strip():
            continue
        m = _WORD.match(line)
        word = m.group(1).lower() if m else None
        return word if word in tracker.WORDS else None
    return None


def _read(con, today, connect):
    mails = tracker.mail(con)
    if not mails:
        return []
    ours = {m["message_id"] for m in mails if m["message_id"]}
    by_id = {m["message_id"]: m["kit_id"] for m in mails if m["message_id"]}
    by_subject = {_subject(m["subject"]): m["kit_id"] for m in mails}
    since = today - timedelta(days=LOOKBACK_DAYS)
    lines = []
    box = (connect or _connect)()
    try:
        box.select(_all_mail(box), readonly=True)
        _status, found = box.search(None, "SINCE", f"{since.day:02d}-{_MONTHS[since.month - 1]}-{since.year}",
                                    "FROM", f'"{RECIPIENT}"', "SUBJECT", f'"{SUBJECT}"')
        for num in (found[0] or b"").split() if found else []:
            _status, data = box.fetch(num.decode(), "(BODY.PEEK[])")
            raw = next((part[1] for part in data or [] if isinstance(part, tuple)), None)
            if not raw:
                continue
            msg = email.message_from_bytes(raw, policy=email.policy.default)
            mid = str(msg["Message-ID"] or "").strip()
            if not mid or mid in ours or not msg["In-Reply-To"] or tracker.seen(con, mid):
                continue
            if parseaddr(str(msg["From"] or ""))[1].casefold() != RECIPIENT.casefold():
                continue
            cited = _IDS.findall(f"{msg['In-Reply-To']} {msg['References'] or ''}")
            kit_id = next((by_id[c] for c in reversed(cited) if c in by_id), None) or by_subject.get(_subject(msg["Subject"]))
            word = first_word(msg) if kit_id else None
            if not word:
                continue
            lines.append(tracker.mark(con, kit_id, word, today))
            tracker.remember(con, mid, kit_id, word, today)
    finally:
        try:
            box.logout()
        except Exception:  # noqa: BLE001
            pass
    return lines


def read(con, today, connect=None):
    """Apply the one-word replies that have arrived -> one line per reply acted on.
    Never raises: a mailbox that cannot be read costs the run nothing."""
    try:
        return _read(con, today, connect)
    except Exception as ex:  # noqa: BLE001
        return [f"kit replies not read: {type(ex).__name__}: {ex}"[:300]]


def sweep(con, today, log, connect=None):
    """What a live run does first: act on the replies that have come in, then let open kits
    past their 14 days go stale. A reply read today therefore counts before the deadline does."""
    for line in read(con, today, connect):
        log.info("kit reply: %s", line)
    for kit in tracker.expire(con, today):
        log.info("kit %s went stale: no word in %d days", kit["id"], tracker.STALE_DAYS)
