"""One-word replies to the Friday roll-up, read from the mailbox the roll-up is sent from.
The mailbox here is a fake that answers the few IMAP commands the reader uses."""
from datetime import date
from email.message import EmailMessage

import pytest

from huntagent import config, mailer, replies, state, tracker

ME = config.RECIPIENT
SUBJECT = "Hunt Roll-up — week of Dec 21"
D = date(2026, 12, 28)


class Box:
    def __init__(self, messages, folders=(b'(\\HasNoChildren \\All) "/" "[Gmail]/All Mail"', b'(\\HasNoChildren) "/" "INBOX"')):
        self.messages, self.folders, self.calls = messages, list(folders), []

    def list(self):
        return "OK", self.folders

    def select(self, mailbox, readonly=False):
        self.calls.append(("select", mailbox, readonly))
        return "OK", [str(len(self.messages)).encode()]

    def search(self, charset, *criteria):
        self.calls.append(("search", criteria))
        return "OK", [" ".join(str(i + 1) for i in range(len(self.messages))).encode()]

    def fetch(self, num, what):
        self.calls.append(("fetch", what))
        raw = self.messages[int(num) - 1].as_bytes()
        return "OK", [(b"%s (BODY[] {%d}" % (str(num).encode(), len(raw)), raw), b")"]

    def logout(self):
        self.calls.append(("logout",))


def reply(body, mid="<r1@mail.gmail.com>", to="<roll1@hunt-agent.invalid>", sender=ME, subject="Re: " + SUBJECT,
          html=None):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = f"Analyst <{sender}>", ME, subject, mid
    if to:
        m["In-Reply-To"], m["References"] = to, to
    if html is None:
        m.set_content(body)
    else:
        m.set_content(html, subtype="html")
    return m


@pytest.fixture
def con(tmp_path):
    c = state.connect(tmp_path / "t.db")
    tracker.add(c, "k1", "2026-W52", "A", date(2026, 12, 25))
    tracker.record_mail(c, "<roll1@hunt-agent.invalid>", "k1", SUBJECT, date(2026, 12, 25))
    return c


def read(con, *messages, today=D):
    box = Box(list(messages))
    return replies.read(con, today, connect=lambda: box), box


def test_with_no_kit_mail_on_file_the_mailbox_is_never_opened(tmp_path):
    def connect():
        raise AssertionError("no connection expected")
    assert replies.read(state.connect(tmp_path / "t.db"), D, connect=connect) == []


def test_a_one_word_reply_marks_the_kit(con):
    lines, _ = read(con, reply("built\n\nOn Fri, Dec 25, 2026 at 10:21 AM Analyst wrote:\n> Build this next: dropped later"))
    assert lines == ["k1: built"]
    assert tracker.history(con)[0]["state"] == "built" and tracker.history(con)[0]["state_date"] == "2026-12-28"


def test_a_reply_is_acted_on_once(con):
    msg = reply("dropped")
    read(con, msg)
    tracker.mark(con, "k1", "open", D)                      # the analyst undoes it with the server command
    lines, _ = read(con, msg, today=date(2026, 12, 29))
    assert lines == [] and tracker.open_kit(con)["id"] == "k1"


def test_the_mailbox_is_opened_read_only_and_searched_narrowly(con):
    _, box = read(con, reply("built"))
    assert ("select", '"[Gmail]/All Mail"', True) in box.calls
    criteria = next(c[1] for c in box.calls if c[0] == "search")
    assert criteria == ("SINCE", "11-Dec-2026", "FROM", f'"{ME}"', "SUBJECT", '"Hunt Roll-up"')
    assert ("fetch", "(BODY.PEEK[])") in box.calls and box.calls[-1] == ("logout",)


def test_without_an_all_mail_folder_the_inbox_is_read(con):
    box = Box([reply("built")], folders=[b'(\\HasNoChildren) "/" "INBOX"'])
    replies.read(con, D, connect=lambda: box)
    assert ("select", "INBOX", True) in box.calls and tracker.history(con)[0]["state"] == "built"


def test_a_reply_is_matched_by_subject_when_the_mail_service_changed_the_message_id(con):
    lines, _ = read(con, reply("later", to="<CAG-something@mail.gmail.com>"))
    assert lines == ["k1: kept open until 2027-01-11"]


def test_a_reply_to_a_later_reminder_reaches_the_same_kit(con):
    tracker.record_mail(con, "<roll2@hunt-agent.invalid>", "k1", "Hunt Roll-up — week of Dec 28", date(2027, 1, 1))
    lines, _ = read(con, reply("built", to="<roll2@hunt-agent.invalid>", subject="Re: Hunt Roll-up — week of Dec 28"),
                    today=date(2027, 1, 4))
    assert lines == ["k1: built"]


def test_the_roll_up_itself_is_not_a_reply_whatever_its_first_word(con):
    lines, _ = read(con, reply("Built-in tools keep recurring.", to=None, subject=SUBJECT, mid="<other@x>"))
    assert lines == [] and tracker.open_kit(con)


def test_mail_from_anyone_else_is_ignored(con):
    lines, _ = read(con, reply("built", sender="someone@example.com"))
    assert lines == [] and tracker.open_kit(con)


def test_a_reply_in_another_thread_is_ignored(con):
    lines, _ = read(con, reply("built", to="<unrelated@x>", subject="Re: Hunt Roll-up plans for the new year"))
    assert lines == [] and tracker.open_kit(con)


@pytest.mark.parametrize("body, state_after", [
    ("Built, thanks!", "built"), ("  LATER  ", "open"), ("dropped.", "dropped"), ("> built", "open"),
    ("built-in checks first", "open"), ("I built it", "open"), ("", "open"), ("builtin", "open")])
def test_only_a_reply_that_starts_with_one_of_the_three_words_counts(con, body, state_after):
    read(con, reply(body))
    assert tracker.history(con)[0]["state"] == state_after


def test_a_reason_typed_after_the_word_is_never_stored(con):
    lines, _ = read(con, reply("Dropped - far too noisy on the SCCM servers in prod"))
    assert lines == ["k1: dropped"]
    dump = "\n".join(con.iterdump())
    assert "noisy" not in dump and "SCCM" not in dump


def test_an_html_only_reply_is_read(con):
    lines, _ = read(con, reply(None, html="<div dir='ltr'>built</div><br><div class='gmail_quote'>On Fri ... later</div>"))
    assert lines == ["k1: built"]


def test_a_mailbox_that_cannot_be_reached_costs_nothing(con):
    def connect():
        raise OSError("imap.gmail.com: timed out")
    lines = replies.read(con, D, connect=connect)
    assert lines == ["kit replies not read: OSError: imap.gmail.com: timed out"] and tracker.open_kit(con)


def test_a_trackable_email_is_sent_with_a_message_id_and_the_daily_brief_is_sent_as_before(monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "_send", sent.append)
    mid = mailer.send_html("Hunt Roll-up — week of Dec 21", "<p>x</p>", "x", trackable=True)
    assert mid == sent[0]["Message-ID"] and mid.startswith("<") and mid.endswith("@hunt-agent.invalid>")
    assert mailer.send_html("Hunt Brief", "<p>x</p>", "x") is None and sent[1]["Message-ID"] is None


def test_the_sweep_reads_replies_then_lets_kits_past_their_fourteen_days_go_stale(con):
    import logging
    seen = []

    class Log(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())
    log = logging.getLogger("test_sweep")
    log.addHandler(Log())
    log.setLevel(logging.INFO)
    box = Box([reply("later")])
    replies.sweep(con, date(2027, 1, 8), log, connect=lambda: box)      # day 14: without the reply it would go stale
    assert tracker.open_kit(con)["due"] == "2027-01-22"
    assert seen == ["kit reply: k1: kept open until 2027-01-22"]
    replies.sweep(con, date(2027, 1, 22), log, connect=lambda: Box([]))
    assert tracker.open_kit(con) is None and "kit k1 went stale: no word in 14 days" in seen[-1]
