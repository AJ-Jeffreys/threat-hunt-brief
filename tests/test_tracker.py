"""The build tracker: what became of each kit. It holds a state word and dates, nothing else."""
from datetime import date

from huntagent import state, tracker

D = date(2026, 12, 25)


def con(tmp_path):
    return state.connect(tmp_path / "t.db")


def test_a_new_kit_is_open_and_due_in_fourteen_days(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "2026-W52_a", "2026-W52", "A", D)
    k = tracker.open_kit(c)
    assert (k["id"], k["state"], k["created"], k["due"]) == ("2026-W52_a", "open", "2026-12-25", "2027-01-08")
    assert tracker.holding(c, date(2027, 1, 1))["id"] == "2026-W52_a"


def test_no_kit_means_nothing_is_held(tmp_path):
    c = con(tmp_path)
    assert tracker.open_kit(c) is None and tracker.holding(c, D) is None


def test_an_open_kit_goes_stale_on_its_due_date_and_frees_the_slot(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "2026-W52_a", "2026-W52", "A", D)
    assert tracker.expire(c, date(2027, 1, 7)) == []
    assert tracker.holding(c, date(2027, 1, 8)) is None            # a preview sees it as free without writing
    assert tracker.open_kit(c)["state"] == "open"
    gone = tracker.expire(c, date(2027, 1, 8))
    assert [k["id"] for k in gone] == ["2026-W52_a"] and tracker.open_kit(c) is None
    assert tracker.history(c)[0]["state"] == "stale" and tracker.history(c)[0]["state_date"] == "2027-01-08"


def test_built_and_dropped_close_a_kit(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "k1", "2026-W52", "A", D)
    assert tracker.mark(c, "k1", "built", date(2026, 12, 30)) == "k1: built"
    assert tracker.open_kit(c) is None
    k = tracker.history(c)[0]
    assert (k["state"], k["state_date"]) == ("built", "2026-12-30")
    tracker.add(c, "k2", "2026-W53", "B", date(2027, 1, 1))
    assert tracker.mark(c, "k2", "Dropped", date(2027, 1, 2)) == "k2: dropped"


def test_later_keeps_a_kit_open_for_another_fourteen_days(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "k1", "2026-W52", "A", D)
    assert tracker.mark(c, "k1", "later", date(2027, 1, 5)) == "k1: kept open until 2027-01-19"
    assert tracker.expire(c, date(2027, 1, 8)) == [] and tracker.open_kit(c)["due"] == "2027-01-19"


def test_a_stale_kit_can_still_be_closed_or_reopened_when_the_slot_is_free(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "k1", "2026-W52", "A", D)
    tracker.expire(c, date(2027, 1, 8))
    assert tracker.mark(c, "k1", "later", date(2027, 1, 9)) == "k1: kept open until 2027-01-23"
    tracker.expire(c, date(2027, 1, 23))
    tracker.add(c, "k2", "2027-W04", "B", date(2027, 1, 29))
    assert "another kit is open" in tracker.mark(c, "k1", "later", date(2027, 1, 30))
    assert tracker.mark(c, "k1", "built", date(2027, 1, 30)) == "k1: built"      # late, but true
    assert tracker.open_kit(c)["id"] == "k2"


def test_an_unknown_word_or_kit_changes_nothing(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "k1", "2026-W52", "A", D)
    assert "not a word" in tracker.mark(c, "k1", "noisy in prod", D)
    assert "no kit" in tracker.mark(c, "nope", "built", D)
    assert tracker.open_kit(c)["state"] == "open"


def test_open_undoes_a_wrong_mark_when_nothing_else_is_open(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "k1", "2026-W52", "A", D)
    tracker.mark(c, "k1", "dropped", D)
    assert tracker.mark(c, "k1", "open", date(2026, 12, 26)) == "k1: kept open until 2027-01-09"
    assert tracker.open_kit(c)["id"] == "k1"


def test_a_second_kit_replaces_one_that_is_still_open(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "k1", "2026-W52", "A", D)
    tracker.add(c, "k1-2", "2026-W52", "A again", D)             # a forced resend of the same week
    assert tracker.open_kit(c)["id"] == "k1-2"
    assert {k["id"]: k["state"] for k in tracker.history(c)} == {"k1": "replaced", "k1-2": "open"}


def test_counts_and_fates_by_week(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "k1", "2026-W50", "A", date(2026, 12, 11))
    tracker.mark(c, "k1", "built", date(2026, 12, 15))
    tracker.add(c, "k2", "2026-W51", "B", date(2026, 12, 18))
    tracker.expire(c, date(2027, 1, 1))
    tracker.add(c, "k3", "2026-W53", "C", date(2027, 1, 1))
    assert tracker.counts(c) == {"built": 1, "stale": 1, "open": 1}
    assert tracker.fates(c) == {"2026-W50": "built", "2026-W51": "stale", "2026-W53": "open"}
    assert [k["id"] for k in tracker.history(c)] == ["k3", "k2", "k1"]
    assert tracker.day(tracker.open_kit(c), date(2027, 1, 8)) == 7


def test_mail_and_replies_are_remembered_by_message_id(tmp_path):
    c = con(tmp_path)
    tracker.add(c, "k1", "2026-W52", "A", D)
    tracker.record_mail(c, "<m1@x>", "k1", "Hunt Roll-up — week of Dec 21", D)
    tracker.record_mail(c, "<m1@x>", "k1", "Hunt Roll-up — week of Dec 21", D)        # twice is harmless
    tracker.record_mail(c, None, "k1", "Hunt Roll-up — week of Dec 28", date(2027, 1, 1))   # the mailer gave no id
    assert [(m["message_id"], m["kit_id"]) for m in tracker.mail(c)][0] == ("<m1@x>", "k1")
    assert len(tracker.mail(c)) == 2
    assert not tracker.seen(c, "<r1@x>")
    tracker.remember(c, "<r1@x>", "k1", "built", D)
    assert tracker.seen(c, "<r1@x>")
    stored = c.execute("SELECT * FROM kit_replies").fetchall()
    assert [tuple(r) for r in stored] == [("<r1@x>", "k1", "built", "2026-12-25")]     # the word and the day, no text
