#!/usr/bin/env python3
"""Detection kits: what Friday's roll-up files for the one detection it says to build next.

    python3 tools/kit.py list                    every kit and what became of it
    python3 tools/kit.py test <kit>              re-run the kit's stored test rows against its rule.kql
    python3 tools/kit.py mark <kit> <word>       built | dropped | later, as a reply to the email would; open undoes

<kit> is a folder name under kits/ (see `list`), or a path such as
state/last_kit, where a --no-email preview leaves its kit.

`test` needs the Kusto emulator (tools/emulator.py). It answers one question:
does the query in the folder still return, for the rows that were planted on
the day, what it returned then. Edit rule.kql and run it again to see whether a
tuning change still catches the planted attack and still leaves the benign
lookalike alone. The rows are synthetic: this says nothing about how noisy the
rule is on real data.

`mark` stores the word and today's date, nothing else (huntagent/tracker.py).
"""

import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from huntagent import config, kit, kusto, state, tracker  # noqa: E402

USAGE = __doc__.split("\n\n")[1]


def _folder(name):
    """A kit id under kits/, or a path to a kit folder -> the folder, or None."""
    for folder in (config.KITS_DIR / name, Path(name)):
        if folder.is_dir():
            return folder
    return None


def show(con, today):
    kits = tracker.history(con, limit=200)
    if not kits:
        print("No kits yet. Friday's roll-up files the first one.")
        return 0
    for k in kits:
        when = (f"day {tracker.day(k, today)} of {tracker.STALE_DAYS}, stale on {k['due']}" if k["state"] == tracker.OPEN
                else f"since {k['state_date']}")
        print(f"{k['id']}\n    {k['name']}\n    {k['state']} ({when}); sent {k['created']}")
    return 0


def test(name):
    folder = _folder(name)
    if not folder:
        print(f"no kit folder '{name}' (looked in {config.KITS_DIR} and at that path)")
        return 2
    with kusto.session(config.load_columns(), "kit"):
        ok, lines = kit.retest(folder, config.load_columns())
    print(f"{folder}")
    for line in lines:
        print(f"  {line}")
    if ok is None:
        return 2
    print("Same result as on the day (synthetic rows: this says nothing about noise on real data)." if ok
          else "DIFFERENT from the day the kit was made: the query no longer treats the planted rows the same way.")
    return 0 if ok else 1


def mark(con, kit_id, word, today):
    line = tracker.mark(con, kit_id, word, today)
    print(line)
    return 0 if line in (f"{kit_id}: {word.lower()}",) or "kept open until" in line else 1


def main(argv=None, today=None):
    argv = sys.argv[1:] if argv is None else argv
    today = today or datetime.now().date()
    if argv[:1] == ["list"] and len(argv) == 1:
        return show(state.connect(config.DB_PATH), today)
    if argv[:1] == ["test"] and len(argv) == 2:
        return test(argv[1])
    if argv[:1] == ["mark"] and len(argv) == 3:
        return mark(state.connect(config.DB_PATH), argv[1], argv[2], today)
    print(USAGE)
    return 2


if __name__ == "__main__":
    sys.exit(main())
