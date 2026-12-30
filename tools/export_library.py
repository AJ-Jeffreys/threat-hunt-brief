#!/usr/bin/env python3
"""Rebuild library/ (one .kql per emailed hunt and per nominated detection, plus INDEX.md) from state/hunt.db.

The daily run does this itself after every brief; run it by hand after
deleting the folder or changing how the files are written:

    python3 tools/export_library.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from huntagent import config, kqlparse, kusto, library, state  # noqa: E402


def main():
    con = state.connect(config.DB_PATH)
    _, all_tables = config.load_tables()
    columns = config.load_columns()
    with kusto.session(columns, "library"):      # files say how far each query got: parsed, or run on empty tables
        n = library.rebuild(con, config.LIBRARY_DIR, all_tables, columns)
    print(f"query check: {kqlparse.status()}; engine: {kusto.status()}")
    print(f"{n} hunts with a starter query, {len(state.sent_rollups(con))} nominated detection(s) "
          f"-> {config.LIBRARY_DIR}/INDEX.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
