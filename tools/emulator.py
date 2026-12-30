#!/usr/bin/env python3
"""The Kusto emulator behind the "run it" stage of the query check (huntagent/kusto.py).

    python3 tools/emulator.py          is Docker here, is the pinned image here, and how to get it
    python3 tools/emulator.py --try    start it, create the Defender tables, run three queries, remove it

A run never downloads the image: pull it yourself, once, and again after
changing IMAGE in huntagent/kusto.py. It is about 1.2 GB to download and
4.7 GB on disk. The container only starts with ACCEPT_EULA=Y, so pulling and
running it means you accept Microsoft's licence terms for the emulator
(https://aka.ms/adx.emulator.license): your own devices, no live operating
environment, no commercial, non-profit or revenue-generating use, no
published benchmarks.
"""

import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from huntagent import config, kusto  # noqa: E402

TRIES = [("a query that should run", "DeviceProcessEvents | where Timestamp > ago(1d) | summarize count() by DeviceName",
          True),
         ("a column that does not exist", "DeviceProcessEvents | where NoSuchColumn == 1", False),
         ("a regex the engine cannot compile", 'DeviceProcessEvents | where FileName matches regex "^(?!svchost)"', False)]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not shutil.which("docker"):
        print("Docker is not installed: the query check stops at Microsoft's KQL parser.")
        return 1
    if not kusto.available():
        print(f"The emulator image is not on this machine. To get it (see the licence note in this file):\n\n"
              f"  docker pull {kusto.IMAGE}\n")
        return 1
    print(f"Docker and the pinned emulator image are here.\n  {kusto.IMAGE}")
    if "--try" not in argv:
        print("Run with --try to start it and execute three test queries.")
        return 0
    columns, started = config.load_columns(), time.time()
    engine = kusto.Engine(name=f"{kusto.NAME}-try")
    try:
        if not engine.start(columns):
            print(f"It did not start: {engine.broken}")
            return 1
        print(f"Up in {time.time() - started:.1f}s: {engine.status()}, {len(columns)} tables created.")
        ok = True
        for label, kql, should_run in TRIES:
            answer = engine.run(kql)
            ran = answer is not None and answer["error"] is None
            ok &= ran == should_run
            print(f"  {'as expected' if ran == should_run else 'UNEXPECTED'}: {label} -> "
                  + ("ran, returns " + ", ".join(answer["columns"]) if ran else (answer or {}).get("error", "no answer")))
    finally:
        engine.stop()
    print("Container removed.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
