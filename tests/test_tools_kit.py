"""tools/kit.py: list the kits, re-run a kit's stored test, set a kit's state by hand."""
import importlib.util
import json
from datetime import date
from pathlib import Path

import pytest

from huntagent import config, kit, state, tracker

spec = importlib.util.spec_from_file_location("kit_tool", Path(__file__).resolve().parent.parent / "tools" / "kit.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

D = date(2026, 12, 25)


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "hunt.db")
    monkeypatch.setattr(config, "KITS_DIR", tmp_path / "kits")
    monkeypatch.setattr(config, "LAST_KIT", tmp_path / "last_kit")
    con = state.connect(config.DB_PATH)
    tracker.add(con, "2026-W52_a", "2026-W52", "Shell from IIS", D)
    folder = tmp_path / "kits" / "2026-W52_a"
    folder.mkdir(parents=True)
    (folder / "rule.kql").write_text("DeviceProcessEvents | take 1\n")
    (folder / "tests.json").write_text(json.dumps({"query": "rule.kql", "expected": {"attack": 1, "benign": 0},
                                                   "scenarios": {"attack": {"rows": []}, "benign": {"rows": []}}}))
    return con


def test_list_shows_each_kit_with_its_state(box, capsys):
    assert tool.main(["list"], today=date(2026, 12, 28)) == 0
    out = capsys.readouterr().out
    assert "2026-W52_a" in out and "open" in out and "day 3 of 14" in out and "Shell from IIS" in out


def test_list_with_no_kits_says_so(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "empty.db")
    assert tool.main(["list"]) == 0 and "No kits yet" in capsys.readouterr().out


def test_mark_sets_the_state_the_way_a_reply_would(box, capsys):
    assert tool.main(["mark", "2026-W52_a", "built"], today=date(2026, 12, 30)) == 0
    assert "2026-W52_a: built" in capsys.readouterr().out
    assert tracker.history(box)[0]["state"] == "built"
    assert tool.main(["mark", "2026-W52_a", "open"], today=date(2026, 12, 31)) == 0       # undo
    assert tracker.open_kit(box)["id"] == "2026-W52_a"


def test_mark_refuses_a_word_or_a_kit_it_does_not_know(box, capsys):
    assert tool.main(["mark", "2026-W52_a", "noisy"], today=D) == 1
    assert tool.main(["mark", "nope", "built"], today=D) == 1
    assert tracker.open_kit(box)["state"] == "open"


def test_test_reruns_the_stored_rows_and_reports_the_result(box, monkeypatch, capsys):
    seen = []

    def retest(folder, columns):
        seen.append(Path(folder).name)
        return True, ["attack rows: 1 row, expected 1: same", "benign rows: no rows, expected 0: same"]
    monkeypatch.setattr(kit, "retest", retest)
    assert tool.main(["test", "2026-W52_a"]) == 0
    out = capsys.readouterr().out
    assert seen == ["2026-W52_a"] and "expected 1: same" in out and "Same result as on the day" in out


def test_a_different_result_is_an_error_exit(box, monkeypatch, capsys):
    monkeypatch.setattr(kit, "retest", lambda folder, columns: (False, ["attack rows: no rows, expected 1: DIFFERENT"]))
    assert tool.main(["test", "2026-W52_a"]) == 1
    assert "DIFFERENT" in capsys.readouterr().out


def test_a_test_that_could_not_run_says_why(box, monkeypatch, capsys):
    monkeypatch.setattr(kit, "retest", lambda folder, columns: (None, ["not run: emulator image not on this machine"]))
    assert tool.main(["test", "2026-W52_a"]) == 2
    assert "not run" in capsys.readouterr().out


def test_test_takes_a_folder_path_such_as_the_preview_kit(box, monkeypatch, tmp_path, capsys):
    (tmp_path / "last_kit").mkdir()
    seen = []
    monkeypatch.setattr(kit, "retest", lambda folder, columns: (seen.append(str(folder)) or True, []))
    assert tool.main(["test", str(tmp_path / "last_kit")]) == 0 and seen == [str(tmp_path / "last_kit")]
    assert tool.main(["test", "no-such-kit"]) == 2 and "no kit folder" in capsys.readouterr().out
