import os

import pytest

# Set before huntagent.config is imported: the suite never uses the real recipient.
os.environ["HUNT_RECIPIENT"] = "analyst@example.com"

from huntagent import kqlparse, kusto, llm, replies


def pytest_configure(config):
    config.addinivalue_line("markers", "real_parser: let the query check reach Microsoft's KQL parser under Node")
    config.addinivalue_line("markers", "real_engine: let the test start the Kusto emulator in Docker")


@pytest.fixture(autouse=True)
def text_lint_only(request, monkeypatch):
    """The suite must pass the same way on a machine without Node or Docker, so
    the query check sees no parser and no engine unless a test asks for the real
    one (real_parser, real_engine) or supplies its own answer."""
    if "real_parser" not in request.keywords:
        monkeypatch.setattr(kqlparse, "check", lambda kql, columns: None)
        monkeypatch.setattr(kqlparse, "check_many", lambda queries, columns: None)
    if "real_engine" not in request.keywords:
        monkeypatch.setattr(kusto, "_docker", lambda *args: (127, "", "docker is not installed"))
    # No test may reach the real Claude CLI (a model call on the owner's subscription): one that
    # gets as far as running it finds no such program.
    monkeypatch.setattr(llm, "claude_path", lambda: "/nonexistent/claude-is-not-run-by-tests")

    # Nor may any test open the owner's mailbox: the reply reader gets a mailbox only when a test hands it one.
    def no_mailbox():
        raise OSError("tests do not open a mailbox")
    monkeypatch.setattr(replies, "_connect", no_mailbox)
