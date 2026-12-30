"""Who the brief goes to comes from the environment, and nothing is sent without it."""
import os
import subprocess
import sys

import pytest

from huntagent import config, mailer


def recipient(home, **env):
    """config.RECIPIENT as a fresh process with this home folder and environment sees it."""
    base = {k: v for k, v in os.environ.items() if k != "HUNT_RECIPIENT"}
    return subprocess.run([sys.executable, "-c", "from huntagent import config; print(config.RECIPIENT)"],
                          cwd=config.ROOT, env={**base, "HOME": str(home), **env},
                          capture_output=True, text=True, check=True).stdout.strip()


def test_the_recipient_comes_from_the_environment_then_the_env_file(tmp_path):
    assert recipient(tmp_path) == ""
    (tmp_path / ".hunt-agent.env").write_text("HUNT_RECIPIENT=file@example.com\n")
    assert recipient(tmp_path) == "file@example.com"
    assert recipient(tmp_path, HUNT_RECIPIENT="env@example.com") == "env@example.com"


def test_without_a_recipient_nothing_is_sent(monkeypatch):
    def no_smtp(*args, **kwargs):
        raise AssertionError("connected to the mail server")
    monkeypatch.setattr(mailer.smtplib, "SMTP_SSL", no_smtp)
    monkeypatch.setattr(mailer, "RECIPIENT", "")
    with pytest.raises(RuntimeError, match="HUNT_RECIPIENT"):
        mailer.send_html("s", "<p>h</p>", "t")
