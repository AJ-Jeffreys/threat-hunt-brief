"""Gmail SMTP delivery (verified TLS, socket timeout). The app password and the
recipient are read from ~/.hunt-agent.env (huntagent/config.py)."""

import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import make_msgid

from .config import MAIL_ENV, RECIPIENT, load_env

TIMEOUT = 60


def _creds():
    if not RECIPIENT:
        raise RuntimeError(f"HUNT_RECIPIENT is not set (environment or {MAIL_ENV})")
    env = load_env(MAIL_ENV)
    pw = env.get("GMAIL_APP_PASSWORD")
    if not pw:
        raise RuntimeError(f"GMAIL_APP_PASSWORD missing from {MAIL_ENV}")
    return env.get("GMAIL_FROM", RECIPIENT), pw


def _send(msg):
    sender, pw = _creds()
    msg["From"] = sender
    msg["To"] = RECIPIENT
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ssl.create_default_context(), timeout=TIMEOUT) as s:
        s.login(sender, pw)
        s.sendmail(sender, [RECIPIENT], msg.as_string())


def send_html(subject, html, text_fallback, trackable=False):
    """Send one email. `trackable` gives it a Message-ID of our own and returns it, so a reply
    to it can be recognised later (huntagent/replies.py); otherwise the mail service names it."""
    msg = MIMEMultipart("alternative")
    msg.attach(MIMEText(text_fallback, "plain"))
    msg.attach(MIMEText(html, "html"))
    msg["Subject"] = subject
    if trackable:
        msg["Message-ID"] = make_msgid(domain="hunt-agent.invalid")
    _send(msg)
    return msg["Message-ID"]


def send_failure(subject, body):
    msg = MIMEText(body, "plain")
    msg["Subject"] = subject
    _send(msg)
