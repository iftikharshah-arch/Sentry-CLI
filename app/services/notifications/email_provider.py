"""
Email provider abstraction (feature spec §5: "If email delivery is not
already implemented, build the backend abstraction and use a
development/mock provider that can later be replaced with SMTP.").

Checked first: nothing under app/services anywhere else sends mail --
this is genuinely new infrastructure, not a duplicate of something
another domain already owns.

Two implementations behind one tiny interface (`send`):
  - ConsoleEmailProvider (default, `EMAIL_PROVIDER=console`): logs the
    message via the app's structured logger instead of sending it.
    Zero config, matches this project's existing pattern of safe
    zero-config defaults (e.g. AI_PROVIDER=offline). This is what makes
    the forgot-password/email-verification flows fully exercisable on a
    fresh checkout with no mail server anywhere nearby.
  - SmtpEmailProvider (`EMAIL_PROVIDER=smtp`): a real implementation,
    not a stub -- uses stdlib `smtplib`/`email.message` only (no new
    dependency added to requirements.txt), run in a thread executor so
    it doesn't block the event loop. Point it at any real SMTP relay
    via the SMTP_* settings.
"""

from __future__ import annotations

import asyncio
import smtplib
from abc import ABC, abstractmethod
from email.message import EmailMessage

from app.config.settings import Settings
from app.core.logging import get_logger

logger = get_logger("app.notifications.email")


class EmailProvider(ABC):
    @abstractmethod
    async def send(self, *, to: str, subject: str, body: str) -> None:
        raise NotImplementedError


class ConsoleEmailProvider(EmailProvider):
    """Development sink. It deliberately never logs message bodies or account-action tokens."""

    async def send(self, *, to: str, subject: str, body: str) -> None:
        logger.info(
            "email_dispatched_console",
            extra={"to": to, "subject": subject, "provider": "console"},
        )


class SmtpEmailProvider(EmailProvider):
    def __init__(self, settings: Settings) -> None:
        if not settings.SMTP_HOST:
            raise ValueError("EMAIL_PROVIDER=smtp requires SMTP_HOST to be configured.")
        self._settings = settings

    async def send(self, *, to: str, subject: str, body: str) -> None:
        # smtplib is synchronous/blocking -- run it off the event loop
        # rather than making this whole module depend on an async SMTP
        # library not already in requirements.txt.
        await asyncio.get_event_loop().run_in_executor(None, self._send_sync, to, subject, body)

    def _send_sync(self, to: str, subject: str, body: str) -> None:
        settings = self._settings
        message = EmailMessage()
        message["From"] = settings.EMAIL_FROM_ADDRESS
        message["To"] = to
        message["Subject"] = subject
        message.set_content(body)

        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as smtp:
            if settings.SMTP_USE_TLS:
                smtp.starttls()
            if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
                smtp.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD.get_secret_value())
            smtp.send_message(message)


def build_email_provider(settings: Settings) -> EmailProvider:
    if settings.EMAIL_PROVIDER == "smtp":
        return SmtpEmailProvider(settings)
    return ConsoleEmailProvider()
