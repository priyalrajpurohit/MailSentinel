"""SMTP Client for sending encrypted emails via Gmail — hardened with timeouts and sanitized errors"""

import smtplib
import ssl
import socket
from config.settings import SMTP_SERVER, SMTP_PORT, SMTP_PORT_SSL
from config.logger import get_logger

log = get_logger("email.smtp")

_SAFE_SMTP_ERRORS = {
    smtplib.SMTPAuthenticationError: "auth",
    smtplib.SMTPRecipientsRefused: "recipient_refused",
    smtplib.SMTPSenderRefused: "sender_refused",
    smtplib.SMTPDataError: "data_error",
}


def _sanitize_smtp_msg(exc: Exception) -> str:
    """Return a safe string from an SMTP exception without leaking server banners."""
    msg = str(exc)
    # SMTP errors carry server response codes/banners — strip anything after the first newline
    return msg.split("\n")[0][:200]


class SMTPClient:
    """Send emails via Gmail SMTP with SSL — hardened with timeouts, retries, and sanitized errors."""

    def __init__(self, email: str, app_password: str):
        self.email = email
        self.password = app_password.replace(" ", "")   # strip spaces from App Passwords

    def send(self, to: str, subject: str, body: str) -> dict:
        """
        Send an email via Gmail SMTP.
        Attempt 1: STARTTLS on port 587 (modern standard).
        Attempt 2: Implicit SSL on port 465 (fallback).
        Returns {success, message}.
        """
        log.info("SMTP send — to=[EMAIL]  subject_len=%d", len(subject))

        msg_str = self._build_raw(to, subject, body)
        context = ssl.create_default_context()

        # ── Attempt 1: STARTTLS / port 587 ──────────────────────────────────
        try:
            with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=15) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(self.email, self.password)
                server.sendmail(self.email, to, msg_str)
            log.info("SMTP send successful — port=587 STARTTLS")
            return {"success": True, "message": f"Email sent to {to}"}

        except smtplib.SMTPAuthenticationError as exc:
            log.warning("SMTP auth failure on port 587: %s", _sanitize_smtp_msg(exc))
            return {"success": False, "message": self._auth_checklist()}

        except (smtplib.SMTPConnectError, ConnectionRefusedError, OSError,
                socket.timeout, TimeoutError) as exc:
            log.warning("SMTP port 587 unavailable (%s) — falling back to port 465",
                        type(exc).__name__)
            # fall through to attempt 2

        except smtplib.SMTPRecipientsRefused:
            return {"success": False, "message": f"Recipient '{to}' was refused by the mail server."}

        except smtplib.SMTPException as exc:
            log.error("SMTP error on port 587: %s", _sanitize_smtp_msg(exc))
            return {"success": False, "message": f"SMTP error: {_sanitize_smtp_msg(exc)}"}

        # ── Attempt 2: SSL / port 465 ────────────────────────────────────────
        try:
            with smtplib.SMTP_SSL(SMTP_SERVER, SMTP_PORT_SSL, context=context, timeout=15) as server:
                server.login(self.email, self.password)
                server.sendmail(self.email, to, msg_str)
            log.info("SMTP send successful — port=465 SSL (fallback)")
            return {"success": True, "message": f"Email sent to {to} (via SSL fallback)"}

        except smtplib.SMTPAuthenticationError as exc:
            log.warning("SMTP auth failure on port 465: %s", _sanitize_smtp_msg(exc))
            return {"success": False, "message": self._auth_checklist()}

        except (socket.timeout, TimeoutError):
            log.error("SMTP connection timed out on port 465")
            return {
                "success": False,
                "message": (
                    "Connection timed out on both port 587 and 465. "
                    "Your network may be blocking outbound email. Try a different network or VPN."
                ),
            }
        except smtplib.SMTPRecipientsRefused:
            return {"success": False, "message": f"Recipient '{to}' was refused by the mail server."}

        except smtplib.SMTPException as exc:
            log.error("SMTP error on port 465: %s", _sanitize_smtp_msg(exc))
            return {"success": False, "message": f"SMTP error: {_sanitize_smtp_msg(exc)}"}

        except Exception as exc:
            log.exception("Unexpected error during SMTP send")
            return {
                "success": False,
                "message": (
                    "Connection failed on both SMTP ports. "
                    "Check your network, firewall, or try a VPN."
                ),
            }

    def _build_raw(self, to: str, subject: str, body: str) -> str:
        from email.mime.text import MIMEText
        from email.mime.multipart import MIMEMultipart
        msg = MIMEMultipart("alternative")
        msg["From"] = self.email
        msg["To"] = to
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain", "utf-8"))
        return msg.as_string()

    @staticmethod
    def _auth_checklist() -> str:
        return (
            "Authentication failed. To fix this:\n"
            "1. Make sure 2-Step Verification is ON (myaccount.google.com/security).\n"
            "2. Generate an App Password at myaccount.google.com/apppasswords — select 'Mail'.\n"
            "3. Paste the 16-character code (spaces are stripped automatically).\n"
            "4. Enable IMAP: Gmail → Settings → See all settings → Forwarding and POP/IMAP → Enable IMAP."
        )
