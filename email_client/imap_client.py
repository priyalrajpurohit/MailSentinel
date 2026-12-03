"""IMAP Client for receiving and decrypting emails — hardened with timeouts and typed errors"""

import imaplib
import email
import ssl
import socket
from email.header import decode_header

from config.settings import IMAP_SERVER, IMAP_PORT
from email_client.secure_payload import SecurePayload
from security.crypto_errors import TagVerificationError, DecryptionError, KeyLengthError
from app.exceptions import IMAPAuthError, IMAPConnectionError
from config.logger import get_logger

log = get_logger("email.imap")

_IMAP_TIMEOUT = 15   # seconds


class IMAPClient:
    """Fetch emails via Gmail IMAP with SSL — hardened with timeouts and typed error handling."""

    def __init__(self, email_addr: str, app_password: str):
        self.email_addr = email_addr
        self.password = app_password.replace(" ", "")   # strip spaces from App Passwords

    def _connect(self):
        """Open an IMAP4_SSL connection with timeout."""
        try:
            context = ssl.create_default_context()
            socket.setdefaulttimeout(_IMAP_TIMEOUT)
            mail = imaplib.IMAP4_SSL(IMAP_SERVER, IMAP_PORT, ssl_context=context)
            mail.login(self.email_addr, self.password)
            log.debug("IMAP login successful — server=%s", IMAP_SERVER)
            return mail
        except imaplib.IMAP4.error as exc:
            msg = str(exc).lower()
            if "auth" in msg or "invalid" in msg or "credential" in msg:
                log.warning("IMAP authentication failure for [EMAIL]")
                raise IMAPAuthError(
                    "IMAP authentication failed. Check your Gmail address and App Password.\n"
                    "Make sure IMAP is enabled: Gmail → Settings → Forwarding and POP/IMAP → Enable IMAP."
                )
            log.error("IMAP error during connect: %s", str(exc)[:100])
            raise IMAPConnectionError(f"IMAP connection error: {str(exc)[:100]}")
        except (socket.timeout, TimeoutError):
            log.error("IMAP connection timed out — server=%s", IMAP_SERVER)
            raise IMAPConnectionError(
                f"Connection to {IMAP_SERVER} timed out. Check your network."
            )
        except OSError as exc:
            log.error("IMAP network error: %s", type(exc).__name__)
            raise IMAPConnectionError("Could not connect to the IMAP server. Check your network.")

    def fetch_inbox(self, limit: int = 10) -> dict:
        """Fetch recent emails from inbox."""
        log.info("Fetching inbox — limit=%d", limit)
        try:
            mail = self._connect()
            mail.select("INBOX")
            _, message_ids = mail.search(None, "ALL")
            ids = message_ids[0].split()
            ids = ids[-limit:]

            emails = []
            for mid in reversed(ids):
                try:
                    _, data = mail.fetch(mid, "(RFC822)")
                    raw = data[0][1]
                    msg = email.message_from_bytes(raw)
                    subject = self._decode_header(msg.get("Subject", ""))
                    sender = msg.get("From", "")
                    body = self._get_body(msg)
                    is_qumail = "[QuMail]" in subject or "QuMail Encrypted" in body
                    emails.append({
                        "id": mid.decode(),
                        "subject": subject,
                        "from": sender,
                        "body": body,
                        "is_qumail": is_qumail,
                    })
                except Exception as exc:
                    log.warning("Failed to parse email id=%s: %s", mid, type(exc).__name__)
                    continue  # skip malformed emails, don't crash the whole fetch

            try:
                mail.logout()
            except Exception:
                pass  # non-critical

            log.info("Inbox fetch complete — %d emails retrieved", len(emails))
            return {"success": True, "emails": emails}

        except IMAPAuthError as exc:
            return {"success": False, "message": str(exc), "emails": []}
        except IMAPConnectionError as exc:
            return {"success": False, "message": str(exc), "emails": []}
        except Exception:
            log.exception("Unexpected error during inbox fetch")
            return {"success": False, "message": "An unexpected error occurred fetching inbox.", "emails": []}

    def decrypt_email(self, email_body: str, key_hex: str) -> dict:
        """
        Decrypt a QuMail email using the provided hex key.
        Never returns partial plaintext on failure.
        """
        log.info("decrypt_email — body_len=%d  key_len=%d", len(email_body), len(key_hex))
        plaintext = None   # stays None if decryption fails

        try:
            # ── 1. Validate hex key ──────────────────────────────────────────
            key_hex_clean = key_hex.strip().replace(" ", "")
            if len(key_hex_clean) == 0:
                return {"success": False, "message": "Decryption key cannot be empty."}
            try:
                key_bytes = bytes.fromhex(key_hex_clean)
            except ValueError:
                return {
                    "success": False,
                    "message": "Decryption key contains invalid characters. Expected a hex string.",
                }

            # ── 2. Decode payload ────────────────────────────────────────────
            try:
                payload = SecurePayload.decode(email_body)
            except ValueError as exc:
                log.warning("Payload decode failed: %s", exc)
                return {"success": False, "message": str(exc)}

            algo = payload.get("security_level", "")
            encrypted_data = payload.get("encrypted", {})

            # ── 3. Decrypt ───────────────────────────────────────────────────
            from security.encryption_engine import EncryptionEngine, OTPEngine

            if algo in ("QUANTUM_AES", "PQC"):
                engine = EncryptionEngine()
                plaintext = engine.decrypt(encrypted_data, key_bytes)
            elif algo == "QUANTUM_OTP":
                engine = OTPEngine()
                plaintext = engine.decrypt(encrypted_data, key_bytes)
            elif algo == "NO_SECURITY":
                plaintext = encrypted_data.get("plaintext", "")
            else:
                return {"success": False, "message": f"Unknown security level in payload: {algo}"}

            log.info("Decryption successful — algo=%s  plaintext_len=%d", algo, len(plaintext))
            return {
                "success": True,
                "plaintext": plaintext,
                "key_id": payload.get("key_id"),
                "security_level": algo,
            }

        except TagVerificationError:
            log.warning("Tag verification failed during decrypt — possible tampering or wrong key")
            # Ensure plaintext is not accidentally returned
            plaintext = None
            return {
                "success": False,
                "message": (
                    "🔒 Decryption failed: Authentication tag verification error. "
                    "The key is incorrect or the message may have been tampered with."
                ),
            }
        except KeyLengthError as exc:
            log.warning("Key length error during decrypt: %s", exc)
            plaintext = None
            return {"success": False, "message": f"Key error: {exc}"}
        except DecryptionError as exc:
            log.warning("Decryption error: %s", exc)
            plaintext = None
            return {
                "success": False,
                "message": f"Decryption failed: {exc}",
            }
        except Exception:
            log.exception("Unexpected decryption error")
            plaintext = None
            return {"success": False, "message": "An unexpected error occurred during decryption."}

    def _decode_header(self, header_val: str) -> str:
        parts = decode_header(header_val)
        result = []
        for decoded, encoding in parts:
            if isinstance(decoded, bytes):
                result.append(decoded.decode(encoding or "utf-8", errors="replace"))
            else:
                result.append(decoded or "")
        return "".join(result)

    def _get_body(self, msg) -> str:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    try:
                        return part.get_payload(decode=True).decode("utf-8", errors="replace")
                    except Exception:
                        pass
        else:
            try:
                return msg.get_payload(decode=True).decode("utf-8", errors="replace")
            except Exception:
                return msg.get_payload() or ""
        return ""
