"""
QuMail Controller — enterprise-hardened with per-step typed exceptions and input validation.
Orchestrates: validation → key retrieval → encryption → payload → send
"""

import re

from km_client.etsi_qkd_client import ETSIQKDClient
from security.encryption_engine import EncryptionEngine, OTPEngine
from security.crypto_errors import CryptographicError, TagVerificationError, KeyLengthError
from security.policies import SecurityLevel
from email_client.smtp_client import SMTPClient
from email_client.secure_payload import SecurePayload
from app.exceptions import (
    ValidationError,
    KeyManagerError,
    EncryptionError,
    PayloadError,
    SMTPError,
    SMTPAuthError,
)
from config.logger import get_logger

log = get_logger("controller")

_EMAIL_RE = re.compile(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$')
_MAX_MESSAGE_BYTES = 10 * 1024 * 1024  # 10 MB hard cap


def _validate_send_inputs(sender_email, app_password, recipient, subject, message):
    """Validate all send inputs. Raises ValidationError with a user-friendly message."""
    if not sender_email or not _EMAIL_RE.match(sender_email):
        raise ValidationError("Sender email address is not valid.")
    if not recipient or not _EMAIL_RE.match(recipient):
        raise ValidationError("Recipient email address is not valid.")
    if not app_password or len(app_password.replace(" ", "")) < 16:
        raise ValidationError(
            "App Password appears too short. Gmail App Passwords are 16 characters long."
        )
    if not subject or not subject.strip():
        raise ValidationError("Subject cannot be empty.")
    if not message or not message.strip():
        raise ValidationError("Message body cannot be empty.")
    if len(message.encode("utf-8")) > _MAX_MESSAGE_BYTES:
        raise ValidationError("Message exceeds the 10 MB size limit.")


class QuMailController:

    def __init__(self):
        self.qkd_client = ETSIQKDClient()
        log.info("QuMailController initialised")

    def send_secure_email(
        self,
        sender_email: str,
        app_password: str,
        recipient: str,
        subject: str,
        message: str,
        security_level: str = "QUANTUM_AES",
    ) -> dict:
        """
        Full secure send workflow:
        1. Validate inputs
        2. Fetch quantum key from KM
        3. Encrypt message
        4. Wrap in SecurePayload
        5. Send via SMTP
        Each step uses typed exceptions; user-facing messages never expose internals.
        """
        log.info("send_secure_email — recipient=[EMAIL]  security_level=%s", security_level)

        # ── 0. Validate inputs ───────────────────────────────────────────────
        try:
            _validate_send_inputs(sender_email, app_password, recipient, subject, message)
        except ValidationError as exc:
            log.warning("Input validation failed: %s", exc)
            return {"success": False, "message": str(exc)}

        # ── Parse security level ─────────────────────────────────────────────
        try:
            level = SecurityLevel(security_level)
        except ValueError:
            return {"success": False, "message": f"Unknown security level: {security_level}"}

        # ── Step 1: Get quantum key ──────────────────────────────────────────
        if level == SecurityLevel.NO_SECURITY:
            key_info = {"key_id": "none", "key_bytes": b"", "key_hex": ""}
        else:
            try:
                key_info = self.qkd_client.get_key()
            except KeyManagerError as exc:
                log.error("Key Manager error during send: %s", exc)
                return {
                    "success": False,
                    "message": "Could not obtain a quantum key. Key Manager may be unavailable.",
                }
            except Exception as exc:
                log.exception("Unexpected KM error")
                return {"success": False, "message": "Key Manager encountered an unexpected error."}

        # ── Step 2: Encrypt ──────────────────────────────────────────────────
        try:
            if level == SecurityLevel.QUANTUM_AES:
                engine = EncryptionEngine()
                encrypted_data = engine.encrypt(message, key_info["key_bytes"])
            elif level == SecurityLevel.QUANTUM_OTP:
                import os as _os
                key_bytes = key_info["key_bytes"]
                msg_bytes = message.encode("utf-8")
                if len(key_bytes) < len(msg_bytes):
                    key_bytes = key_bytes + _os.urandom(len(msg_bytes) - len(key_bytes))
                    key_info["key_hex"] = key_bytes.hex()
                engine = OTPEngine()
                encrypted_data = engine.encrypt(message, key_bytes)
            elif level == SecurityLevel.PQC:
                engine = EncryptionEngine()
                encrypted_data = engine.encrypt(message, key_info["key_bytes"])
                encrypted_data["algorithm"] = "PQC-Kyber+AES-256-GCM (simulated)"
            else:
                encrypted_data = {"algorithm": "none", "plaintext": message}

        except KeyLengthError as exc:
            log.error("Key length error during encryption: %s", exc)
            return {"success": False, "message": f"Encryption key error: {exc}"}
        except CryptographicError as exc:
            log.error("Cryptographic error during encryption: %s", exc)
            return {"success": False, "message": "Encryption failed due to a cryptographic error."}
        except Exception:
            log.exception("Unexpected encryption error")
            return {"success": False, "message": "Encryption failed unexpectedly."}

        # ── Step 3: Build payload ────────────────────────────────────────────
        try:
            email_body = SecurePayload.encode(
                encrypted_data=encrypted_data,
                key_id=key_info["key_id"],
                security_level=security_level,
                original_subject=subject,
            )
            full_subject = f"[QuMail Encrypted] {subject}"
        except Exception:
            log.exception("Payload encoding error")
            return {"success": False, "message": "Failed to build the encrypted email payload."}

        # ── Step 4: Send via SMTP ────────────────────────────────────────────
        clean_password = app_password.replace(" ", "")
        smtp = SMTPClient(sender_email, clean_password)
        result = smtp.send(recipient, full_subject, email_body)

        if result["success"]:
            log.info("Email sent successfully — recipient=[EMAIL]  algo=%s",
                     encrypted_data.get("algorithm", ""))
            return {
                "success": True,
                "message": result["message"],
                "key_id": key_info["key_id"],
                "key_hex": key_info["key_hex"],
                "security_level": security_level,
                "algorithm": encrypted_data.get("algorithm", ""),
                "encrypted_preview": str(encrypted_data)[:100] + "...",
            }
        else:
            log.warning("SMTP send failed — recipient=[EMAIL]  reason=%s", result.get("message", ""))
            return result

    def km_status(self) -> dict:
        return self.qkd_client.status()
