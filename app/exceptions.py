"""
QuMail Custom Exception Hierarchy
Provides typed, structured exceptions for every system layer.
"""


class QuMailError(Exception):
    """Base exception for all QuMail errors."""


# ── Key Manager ───────────────────────────────────────────────────────────────
class KeyManagerError(QuMailError):
    """Raised when the Key Manager cannot fulfill a key request."""


class KeyPoolExhaustedError(KeyManagerError):
    """Raised when the key pool is empty and cannot be replenished."""


class InvalidKeyError(KeyManagerError):
    """Raised when a retrieved key fails integrity checks (wrong size, all-zeros)."""


# ── Cryptography ──────────────────────────────────────────────────────────────
class CryptographicError(QuMailError):
    """Base for all cryptographic failures."""


class KeyLengthError(CryptographicError):
    """Raised when a key does not match the required length."""


class TagVerificationError(CryptographicError):
    """Raised when AES-GCM authentication tag verification fails (possible tampering)."""


class DecryptionError(CryptographicError):
    """Raised when decryption fails for any other reason."""


class EncryptionError(CryptographicError):
    """Raised when encryption fails."""



# ── Payload ───────────────────────────────────────────────────────────────────
class PayloadError(QuMailError):
    """Raised when a QuMail email payload cannot be encoded or decoded."""


# ── Transport ─────────────────────────────────────────────────────────────────
class SMTPError(QuMailError):
    """Raised on SMTP send failures."""


class SMTPAuthError(SMTPError):
    """Raised when SMTP authentication fails."""


class SMTPConnectionError(SMTPError):
    """Raised when the SMTP connection cannot be established."""


class IMAPError(QuMailError):
    """Raised on IMAP fetch/auth failures."""


class IMAPAuthError(IMAPError):
    """Raised when IMAP authentication fails."""


class IMAPConnectionError(IMAPError):
    """Raised when the IMAP connection cannot be established."""


# ── Input Validation ──────────────────────────────────────────────────────────
class ValidationError(QuMailError):
    """Raised when user-supplied input fails validation."""
