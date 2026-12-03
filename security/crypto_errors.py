"""
QuMail Cryptographic Error Definitions
Re-exported from app.exceptions for backwards compatibility.
"""
from app.exceptions import (  # noqa: F401
    CryptographicError,
    KeyLengthError,
    TagVerificationError,
    DecryptionError,
)
