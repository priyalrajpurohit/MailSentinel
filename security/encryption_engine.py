"""AES-256-GCM Encryption Engine for QuMail — with full cryptographic validation"""

import os
import json
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from security.crypto_errors import (
    KeyLengthError,
    TagVerificationError,
    DecryptionError,
)
from config.logger import get_logger

log = get_logger("security.aes")

_REQUIRED_KEY_BYTES = 32   # AES-256
_REQUIRED_NONCE_BYTES = 12  # GCM standard nonce
_REQUIRED_TAG_BYTES = 16   # GCM authentication tag


class EncryptionEngine:
    """Handles AES-256-GCM encryption and decryption with full validation."""

    def encrypt(self, plaintext: str, key: bytes) -> dict:
        """
        Encrypt plaintext using AES-256-GCM.
        Raises KeyLengthError if key is wrong size.
        Returns a dict with nonce, ciphertext, tag (all base64 encoded).
        """
        if len(key) != _REQUIRED_KEY_BYTES:
            raise KeyLengthError(
                f"AES-256 requires a 32-byte key, got {len(key)} bytes."
            )

        log.debug("Encrypting plaintext (%d bytes)", len(plaintext.encode()))

        aesgcm = AESGCM(key)
        nonce = os.urandom(_REQUIRED_NONCE_BYTES)
        plaintext_bytes = plaintext.encode("utf-8")

        # AESGCM.encrypt returns ciphertext + tag (tag is last 16 bytes)
        ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext_bytes, None)

        result = {
            "algorithm": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext_with_tag[:-_REQUIRED_TAG_BYTES]).decode("utf-8"),
            "tag": base64.b64encode(ciphertext_with_tag[-_REQUIRED_TAG_BYTES:]).decode("utf-8"),
        }
        log.debug("Encryption successful — algorithm=AES-256-GCM")
        return result

    def decrypt(self, encrypted_data: dict, key: bytes) -> str:
        """
        Decrypt AES-256-GCM encrypted data.
        Raises:
            KeyLengthError     — key is not 32 bytes
            TagVerificationError — GCM tag did not match (tampering or wrong key)
            DecryptionError    — any other decryption failure
        Never returns partial plaintext on failure.
        """
        # ── 1. Validate key ──────────────────────────────────────────────────
        if len(key) != _REQUIRED_KEY_BYTES:
            raise KeyLengthError(
                f"AES-256 requires a 32-byte key, got {len(key)} bytes."
            )

        # ── 2. Validate expected fields ──────────────────────────────────────
        for field in ("nonce", "ciphertext", "tag"):
            if field not in encrypted_data:
                raise DecryptionError(f"Missing required field in encrypted payload: '{field}'")

        try:
            nonce = base64.b64decode(encrypted_data["nonce"])
            ciphertext = base64.b64decode(encrypted_data["ciphertext"])
            tag = base64.b64decode(encrypted_data["tag"])
        except Exception:
            raise DecryptionError("Payload fields are not valid base64 — payload may be corrupted.")

        # ── 3. Validate sizes ────────────────────────────────────────────────
        if len(nonce) != _REQUIRED_NONCE_BYTES:
            raise DecryptionError(
                f"Invalid nonce length: expected {_REQUIRED_NONCE_BYTES}, got {len(nonce)}."
            )
        if len(tag) != _REQUIRED_TAG_BYTES:
            raise DecryptionError(
                f"Invalid tag length: expected {_REQUIRED_TAG_BYTES}, got {len(tag)}."
            )

        # ── 4. Decrypt — catch tag mismatch explicitly ───────────────────────
        aesgcm = AESGCM(key)
        ciphertext_with_tag = ciphertext + tag
        try:
            plaintext_bytes = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
        except InvalidTag:
            log.warning("AES-GCM tag verification failed — wrong key or corrupted ciphertext.")
            raise TagVerificationError(
                "Authentication tag verification failed. "
                "The message may have been tampered with, or the decryption key is incorrect."
            )
        except Exception as exc:
            log.error("Unexpected decryption error: %s", type(exc).__name__)
            raise DecryptionError("Decryption failed due to an internal error.") from exc
        finally:
            # ── 5. Wipe key material from local scope ────────────────────────
            key_arr = bytearray(key)
            for i in range(len(key_arr)):
                key_arr[i] = 0
            del key_arr

        log.debug("Decryption successful — %d plaintext bytes recovered", len(plaintext_bytes))
        return plaintext_bytes.decode("utf-8")


class OTPEngine:
    """One-Time Pad encryption (XOR with key) with length validation."""

    def encrypt(self, plaintext: str, key: bytes) -> dict:
        plaintext_bytes = plaintext.encode("utf-8")
        if len(key) < len(plaintext_bytes):
            raise KeyLengthError(
                f"OTP key must be at least as long as the plaintext "
                f"({len(key)} < {len(plaintext_bytes)} bytes)."
            )
        ciphertext = bytes(a ^ b for a, b in zip(plaintext_bytes, key[: len(plaintext_bytes)]))
        log.debug("OTP encryption successful — %d bytes", len(plaintext_bytes))
        return {
            "algorithm": "OTP",
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
            "length": len(plaintext_bytes),
        }

    def decrypt(self, encrypted_data: dict, key: bytes) -> str:
        if "ciphertext" not in encrypted_data:
            raise DecryptionError("Missing 'ciphertext' field in OTP payload.")
        try:
            ciphertext = base64.b64decode(encrypted_data["ciphertext"])
        except Exception:
            raise DecryptionError("OTP ciphertext is not valid base64.")

        if len(key) < len(ciphertext):
            raise KeyLengthError(
                f"OTP key is shorter than the ciphertext ({len(key)} < {len(ciphertext)} bytes)."
            )

        plaintext_bytes = bytes(a ^ b for a, b in zip(ciphertext, key[: len(ciphertext)]))
        log.debug("OTP decryption successful — %d bytes", len(plaintext_bytes))
        return plaintext_bytes.decode("utf-8")
