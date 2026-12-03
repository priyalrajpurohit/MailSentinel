"""
Quantum Key Manager Simulator — hardened with input validation & structured logging.
Simulates an ETSI GS QKD 014 compliant Key Management System.
"""

import os
import uuid
import time
import threading

from app.exceptions import (
    KeyPoolExhaustedError,
    InvalidKeyError,
)
from config.logger import get_logger

log = get_logger("km.simulator")

_ZERO_KEY_CHECK_LEN = 4   # Reject keys whose first N bytes are all zero


class KMSimulator:
    """
    In-memory quantum key store that simulates a QKD Key Manager.
    Generates cryptographically secure random keys (simulating quantum randomness).
    """

    def __init__(self, key_size_bytes: int = 32, pool_size: int = 100):
        self.key_size = key_size_bytes
        self.key_pool = {}       # key_id -> key_bytes
        self.used_keys = set()   # consumed key IDs
        self.lock = threading.Lock()
        self._fill_pool(pool_size)
        log.info("KM Simulator initialised — pool_size=%d  key_size=%d bits",
                 pool_size, key_size_bytes * 8)

    def _generate_quantum_key(self) -> tuple:
        """Generate a 'quantum' key (CSRNG in simulation) and validate it."""
        for attempt in range(10):  # retry if we get a weak key (extremely unlikely)
            key_id = str(uuid.uuid4())
            key_bytes = os.urandom(self.key_size)
            if not self._is_weak(key_bytes):
                return key_id, key_bytes
            log.warning("Generated weak key on attempt %d — regenerating", attempt + 1)
        raise InvalidKeyError("Could not generate a non-weak quantum key after 10 attempts.")

    def _is_weak(self, key_bytes: bytes) -> bool:
        """Return True if the key looks suspiciously weak (all-zero prefix)."""
        return key_bytes[:_ZERO_KEY_CHECK_LEN] == b'\x00' * _ZERO_KEY_CHECK_LEN

    def _fill_pool(self, count: int):
        """Pre-fill the key pool."""
        for _ in range(count):
            key_id, key_bytes = self._generate_quantum_key()
            self.key_pool[key_id] = key_bytes
        log.debug("Key pool filled — added %d keys  pool_total=%d", count, len(self.key_pool))

    def get_key(self, key_id: str = None) -> dict:
        """
        Retrieve a key by ID (ETSI QKD 014 GET_KEY).
        If key_id is None, returns a fresh key.
        Raises KeyPoolExhaustedError if no keys are available.
        Raises InvalidKeyError if the key fails integrity checks.
        """
        with self.lock:
            if key_id:
                if key_id in self.used_keys:
                    log.warning("Attempted to reuse consumed key_id=%s", key_id[:8] + "…")
                    raise InvalidKeyError(f"Key {key_id[:8]}… already consumed (one-time use).")
                if key_id not in self.key_pool:
                    log.warning("Unknown key_id=%s requested", key_id[:8] + "…")
                    raise InvalidKeyError(f"Key {key_id[:8]}… not found in pool.")
                key_bytes = self.key_pool.pop(key_id)
                self.used_keys.add(key_id)
            else:
                if not self.key_pool:
                    log.error("Key pool exhausted — attempting emergency replenish")
                    try:
                        self._fill_pool(10)
                    except Exception as exc:
                        raise KeyPoolExhaustedError(
                            "Key pool is empty and replenishment failed."
                        ) from exc
                    if not self.key_pool:
                        raise KeyPoolExhaustedError("Key pool is empty.")

                key_id, key_bytes = next(iter(self.key_pool.items()))
                del self.key_pool[key_id]
                self.used_keys.add(key_id)

            # ── Validate retrieved key ────────────────────────────────────────
            if len(key_bytes) != self.key_size:
                log.critical("Retrieved key has wrong size: expected=%d got=%d",
                             self.key_size, len(key_bytes))
                raise InvalidKeyError(
                    f"Retrieved key has wrong size: expected {self.key_size}, got {len(key_bytes)}."
                )
            if self._is_weak(key_bytes):
                log.error("Retrieved key failed weak-key check — key_id=%s", key_id[:8] + "…")
                raise InvalidKeyError("Retrieved key failed integrity check (weak key detected).")

            remaining = len(self.key_pool)
            log.info("Key dispensed — key_id=%s…  pool_remaining=%d", key_id[:8], remaining)

            return {
                "key_id": key_id,
                "key": key_bytes,
                "key_hex": key_bytes.hex(),
                "key_size_bits": len(key_bytes) * 8,
                "timestamp": time.time(),
            }

    def status(self) -> dict:
        """Return KM status."""
        with self.lock:
            return {
                "available_keys": len(self.key_pool),
                "consumed_keys": len(self.used_keys),
                "key_size_bits": self.key_size * 8,
                "status": "operational" if self.key_pool else "pool_empty",
            }

    def add_keys(self, count: int = 10):
        """Generate more keys."""
        with self.lock:
            self._fill_pool(count)
            log.info("Key pool replenished — added=%d  total=%d", count, len(self.key_pool))


# ── Global singleton ──────────────────────────────────────────────────────────
_km_instance = None


def get_km_instance() -> KMSimulator:
    global _km_instance
    if _km_instance is None:
        _km_instance = KMSimulator()
    return _km_instance
