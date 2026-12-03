"""
ETSI GS QKD 014 Client — with retry logic and structured error handling.
Wraps the KM Simulator with ETSI-compliant interface.
In production, this would make REST API calls to actual QKD hardware.
"""

import time

from km_client.km_simulator import get_km_instance
from app.exceptions import KeyManagerError, KeyPoolExhaustedError, InvalidKeyError
from config.logger import get_logger

log = get_logger("km.etsi_client")

_MAX_RETRIES = 3
_RETRY_BASE_DELAY = 0.5   # seconds (doubles on each retry: 0.5, 1.0, 2.0)


def _with_retry(fn, *args, **kwargs):
    """Call fn(*args, **kwargs) up to _MAX_RETRIES times with exponential back-off."""
    delay = _RETRY_BASE_DELAY
    last_exc = None
    for attempt in range(1, _MAX_RETRIES + 1):
        try:
            return fn(*args, **kwargs)
        except (KeyPoolExhaustedError, InvalidKeyError):
            raise   # Don't retry logical errors — raise immediately
        except Exception as exc:
            last_exc = exc
            log.warning("KM call attempt %d/%d failed: %s — retrying in %.1fs",
                        attempt, _MAX_RETRIES, type(exc).__name__, delay)
            time.sleep(delay)
            delay *= 2

    raise KeyManagerError(
        f"Key Manager unavailable after {_MAX_RETRIES} attempts."
    ) from last_exc


class ETSIQKDClient:
    """
    ETSI GS QKD 014 compliant key retrieval client.
    Interface: get_key(), get_key_with_id(), status()
    """

    def __init__(self):
        self.km = get_km_instance()

    def get_key(self) -> dict:
        """Retrieve a new quantum key (ETSI QKD 014 - GET Key)."""
        log.debug("Requesting new quantum key from KM")
        result = _with_retry(self.km.get_key)
        log.info("Quantum key obtained — key_id=%s… size=%d bits",
                 result["key_id"][:8], result["key_size_bits"])
        return {
            "key_id": result["key_id"],
            "key_bytes": result["key"],
            "key_hex": result["key_hex"],
            "key_size_bits": result["key_size_bits"],
            "source": "ETSI-QKD-014-Simulated",
        }

    def get_key_with_id(self, key_id: str) -> dict:
        """Retrieve a specific key by ID (for synchronized decryption)."""
        log.debug("Requesting key by ID from KM — key_id=%s…", key_id[:8])
        result = _with_retry(self.km.get_key, key_id=key_id)
        return {
            "key_id": result["key_id"],
            "key_bytes": result["key"],
            "key_hex": result["key_hex"],
            "key_size_bits": result["key_size_bits"],
            "source": "ETSI-QKD-014-Simulated",
        }

    def status(self) -> dict:
        """Get Key Manager status."""
        return self.km.status()

    def replenish_keys(self, count: int = 20):
        """Request more keys from QKD hardware."""
        self.km.add_keys(count)
        log.info("Key pool replenished by %d keys on client request", count)
        return {"added": count}
