"""
QuMail Structured Logger
Privacy-aware, severity-leveled logging with colorized console output.
Automatically redacts sensitive fields (emails, keys, passwords) from all log lines.
"""

import logging
import re
import sys

# ── ANSI colour codes for console output ──────────────────────────────────────
_COLOURS = {
    "DEBUG":    "\033[36m",   # cyan
    "INFO":     "\033[32m",   # green
    "WARNING":  "\033[33m",   # yellow
    "ERROR":    "\033[31m",   # red
    "CRITICAL": "\033[35m",   # magenta
}
_RESET = "\033[0m"

# ── Patterns to redact from all log output ────────────────────────────────────
_REDACT_PATTERNS = [
    # Email address → [EMAIL]
    (re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}'), "[EMAIL]"),
    # Hex key strings ≥ 16 hex chars → [KEY]
    (re.compile(r'\b[0-9a-fA-F]{16,}\b'), "[KEY]"),
    # Anything that looks like a password field value (key=value patterns)
    (re.compile(r'(password|passwd|pwd|app_pass)["\s:=]+\S+', re.IGNORECASE), r'\1=[REDACTED]'),
]


class _RedactingFilter(logging.Filter):
    """Strips sensitive data from log records before they are emitted."""

    def filter(self, record: logging.LogRecord) -> bool:
        # Format first (substitutes %d/%s args), then redact, then clear args
        record.msg = _redact(record.getMessage())
        record.args = ()  # prevent double-formatting after msg is already resolved
        return True


class _ColourFormatter(logging.Formatter):
    """Console formatter with ANSI colours per severity."""

    def format(self, record: logging.LogRecord) -> str:
        colour = _COLOURS.get(record.levelname, "")
        record.levelname = f"{colour}{record.levelname:<8}{_RESET}"
        return super().format(record)


def _redact(text: str) -> str:
    for pattern, replacement in _REDACT_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _build_logger(name: str = "qumail") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger  # already configured

    logger.setLevel(logging.DEBUG)

    fmt = "%(asctime)s  %(levelname)s  %(name)s  %(message)s"
    date_fmt = "%Y-%m-%d %H:%M:%S"

    # ── Colorized console handler (no log file created) ───────────────────────
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(_ColourFormatter(fmt, datefmt=date_fmt))
    console_handler.addFilter(_RedactingFilter())

    logger.addHandler(console_handler)
    return logger


# ── Public API ────────────────────────────────────────────────────────────────
_logger = _build_logger()


def get_logger(name: str = "qumail") -> logging.Logger:
    """Return the QuMail logger (or a child logger for a sub-module)."""
    if name == "qumail":
        return _logger
    return _logger.getChild(name)
