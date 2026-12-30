"""
Centralized logging setup for SECUREVISION.

Using Python's built-in `logging` module keeps diagnostic records organized
both in the console and in a rotating log file instead of scattering `print`
statements across modules.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from config.settings import LOG_FILE_PATH, LOG_LEVEL


def get_logger(name: str) -> logging.Logger:
    """Return a configured logger instance for the given module name."""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    level = getattr(logging, LOG_LEVEL.upper(), logging.INFO)
    logger.setLevel(level)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Console handler for terminal diagnostics
    console_handler = logging.StreamHandler()
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    # File handler with automatic rotation (max 2 MB x 3 backups)
    try:
        LOG_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            LOG_FILE_PATH,
            maxBytes=2 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        # Continue with console logging if file creation is restricted.
        pass

    logger.propagate = False
    return logger
