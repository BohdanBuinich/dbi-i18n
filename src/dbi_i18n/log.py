"""Logging facade shared by the patching pipeline and the CLI."""

from __future__ import annotations

import logging

_logger = logging.getLogger("dbi_i18n")


def configure(verbose: bool = False) -> None:
    """Configure deterministic command-line logging."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-8s | %(message)s",
        force=True,
    )
    _logger.setLevel(level)


def debug(message: str) -> None:
    _logger.debug(message)


def step(message: str) -> None:
    _logger.info(message)


def warn(message: str) -> None:
    _logger.warning(message)


def error(message: str) -> None:
    _logger.error(message)


def done(message: str) -> None:
    _logger.info(message)
