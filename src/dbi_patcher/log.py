"""Small logging facade used by command-line tools."""

from __future__ import annotations

import logging


_LOGGER = logging.getLogger("dbi_patcher")


def configure(verbose: bool = False) -> None:
    """Configure deterministic command-line logging."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s | %(levelname)-8s | %(message)s", force=True)
    _LOGGER.setLevel(level)


def debug(message: str) -> None:
    _LOGGER.debug(message)


def info(message: str) -> None:
    _LOGGER.info(message)


def step(message: str) -> None:
    _LOGGER.info(message)


def warn(message: str) -> None:
    _LOGGER.warning(message)


def error(message: str) -> None:
    _LOGGER.error(message)


def done(message: str) -> None:
    _LOGGER.info(message)
