"""Minimal sops + age secrets manager package."""

from .cli import main
from .common import VERSION as __version__

__all__ = ["__version__", "main"]
