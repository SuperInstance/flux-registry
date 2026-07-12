"""
FLUX Registry — Pre-compiled agent policies, installable and runnable.

The registry is a static JSON index on GitHub. The CLI downloads from
raw.githubusercontent.com and caches policies locally in ~/.flux/policies/.

Usage:
    flux install deadband-controller
    flux list
    flux info deadband-controller
    flux run deadband-controller --input temperature=72
"""

__version__ = "0.1.0"
__author__ = "SuperInstance"
__license__ = "MIT"

from .store import PolicyStore
from .cli import main

__all__ = ["PolicyStore", "main"]
