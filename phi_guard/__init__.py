"""PHI Guard: a security gateway for LLMs that handle protected health information."""

from .gateway import Gateway, GuardResult, Policy
from .injection import scan
from .phi import Finding, detect
from .vault import Vault

__all__ = ["Gateway", "GuardResult", "Policy", "Vault", "Finding", "detect", "scan"]
__version__ = "0.1.0"
