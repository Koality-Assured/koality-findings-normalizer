"""Koality Findings Normalizer — deterministic security findings envelope and CLI."""

__version__ = "0.1.0"

ENGINE_NAME = "koality-findings-normalizer"
ENVELOPE_VERSION = "0"
EPOCH_SENTINEL = "1970-01-01T00:00:00Z"

__all__ = [
    "ENVELOPE_VERSION",
    "ENGINE_NAME",
    "EPOCH_SENTINEL",
    "__version__",
]
