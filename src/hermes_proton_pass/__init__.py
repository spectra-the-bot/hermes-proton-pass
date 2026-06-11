"""Proton Pass secret source for Hermes.

A drop-in external secret source that pulls API keys from Proton Pass via
the official ``pass-cli`` at process startup, mirroring the built-in
Bitwarden Secrets Manager backend.

Public API:

* :func:`apply_proton_pass_secrets` — env_loader entry point.
* :func:`fetch_proton_pass_secrets` — raw fetch (used by the CLI wizard).
* :func:`extract_env_from_item` — item-JSON -> env-var mapping.
* :class:`FetchResult`.
"""

from .proton_pass import (  # noqa: F401
    DEFAULT_AGENT_REASON,
    DEFAULT_TOKEN_ENV,
    FetchResult,
    apply_proton_pass_secrets,
    extract_env_from_item,
    fetch_proton_pass_secrets,
    find_pass_cli,
)

__all__ = [
    "DEFAULT_AGENT_REASON",
    "DEFAULT_TOKEN_ENV",
    "FetchResult",
    "apply_proton_pass_secrets",
    "extract_env_from_item",
    "fetch_proton_pass_secrets",
    "find_pass_cli",
]

__version__ = "0.1.0"
