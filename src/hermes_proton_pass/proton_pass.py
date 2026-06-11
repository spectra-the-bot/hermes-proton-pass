"""Proton Pass (``pass-cli``) secret source for Hermes.

Hermes can pull API keys from an external secret manager at process
startup so they don't have to live in plaintext in ``~/.hermes/.env``.
This module adds **Proton Pass** as such a backend, mirroring the design
of the built-in Bitwarden Secrets Manager source
(``agent/secret_sources/bitwarden.py``).

Design summary
--------------

* Authentication uses a Proton Pass **Personal Access Token (PAT)**.
  The PAT is the one bootstrap secret; it lives in ``~/.hermes/.env`` as
  ``PROTON_PASS_PERSONAL_ACCESS_TOKEN`` (or whatever name the user picked
  in ``secrets.proton_pass.access_token_env``).  Every other provider key
  can then live in Proton Pass.
* ``pass-cli`` is expected to already be installed and on ``PATH``
  (https://protonpass.github.io/pass-cli/).  Unlike the Bitwarden source
  we do **not** auto-download a binary — Proton Pass ships per-platform
  installers and there is no single pinned release asset to verify.
* Sessions are kept in an isolated session directory
  (``secrets.proton_pass.session_dir``, default
  ``<hermes_home>/cache/proton-pass-session``) so we never clobber a
  human's interactive ``pass-cli`` session.  If ``pass-cli info`` reports
  no live session we log in non-interactively with the PAT.
* Secrets are pulled from a single configured **vault**
  (``secrets.proton_pass.vault_name``).  Each item in that vault maps to
  one or more environment variables — see "Mapping convention" below.
* Every ``pass-cli item view`` requires a human-readable *reason*
  (``PROTON_PASS_AGENT_REASON``); we pass
  ``secrets.proton_pass.agent_reason``.
* Results are cached in-process and on disk for ``cache_ttl_seconds`` so
  back-to-back ``hermes`` invocations don't re-hit the API.
* Failures NEVER block Hermes startup.  Missing CLI, no network, expired
  PAT, etc. all emit a one-line warning and continue with whatever
  credentials ``.env`` already had.

Mapping convention
------------------

A Proton Pass vault holds *items*, not flat ``KEY=VALUE`` pairs, so we
adopt a simple, predictable convention:

* **Login item** -> one env var.  The item **title** is the env-var name
  and the **password** field is the value.  (Username/URL/TOTP are
  ignored.)  Good for one-secret-per-item.
* **Custom item** -> many env vars.  Each custom field's **name** is an
  env-var name and its value is the value.  Good for packing a whole
  ``.env`` worth of keys into a single "Hermes Env" item.

Names that aren't valid POSIX env-var identifiers are skipped with a
warning.  Empty values are skipped silently.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuration constants
# ---------------------------------------------------------------------------

# How long to wait for individual pass-cli subprocesses, in seconds.
_PP_RUN_TIMEOUT = 30
# Login + per-item view can be a touch slower than a plain info call.
_PP_LOGIN_TIMEOUT = 45

# Default bootstrap-token env var name and default agent reason string.
DEFAULT_TOKEN_ENV = "PROTON_PASS_PERSONAL_ACCESS_TOKEN"
DEFAULT_AGENT_REASON = "Hermes startup: loading configured API credentials"

# In-process cache so repeated load_hermes_dotenv() calls (CLI startup,
# gateway hot-reload, test suites) don't re-fetch from Proton Pass.
_CacheKey = Tuple[str, str]  # (pat_fingerprint, vault_name)
_CACHE: Dict[_CacheKey, "_CachedFetch"] = {}

# Disk-persisted cache so back-to-back CLI invocations don't each pay the
# per-item ``pass-cli item view`` tax.  Holds only the secret VALUES, never
# the PAT.  Written atomically with mode 0600.
_DISK_CACHE_BASENAME = "proton_pass_cache.json"


# ---------------------------------------------------------------------------
# Cache plumbing
# ---------------------------------------------------------------------------


def _hermes_home(home_path: Optional[Path] = None) -> Path:
    if home_path is not None:
        return Path(home_path)
    env_home = os.environ.get("HERMES_HOME")
    if env_home:
        return Path(env_home)
    return Path.home() / ".hermes"


def _disk_cache_path(home_path: Optional[Path] = None) -> Path:
    return _hermes_home(home_path) / "cache" / _DISK_CACHE_BASENAME


def _cache_key_str(cache_key: _CacheKey) -> str:
    return "\x1f".join(cache_key)


@dataclass
class _CachedFetch:
    secrets: Dict[str, str]
    fetched_at: float

    def is_fresh(self, ttl_seconds: float) -> bool:
        if ttl_seconds <= 0:
            return False
        return (time.time() - self.fetched_at) < ttl_seconds


def _read_disk_cache(
    cache_key: _CacheKey, ttl_seconds: float, home_path: Optional[Path] = None
) -> Optional[_CachedFetch]:
    if ttl_seconds <= 0:
        return None
    path = _disk_cache_path(home_path)
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    try:
        blob = json.loads(raw)
    except json.JSONDecodeError:
        return None
    entry = blob.get(_cache_key_str(cache_key))
    if not isinstance(entry, dict):
        return None
    secrets = entry.get("secrets")
    fetched_at = entry.get("fetched_at")
    if not isinstance(secrets, dict) or not isinstance(fetched_at, (int, float)):
        return None
    cached = _CachedFetch(
        secrets={str(k): str(v) for k, v in secrets.items()},
        fetched_at=float(fetched_at),
    )
    if not cached.is_fresh(ttl_seconds):
        return None
    return cached


def _write_disk_cache(
    cache_key: _CacheKey, entry: "_CachedFetch", home_path: Optional[Path] = None
) -> None:
    path = _disk_cache_path(home_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return

    # Merge with any existing entries for other cache keys.
    blob: Dict[str, dict] = {}
    try:
        existing = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(existing, dict):
            blob = existing
    except (OSError, ValueError, json.JSONDecodeError):
        blob = {}

    blob[_cache_key_str(cache_key)] = {
        "secrets": entry.secrets,
        "fetched_at": entry.fetched_at,
    }

    try:
        fd, staged = tempfile.mkstemp(
            prefix=".proton_pass_cache_", suffix=".tmp", dir=str(path.parent)
        )
    except OSError:
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(blob, fh)
        os.chmod(staged, 0o600)
        os.replace(staged, path)
    except OSError:
        try:
            os.unlink(staged)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


@dataclass
class FetchResult:
    """Outcome of an ``apply_proton_pass_secrets`` call."""

    secrets: Dict[str, str] = field(default_factory=dict)
    applied: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    error: Optional[str] = None
    cli_path: Optional[Path] = None

    @property
    def ok(self) -> bool:
        return self.error is None


# ---------------------------------------------------------------------------
# pass-cli discovery + invocation
# ---------------------------------------------------------------------------


def find_pass_cli() -> Optional[Path]:
    """Return the path to ``pass-cli`` on PATH, or ``None`` if not installed."""
    found = shutil.which("pass-cli")
    return Path(found) if found else None


def _base_env(session_dir: str) -> Dict[str, str]:
    env = os.environ.copy()
    env["PROTON_PASS_SESSION_DIR"] = session_dir
    # Keep JSON output clean of colour / telemetry noise.
    env.setdefault("NO_COLOR", "1")
    return env


def _pat_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def _run(
    cli: Path,
    args: List[str],
    env: Dict[str, str],
    timeout: int = _PP_RUN_TIMEOUT,
) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 — cli path is trusted
        [str(cli), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        stdin=subprocess.DEVNULL,
    )


def _ensure_session(
    cli: Path, access_token: str, session_dir: str
) -> List[str]:
    """Make sure there's a live pass-cli session; log in with the PAT if not.

    Returns a list of warnings.  Raises :class:`RuntimeError` on a hard
    login failure.
    """
    warnings: List[str] = []
    env = _base_env(session_dir)
    try:
        info = _run(cli, ["info"], env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"failed to invoke pass-cli: {exc}") from exc

    if info.returncode == 0:
        return warnings

    # No live session — log in non-interactively with the PAT.
    login_env = _base_env(session_dir)
    login_env["PROTON_PASS_PERSONAL_ACCESS_TOKEN"] = access_token
    try:
        login = _run(cli, ["login"], login_env, timeout=_PP_LOGIN_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("pass-cli login timed out") from exc
    except OSError as exc:
        raise RuntimeError(f"failed to invoke pass-cli login: {exc}") from exc

    if login.returncode != 0:
        err = _clean_err(login)
        raise RuntimeError(f"pass-cli login failed: {err[:200]}")

    return warnings


def _clean_err(proc: subprocess.CompletedProcess) -> str:
    return (proc.stderr or proc.stdout or "").strip().replace("\x1b", "")


# ---------------------------------------------------------------------------
# Item -> env-var extraction
# ---------------------------------------------------------------------------


def _is_valid_env_name(name: str) -> bool:
    if not name:
        return False
    if not (name[0].isalpha() or name[0] == "_"):
        return False
    return all(c.isalnum() or c == "_" for c in name)


def _field_value(content: Optional[dict]) -> Optional[str]:
    """Pull the scalar value out of a custom field's ``content`` dict.

    Proton Pass renders custom fields as ``{"Hidden": "..."}`` or
    ``{"Text": "..."}`` (and similar).  We take the first string value.
    """
    if not isinstance(content, dict):
        return None
    for val in content.values():
        if isinstance(val, str):
            return val
    return None


def extract_env_from_item(item_json: dict) -> Tuple[Dict[str, str], List[str]]:
    """Map a single ``pass-cli item view`` payload to ``{ENV: value}``.

    Returns ``(env_dict, warnings)``.  Login items contribute one entry
    (title -> password); custom items contribute one entry per custom
    field (field name -> field value).  Other item types contribute
    nothing.
    """
    env: Dict[str, str] = {}
    warnings: List[str] = []

    item = item_json.get("item") if isinstance(item_json, dict) else None
    if not isinstance(item, dict):
        return env, warnings
    content = item.get("content")
    if not isinstance(content, dict):
        return env, warnings

    inner = content.get("content")
    title = content.get("title")

    # --- Login item: title -> password -------------------------------------
    if isinstance(inner, dict) and isinstance(inner.get("Login"), dict):
        login = inner["Login"]
        password = login.get("password")
        if isinstance(title, str) and isinstance(password, str) and password:
            if _is_valid_env_name(title):
                env[title] = password
            else:
                warnings.append(
                    f"Skipping login item {title!r}: title is not a valid env-var name"
                )

    # --- Custom item: each custom field -> env var -------------------------
    # Read-side puts custom fields in ``extra_fields``; older/templated
    # items may also nest them under content.content.Custom.sections.
    candidate_fields: List[dict] = []
    extra = content.get("extra_fields")
    if isinstance(extra, list):
        for f in extra:
            if isinstance(f, dict):
                candidate_fields.append(
                    {"name": f.get("name"), "content": f.get("content")}
                )
    if isinstance(inner, dict) and isinstance(inner.get("Custom"), dict):
        for section in inner["Custom"].get("sections", []) or []:
            if not isinstance(section, dict):
                continue
            for f in section.get("fields", []) or []:
                if isinstance(f, dict):
                    candidate_fields.append(
                        {
                            "name": f.get("field_name"),
                            "content": {"_": f.get("value")},
                        }
                    )

    for f in candidate_fields:
        name = f.get("name")
        value = _field_value(f.get("content"))
        if not isinstance(name, str):
            continue
        if value is None or value == "":
            continue
        if not _is_valid_env_name(name):
            warnings.append(
                f"Skipping custom field {name!r}: not a valid env-var name"
            )
            continue
        env[name] = value

    return env, warnings


# ---------------------------------------------------------------------------
# Fetch
# ---------------------------------------------------------------------------


def _list_items(cli: Path, vault_name: str, session_dir: str) -> List[dict]:
    env = _base_env(session_dir)
    try:
        proc = _run(cli, ["item", "list", vault_name, "--output", "json"], env)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"pass-cli item list timed out after {_PP_RUN_TIMEOUT}s"
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"failed to invoke pass-cli item list: {exc}") from exc

    if proc.returncode != 0:
        raise RuntimeError(
            f"pass-cli item list exited {proc.returncode}: {_clean_err(proc)[:200]}"
        )

    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"pass-cli item list returned non-JSON: {exc}") from exc

    items = payload.get("items") if isinstance(payload, dict) else payload
    return [i for i in (items or []) if isinstance(i, dict)]


def _view_item(
    cli: Path, share_id: str, item_id: str, reason: str, session_dir: str
) -> Optional[dict]:
    env = _base_env(session_dir)
    env["PROTON_PASS_AGENT_REASON"] = reason
    uri = f"pass://{share_id}/{item_id}"
    try:
        proc = _run(cli, ["item", "view", uri, "--output", "json"], env)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("pass-cli item view timed out") from exc
    except OSError as exc:
        raise RuntimeError(f"failed to invoke pass-cli item view: {exc}") from exc

    if proc.returncode != 0:
        raise RuntimeError(
            f"pass-cli item view exited {proc.returncode}: {_clean_err(proc)[:200]}"
        )

    raw = proc.stdout.strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"pass-cli item view returned non-JSON: {exc}") from exc


def fetch_proton_pass_secrets(
    *,
    access_token: str,
    vault_name: str,
    cli: Optional[Path] = None,
    agent_reason: str = DEFAULT_AGENT_REASON,
    session_dir: Optional[str] = None,
    cache_ttl_seconds: float = 300,
    use_cache: bool = True,
    home_path: Optional[Path] = None,
) -> Tuple[Dict[str, str], List[str]]:
    """Pull all mappable secrets from ``vault_name`` via ``pass-cli``.

    Returns ``(secrets_dict, warnings_list)``.  Raises
    :class:`RuntimeError` for fatal conditions (missing CLI, auth
    failure, unparseable output).
    """
    if not access_token:
        raise RuntimeError("Proton Pass access token is empty")
    if not vault_name:
        raise RuntimeError("Proton Pass vault_name is empty")

    if session_dir is None:
        session_dir = str(_hermes_home(home_path) / "cache" / "proton-pass-session")

    cache_key = (_pat_fingerprint(access_token), vault_name)
    if use_cache:
        cached = _CACHE.get(cache_key)
        if cached and cached.is_fresh(cache_ttl_seconds):
            return cached.secrets, []
        disk_cached = _read_disk_cache(cache_key, cache_ttl_seconds, home_path)
        if disk_cached is not None:
            _CACHE[cache_key] = disk_cached
            return disk_cached.secrets, []

    cli = cli or find_pass_cli()
    if cli is None:
        raise RuntimeError(
            "pass-cli not found on PATH.  Install it from "
            "https://protonpass.github.io/pass-cli/get-started/installation/"
        )

    try:
        os.makedirs(session_dir, exist_ok=True)
    except OSError:
        pass

    warnings: List[str] = []
    warnings.extend(_ensure_session(cli, access_token, session_dir))

    items = _list_items(cli, vault_name, session_dir)

    secrets: Dict[str, str] = {}
    for meta in items:
        item_id = meta.get("id")
        share_id = meta.get("share_id")
        if not isinstance(item_id, str) or not isinstance(share_id, str):
            continue
        item_type = meta.get("item_type")
        # Only login + custom items can carry env vars; skip the rest to
        # avoid needless `item view` calls (each one logs an access reason).
        if item_type not in (None, "login", "custom"):
            continue
        try:
            payload = _view_item(cli, share_id, item_id, agent_reason, session_dir)
        except RuntimeError as exc:
            warnings.append(str(exc))
            continue
        if payload is None:
            continue
        env, item_warnings = extract_env_from_item(payload)
        warnings.extend(item_warnings)
        for k, v in env.items():
            secrets[k] = v

    entry = _CachedFetch(secrets=secrets, fetched_at=time.time())
    _CACHE[cache_key] = entry
    if use_cache:
        _write_disk_cache(cache_key, entry, home_path)
    return secrets, warnings


# ---------------------------------------------------------------------------
# Public entry point — called from the env_loader injection
# ---------------------------------------------------------------------------


def apply_proton_pass_secrets(
    *,
    enabled: bool,
    access_token_env: str = DEFAULT_TOKEN_ENV,
    vault_name: str = "",
    override_existing: bool = False,
    agent_reason: str = DEFAULT_AGENT_REASON,
    session_dir: Optional[str] = None,
    cache_ttl_seconds: float = 300,
    home_path: Optional[Path] = None,
) -> FetchResult:
    """Pull secrets from Proton Pass and set them on ``os.environ``.

    Defensive by design — any failure returns a :class:`FetchResult` with
    ``error`` set; it never raises.  Mirrors
    ``apply_bitwarden_secrets`` so the env_loader can splat config keys.
    """
    result = FetchResult()
    if not enabled:
        return result

    access_token = os.environ.get(access_token_env, "").strip()
    if not access_token:
        result.error = (
            f"secrets.proton_pass.enabled is true but {access_token_env} is "
            "not set.  Run `hermes secrets proton-pass setup`."
        )
        return result

    if not vault_name:
        result.error = (
            "secrets.proton_pass.vault_name is empty.  "
            "Run `hermes secrets proton-pass setup`."
        )
        return result

    cli = find_pass_cli()
    result.cli_path = cli
    if cli is None:
        result.error = (
            "pass-cli not found on PATH.  Install it from "
            "https://protonpass.github.io/pass-cli/get-started/installation/"
        )
        return result

    try:
        secrets, warnings = fetch_proton_pass_secrets(
            access_token=access_token,
            vault_name=vault_name,
            cli=cli,
            agent_reason=agent_reason,
            session_dir=session_dir,
            cache_ttl_seconds=cache_ttl_seconds,
            home_path=home_path,
        )
    except RuntimeError as exc:
        result.error = str(exc)
        return result

    result.secrets = secrets
    result.warnings.extend(warnings)

    for key, value in secrets.items():
        if key == access_token_env:
            # Never let the vault clobber the very PAT used to fetch it.
            result.skipped.append(key)
            continue
        if not override_existing and os.environ.get(key):
            result.skipped.append(key)
            continue
        os.environ[key] = value
        result.applied.append(key)

    return result


# ---------------------------------------------------------------------------
# Test hook
# ---------------------------------------------------------------------------


def _reset_cache_for_tests(home_path: Optional[Path] = None) -> None:
    """Clear in-process AND disk caches (used by hermetic tests)."""
    _CACHE.clear()
    try:
        _disk_cache_path(home_path).unlink()
    except (OSError, FileNotFoundError):
        pass
