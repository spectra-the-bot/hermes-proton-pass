#!/usr/bin/env python3
"""Install the Proton Pass secret source into a live Hermes install.

This wires the ``hermes_proton_pass`` package into Hermes by:

1. Copying the package into the hermes-agent root (so ``import
   hermes_proton_pass`` resolves alongside ``agent`` and ``hermes_cli``).
2. Adding a ``secrets.proton_pass`` defaults block to
   ``hermes_cli/config.py``.
3. Patching ``hermes_cli/env_loader.py`` so secrets are pulled from
   Proton Pass at process startup (right after the Bitwarden source).
4. Registering the ``hermes secrets proton-pass ...`` subcommand in
   ``hermes_cli/main.py``.

Every edit is guarded by a unique marker comment and is therefore
**idempotent** — re-running the installer is a no-op once applied.  A
timestamped ``.bak`` is written before the first edit of each file.

Usage:
    python install.py            # auto-detect Hermes root
    python install.py --hermes-root /path/to/hermes-agent
    python install.py --uninstall

Auto-detection order:
    --hermes-root flag  ->  $HERMES_AGENT_ROOT  ->  the directory that
    contains both ``agent/`` and ``hermes_cli/`` found by importing
    ``hermes_cli`` from the active ``hermes`` on PATH.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import shutil
import subprocess
import sys
from pathlib import Path

MARKER = "# >>> hermes-proton-pass >>>"
MARKER_END = "# <<< hermes-proton-pass <<<"

HERE = Path(__file__).resolve().parent
PKG_SRC = HERE / "src" / "hermes_proton_pass"


# ---------------------------------------------------------------------------
# Hermes root detection
# ---------------------------------------------------------------------------


def detect_hermes_root(explicit: str | None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    import os

    env_root = os.environ.get("HERMES_AGENT_ROOT")
    if env_root:
        candidates.append(Path(env_root).expanduser())

    # Ask the installed `hermes` where it lives.
    hermes = shutil.which("hermes")
    if hermes:
        try:
            out = subprocess.run(
                [hermes, "--version"],
                capture_output=True,
                text=True,
                timeout=20,
            ).stdout
            for line in out.splitlines():
                line = line.strip()
                if line.lower().startswith("project:"):
                    candidates.append(Path(line.split(":", 1)[1].strip()))
        except (OSError, subprocess.TimeoutExpired):
            pass

    # Common default.
    candidates.append(Path.home() / ".hermes" / "hermes-agent")

    for c in candidates:
        if (c / "agent").is_dir() and (c / "hermes_cli").is_dir():
            return c
    raise SystemExit(
        "Could not locate the hermes-agent root (a dir containing both "
        "agent/ and hermes_cli/).  Pass --hermes-root explicitly."
    )


# ---------------------------------------------------------------------------
# Patch helpers
# ---------------------------------------------------------------------------


def _backup(path: Path) -> None:
    bak = path.with_suffix(path.suffix + ".pp-bak")
    if not bak.exists():
        shutil.copy2(path, bak)


def _already(text: str) -> bool:
    return MARKER in text


def insert_after(path: Path, anchor: str, block: str, *, label: str) -> bool:
    """Insert ``block`` (marker-wrapped) immediately after the line that
    contains ``anchor``.  Idempotent per-``label``: a unique marker derived
    from ``label`` guards each individual insertion, so multiple insertions
    into the same file each get their own guard.  Returns True if changed."""
    tag = label.replace(" ", "_")
    start = f"{MARKER} {tag}"
    end = f"{MARKER_END} {tag}"
    text = path.read_text(encoding="utf-8")
    if start in text:
        print(f"  [skip] {label}: already patched")
        return False
    idx = text.find(anchor)
    if idx == -1:
        raise SystemExit(f"  [FAIL] {label}: anchor not found: {anchor!r}")
    line_end = text.find("\n", idx)
    if line_end == -1:
        line_end = len(text)
    wrapped = f"\n{start}\n{block.rstrip()}\n{end}\n"
    new = text[: line_end + 1] + wrapped + text[line_end + 1 :]
    _backup(path)
    path.write_text(new, encoding="utf-8")
    print(f"  [ok]   {label}: patched")
    return True


def insert_before(path: Path, anchor: str, block: str, *, label: str) -> bool:
    """Insert ``block`` (marker-wrapped) immediately before the line that
    contains ``anchor``.  Idempotent per-``label``.  Returns True if changed."""
    tag = label.replace(" ", "_")
    start = f"{MARKER} {tag}"
    end = f"{MARKER_END} {tag}"
    text = path.read_text(encoding="utf-8")
    if start in text:
        print(f"  [skip] {label}: already patched")
        return False
    idx = text.find(anchor)
    if idx == -1:
        raise SystemExit(f"  [FAIL] {label}: anchor not found: {anchor!r}")
    line_start = text.rfind("\n", 0, idx) + 1  # start of the anchor's line
    wrapped = f"{start}\n{block.rstrip()}\n{end}\n\n\n"
    new = text[:line_start] + wrapped + text[line_start:]
    _backup(path)
    path.write_text(new, encoding="utf-8")
    print(f"  [ok]   {label}: patched")
    return True


def remove_marked(path: Path, *, label: str) -> bool:
    text = path.read_text(encoding="utf-8")
    if MARKER not in text:
        print(f"  [skip] {label}: nothing to remove")
        return False
    out_lines: list[str] = []
    skipping = False
    for line in text.splitlines(keepends=True):
        if MARKER in line:
            skipping = True
            continue
        if MARKER_END in line:
            skipping = False
            continue
        if not skipping:
            out_lines.append(line)
    path.write_text("".join(out_lines), encoding="utf-8")
    print(f"  [ok]   {label}: removed")
    return True


# ---------------------------------------------------------------------------
# Install steps
# ---------------------------------------------------------------------------


def step_copy_package(root: Path) -> None:
    dst = root / "hermes_proton_pass"
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(PKG_SRC, dst)
    print(f"  [ok]   package copied -> {dst}")


def step_config(root: Path) -> None:
    path = root / "hermes_cli" / "config.py"
    block = '''            # Proton Pass (pass-cli) secret source.  Mirrors the
            # bitwarden block above; installed by hermes-proton-pass.
            "proton_pass": {
                "enabled": False,
                # Env var holding the Proton Pass Personal Access Token.
                # This is the one bootstrap secret; it lives in
                # ~/.hermes/.env, never in config.yaml.
                "access_token_env": "PROTON_PASS_PERSONAL_ACCESS_TOKEN",
                # Name of the vault to sync secrets from.
                "vault_name": "",
                # Human-readable reason passed to `pass-cli item view`
                # (Proton Pass requires one for agent reads).
                "agent_reason": "Hermes startup: loading configured API credentials",
                # Isolated pass-cli session dir.  Empty => default
                # <hermes_home>/cache/proton-pass-session.
                "session_dir": "",
                "cache_ttl_seconds": 300,
                "override_existing": True,
            },'''
    # Anchor on the bitwarden block's closing — insert a sibling key.
    insert_after(
        path,
        '            "server_url": "",',
        block,
        label="config.py secrets.proton_pass",
    )


def step_env_loader(root: Path) -> None:
    path = root / "hermes_cli" / "env_loader.py"
    block = '''def _apply_proton_pass_source(cfg: dict, home_path) -> None:
    """Pull secrets from Proton Pass (pass-cli) into env, like Bitwarden."""
    pp_cfg = (cfg or {}).get("proton_pass") or {}
    if not pp_cfg.get("enabled"):
        return
    try:
        from hermes_proton_pass import apply_proton_pass_secrets
    except ImportError:
        return
    result = apply_proton_pass_secrets(
        enabled=True,
        access_token_env=pp_cfg.get(
            "access_token_env", "PROTON_PASS_PERSONAL_ACCESS_TOKEN"
        ),
        vault_name=pp_cfg.get("vault_name", ""),
        override_existing=bool(pp_cfg.get("override_existing", True)),
        agent_reason=pp_cfg.get(
            "agent_reason", "Hermes startup: loading configured API credentials"
        ),
        session_dir=(pp_cfg.get("session_dir") or None),
        cache_ttl_seconds=float(pp_cfg.get("cache_ttl_seconds", 300)),
        home_path=home_path,
    )
    if result.applied:
        _sanitize_loaded_credentials()
        for name in result.applied:
            _SECRET_SOURCES[name] = "proton_pass"
        import sys as _sys
        print(
            f"  Proton Pass: applied {len(result.applied)} "
            f"secret{'s' if len(result.applied) != 1 else ''} "
            f"({', '.join(sorted(result.applied))})",
            file=_sys.stderr,
        )
    if result.error:
        import sys as _sys
        print(f"  Proton Pass: {result.error}", file=_sys.stderr)
    for warn in result.warnings:
        import sys as _sys
        print(f"  Proton Pass: {warn}", file=_sys.stderr)'''
    # Insert the proton_pass CALL right after `bw_cfg = ...` but BEFORE the
    # bitwarden early-return (`if not bw_cfg.get("enabled"): return`), so
    # Proton Pass is applied even when Bitwarden is disabled.
    insert_after(
        path,
        "    bw_cfg = (cfg or {}).get(\"bitwarden\") or {}",
        "    try:\n"
        "        _apply_proton_pass_source(cfg, home_path)\n"
        "    except Exception:  # noqa: BLE001 — external sources must never block startup\n"
        "        pass",
        label="env_loader proton_pass call",
    )
    # The helper definition goes just before `def _load_secrets_config` (at
    # module level, NOT inside it).
    insert_before(
        path,
        "def _load_secrets_config(home_path: Path) -> dict:",
        block,
        label="env_loader proton_pass apply",
    )


def step_main(root: Path) -> None:
    path = root / "hermes_cli" / "main.py"
    block = '''    secrets_pp = secrets_subparsers.add_parser(
        "proton-pass",
        aliases=["pp", "proton"],
        help="Proton Pass (pass-cli) integration",
    )
    try:
        from hermes_proton_pass import secrets_cli as _pp_cli
        _pp_cli.register_cli(secrets_pp)

        _orig_dispatch_secrets = secrets_parser.get_default("func")

        def _dispatch_secrets_pp(args):  # noqa: ANN001
            sub = getattr(args, "secrets_command", None)
            pp_sub = getattr(args, "secrets_pp_command", None)
            if sub in ("proton-pass", "pp", "proton") and pp_sub is not None:
                return args.func(args)
            if _orig_dispatch_secrets is not None:
                return _orig_dispatch_secrets(args)
            secrets_parser.print_help()
            return 0

        secrets_parser.set_defaults(func=_dispatch_secrets_pp)
    except Exception:  # noqa: BLE001 — never break `hermes` if the plugin is half-installed
        pass'''
    insert_after(
        path,
        "    _secrets_cli.register_cli(secrets_bw)",
        block,
        label="main.py proton-pass subcommand",
    )


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------


def verify(root: Path) -> bool:
    py = _hermes_python(root)
    code = (
        "import hermes_proton_pass as p;"
        "import hermes_proton_pass.secrets_cli as s;"
        "assert hasattr(p,'apply_proton_pass_secrets');"
        "assert hasattr(s,'register_cli');"
        "print('import-ok', p.__version__)"
    )
    res = subprocess.run([str(py), "-c", code], capture_output=True, text=True, cwd=str(root))
    ok = res.returncode == 0
    print("  verify:", (res.stdout or res.stderr).strip())
    return ok


def _hermes_python(root: Path) -> Path:
    for c in [root / "venv" / "bin" / "python", root / ".venv" / "bin" / "python"]:
        if c.exists():
            return c
    return Path(sys.executable)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--hermes-root", help="Path to the hermes-agent install root")
    ap.add_argument("--uninstall", action="store_true", help="Remove the integration")
    args = ap.parse_args()

    root = detect_hermes_root(args.hermes_root)
    print(f"Hermes root: {root}")
    ts = _dt.datetime.now().isoformat(timespec="seconds")

    if args.uninstall:
        print(f"\nUninstalling ({ts}) ...")
        remove_marked(root / "hermes_cli" / "config.py", label="config.py")
        remove_marked(root / "hermes_cli" / "env_loader.py", label="env_loader.py")
        remove_marked(root / "hermes_cli" / "main.py", label="main.py")
        pkg = root / "hermes_proton_pass"
        if pkg.exists():
            shutil.rmtree(pkg)
            print(f"  [ok]   removed {pkg}")
        print("\nDone.  (.pp-bak backups left in place.)")
        return 0

    print(f"\nInstalling ({ts}) ...")
    step_copy_package(root)
    step_config(root)
    step_env_loader(root)
    step_main(root)

    print("\nVerifying import ...")
    ok = verify(root)
    if not ok:
        print(
            "\n[WARN] Import verification failed.  Check the patched files; "
            "restore from the .pp-bak backups if needed."
        )
        return 1
    print(
        "\nDone.  Next:\n"
        "  hermes secrets proton-pass setup\n"
        "  hermes secrets proton-pass status"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
