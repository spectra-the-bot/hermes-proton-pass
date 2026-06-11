"""CLI handlers for ``hermes secrets proton-pass ...``.

Subcommands:
    setup    — interactive wizard: store PAT, pick vault, test fetch
    status   — show current config + pass-cli version + session state
    sync     — run a fetch right now and show what would be applied
    disable  — flip ``secrets.proton_pass.enabled`` to False

This module is installed alongside Hermes by ``install.py`` and wired
into the ``hermes secrets`` parser.  It depends only on Hermes's public
CLI config helpers plus :mod:`hermes_proton_pass`.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from hermes_proton_pass import proton_pass as pp
from hermes_cli.config import (
    get_env_path,
    load_config,
    save_config,
    save_env_value,
)

try:
    from hermes_cli.secret_prompt import masked_secret_prompt
except Exception:  # noqa: BLE001 — fall back to getpass if the helper moves
    from getpass import getpass as _getpass

    def masked_secret_prompt(prompt: str) -> str:  # type: ignore[misc]
        return _getpass(prompt)


# ---------------------------------------------------------------------------
# Argparse wiring
# ---------------------------------------------------------------------------


def register_cli(parent_parser: argparse.ArgumentParser) -> None:
    """Attach the ``proton-pass`` subcommand tree to a parent parser."""
    sub = parent_parser.add_subparsers(dest="secrets_pp_command")

    setup = sub.add_parser(
        "setup",
        help="Interactive wizard: store PAT, pick vault, test fetch",
    )
    setup.add_argument(
        "--vault-name",
        help="Pre-select the vault to sync from instead of prompting",
    )
    setup.add_argument(
        "--access-token",
        help="Provide the Personal Access Token non-interactively (stored in .env)",
    )
    setup.set_defaults(func=cmd_setup)

    status = sub.add_parser("status", help="Show config + pass-cli + session")
    status.set_defaults(func=cmd_status)

    sync = sub.add_parser("sync", help="Fetch secrets now and report what changed")
    sync.add_argument(
        "--apply",
        action="store_true",
        help="Export the secrets into the current shell's env (default: dry-run)",
    )
    sync.set_defaults(func=cmd_sync)

    disable = sub.add_parser("disable", help="Turn off the Proton Pass integration")
    disable.set_defaults(func=cmd_disable)


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


def cmd_setup(args: argparse.Namespace) -> int:
    console = Console()
    console.print(
        Panel.fit(
            "[bold]Proton Pass setup[/bold]\n\n"
            "Need a Personal Access Token (PAT)? In Proton Pass:\n"
            "  Settings -> [your account] -> create a PAT for pass-cli\n\n"
            "Make sure [cyan]pass-cli[/cyan] is installed:\n"
            "  https://protonpass.github.io/pass-cli/get-started/installation/",
            border_style="cyan",
        )
    )

    # ------------------------------------------------------------------- CLI
    console.print()
    console.print("[bold]Step 1[/bold]  Locate pass-cli")
    cli = pp.find_pass_cli()
    if cli is None:
        console.print("  [red]X pass-cli not found on PATH.[/red]")
        console.print(
            "  Install it from "
            "https://protonpass.github.io/pass-cli/get-started/installation/"
        )
        return 1
    console.print(f"  [green]OK[/green] {cli}  ({_pass_cli_version(cli)})")

    # -- non-interactive guard --
    if not sys.stdin.isatty():
        missing = []
        if not (args.access_token and args.access_token.strip()):
            missing.append("--access-token")
        if not (args.vault_name and args.vault_name.strip()):
            missing.append("--vault-name")
        if missing:
            console.print(
                f"  [red]Non-interactive mode (no TTY) requires all setup flags.[/red]\n"
                f"  Missing: {', '.join(missing)}\n\n"
                "  Usage:\n"
                "    hermes secrets proton-pass setup \\\n"
                "      --access-token 'pat_xxx' \\\n"
                "      --vault-name 'Hermes-Env'"
            )
            return 1

    # ------------------------------------------------------------------- PAT
    console.print()
    console.print("[bold]Step 2[/bold]  Provide your Personal Access Token")
    cfg = load_config()
    secrets_cfg = cfg.setdefault("secrets", {}).setdefault("proton_pass", {})
    token_env = secrets_cfg.get("access_token_env", pp.DEFAULT_TOKEN_ENV)

    token = (args.access_token or "").strip()
    if not token:
        token = masked_secret_prompt(f"  Paste PAT ({token_env}): ").strip()
    if not token:
        console.print("  [red]Empty token, aborting.[/red]")
        return 1

    save_env_value(token_env, token)
    os.environ[token_env] = token
    console.print(f"  [green]OK[/green] stored in {get_env_path()} as {token_env}")

    session_dir = secrets_cfg.get("session_dir", "") or _default_session_dir()

    # ------------------------------------------------------------------ vault
    if args.vault_name and args.vault_name.strip():
        vault_name = args.vault_name.strip()
    else:
        console.print()
        console.print("[bold]Step 3[/bold]  Pick a vault")
        vaults = _list_vaults(cli, token, session_dir, console)
        if vaults is None:
            return 1
        if not vaults:
            console.print("  [yellow]No vaults visible to this token.[/yellow]")
            return 1

        table = Table(show_header=True, header_style="bold")
        table.add_column("#", style="cyan", width=4)
        table.add_column("Name")
        for i, v in enumerate(vaults, 1):
            table.add_row(str(i), v)
        console.print(table)

        vault_name = ""
        while True:
            choice = console.input(f"  Select vault [1-{len(vaults)}]: ").strip()
            try:
                idx = int(choice)
            except ValueError:
                console.print("  [red]Enter a number.[/red]")
                continue
            if 1 <= idx <= len(vaults):
                vault_name = vaults[idx - 1]
                break
            console.print(f"  [red]Out of range — pick 1-{len(vaults)}.[/red]")

    # ------------------------------------------------------------------- test
    console.print()
    console.print("[bold]Step 4[/bold]  Test fetch")
    try:
        secrets, warnings = pp.fetch_proton_pass_secrets(
            access_token=token,
            vault_name=vault_name,
            cli=cli,
            agent_reason=secrets_cfg.get("agent_reason", pp.DEFAULT_AGENT_REASON),
            session_dir=session_dir,
            use_cache=False,
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"  [red]X Fetch failed: {exc}[/red]")
        return 1

    if not secrets:
        console.print(
            "  [yellow]Fetch succeeded but no mappable secrets found in that "
            "vault.[/yellow]\n"
            "  Add a login item (title = ENV name, password = value) or a "
            "custom item (each field name = ENV name)."
        )
    else:
        table = Table(show_header=True, header_style="bold")
        table.add_column("Name", style="cyan")
        table.add_column("Status")
        for key in sorted(secrets):
            if key == token_env:
                status = "[dim]bootstrap token — never overrides itself[/dim]"
            elif os.environ.get(key):
                status = "[yellow]already set in env (will be overwritten)[/yellow]"
            else:
                status = "[green]new[/green]"
            table.add_row(key, status)
        console.print(table)
    for w in warnings:
        console.print(f"  [yellow]warning:[/yellow] {w}")

    # ------------------------------------------------------------------- save
    secrets_cfg["enabled"] = True
    secrets_cfg["vault_name"] = vault_name
    secrets_cfg.setdefault("access_token_env", token_env)
    secrets_cfg.setdefault("agent_reason", pp.DEFAULT_AGENT_REASON)
    secrets_cfg.setdefault("session_dir", "")
    secrets_cfg.setdefault("cache_ttl_seconds", 300)
    secrets_cfg.setdefault("override_existing", True)
    save_config(cfg)

    console.print()
    console.print(
        "[green]OK Proton Pass is enabled.[/green]  "
        "Secrets will be pulled at the start of every Hermes process."
    )
    console.print(
        "  Status:  [cyan]hermes secrets proton-pass status[/cyan]\n"
        "  Refresh: [cyan]hermes secrets proton-pass sync[/cyan]\n"
        "  Disable: [cyan]hermes secrets proton-pass disable[/cyan]"
    )
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    console = Console()
    cfg = load_config()
    pp_cfg = (cfg.get("secrets") or {}).get("proton_pass") or {}

    enabled = bool(pp_cfg.get("enabled"))
    token_env = pp_cfg.get("access_token_env", pp.DEFAULT_TOKEN_ENV)
    vault_name = pp_cfg.get("vault_name", "")
    token_set = bool(os.environ.get(token_env))

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("", style="bold")
    table.add_column("")
    table.add_row("Enabled", _yn(enabled))
    table.add_row("Token env var", token_env)
    table.add_row("Token in env", _yn(token_set))
    table.add_row("Vault", vault_name or "[dim](unset)[/dim]")
    table.add_row("Override existing", _yn(bool(pp_cfg.get("override_existing", False))))
    table.add_row("Cache TTL (s)", str(pp_cfg.get("cache_ttl_seconds", 300)))

    cli = pp.find_pass_cli()
    if cli:
        table.add_row("pass-cli", f"{cli} ({_pass_cli_version(cli)})")
        session_dir = pp_cfg.get("session_dir", "") or _default_session_dir()
        table.add_row("Session", _session_state(cli, session_dir))
    else:
        table.add_row("pass-cli", "[yellow]not installed[/yellow]")

    console.print(Panel(table, title="Proton Pass", border_style="cyan"))

    if not enabled:
        console.print("\n  Run [cyan]hermes secrets proton-pass setup[/cyan] to enable.")
        return 0
    if not token_set:
        console.print(
            f"\n  [yellow]Enabled but {token_env} is not set — Hermes will skip "
            "Proton Pass and warn on next startup.[/yellow]"
        )
    if not vault_name:
        console.print(
            "\n  [yellow]Enabled but no vault_name — nothing to fetch.[/yellow]"
        )
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    console = Console()
    cfg = load_config()
    pp_cfg = (cfg.get("secrets") or {}).get("proton_pass") or {}
    if not pp_cfg.get("enabled"):
        console.print(
            "[yellow]Proton Pass integration is disabled.  Run "
            "`hermes secrets proton-pass setup` first.[/yellow]"
        )
        return 1

    token_env = pp_cfg.get("access_token_env", pp.DEFAULT_TOKEN_ENV)
    token = os.environ.get(token_env, "").strip()
    if not token:
        console.print(f"[red]{token_env} is not set.[/red]")
        return 1

    vault_name = pp_cfg.get("vault_name", "")
    if not vault_name:
        console.print("[red]No vault_name configured.[/red]")
        return 1

    try:
        secrets, warnings = pp.fetch_proton_pass_secrets(
            access_token=token,
            vault_name=vault_name,
            agent_reason=pp_cfg.get("agent_reason", pp.DEFAULT_AGENT_REASON),
            session_dir=pp_cfg.get("session_dir", "") or _default_session_dir(),
            use_cache=False,
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Fetch failed: {exc}[/red]")
        return 1

    if not secrets:
        console.print("[yellow]No mappable secrets in vault.[/yellow]")
        return 0

    override = bool(pp_cfg.get("override_existing", False)) or args.apply
    table = Table(show_header=True, header_style="bold")
    table.add_column("Name", style="cyan")
    table.add_column("Action")
    applied = 0
    for key in sorted(secrets):
        if key == token_env:
            table.add_row(key, "[dim]skip (bootstrap token)[/dim]")
            continue
        already = bool(os.environ.get(key))
        if already and not override:
            table.add_row(key, "[dim]skip (already set)[/dim]")
            continue
        if args.apply:
            os.environ[key] = secrets[key]
            applied += 1
            table.add_row(key, "[green]exported[/green]" + (" (overrode)" if already else ""))
        else:
            table.add_row(key, "[green]would export[/green]" + (" (overrides)" if already else ""))

    console.print(table)
    for w in warnings:
        console.print(f"[yellow]warning:[/yellow] {w}")

    if not args.apply:
        console.print(
            "\n  This was a dry-run — secrets are picked up automatically on the "
            "next [cyan]hermes[/cyan] invocation.  Re-run with [cyan]--apply[/cyan] "
            "to export into the current shell instead."
        )
    else:
        console.print(f"\n  [green]Exported {applied} secret(s) into current process.[/green]")
    return 0


def cmd_disable(args: argparse.Namespace) -> int:
    console = Console()
    cfg = load_config()
    pp_cfg = cfg.setdefault("secrets", {}).setdefault("proton_pass", {})
    pp_cfg["enabled"] = False
    save_config(cfg)
    console.print(
        "[green]Disabled.[/green]  Proton Pass secrets will NOT be pulled on the "
        "next Hermes invocation.\n"
        "  Your PAT is left in .env — remove it manually if you also want to "
        "revoke the credential."
    )
    return 0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _yn(b: bool) -> str:
    return "[green]yes[/green]" if b else "[dim]no[/dim]"


def _default_session_dir() -> str:
    home = os.environ.get("HERMES_HOME") or str(Path.home() / ".hermes")
    return str(Path(home) / "cache" / "proton-pass-session")


def _pass_cli_version(cli: Path) -> str:
    try:
        res = subprocess.run(
            [str(cli), "--version"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0:
            return (res.stdout or res.stderr).strip().splitlines()[0]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "version unknown"


def _session_state(cli: Path, session_dir: str) -> str:
    env = os.environ.copy()
    env["PROTON_PASS_SESSION_DIR"] = session_dir
    env.setdefault("NO_COLOR", "1")
    try:
        res = subprocess.run(
            [str(cli), "info"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "[yellow]unknown[/yellow]"
    if res.returncode == 0:
        return "[green]active[/green]"
    return "[dim]not logged in (will log in with PAT on next fetch)[/dim]"


def _list_vaults(
    cli: Path, token: str, session_dir: str, console: Console
) -> Optional[List[str]]:
    """Ensure a session, then return vault names, or None on failure."""
    env = os.environ.copy()
    env["PROTON_PASS_SESSION_DIR"] = session_dir
    env.setdefault("NO_COLOR", "1")

    # Ensure session (login with PAT if needed).
    try:
        info = subprocess.run(
            [str(cli), "info"], env=env, capture_output=True, text=True, timeout=15
        )
        if info.returncode != 0:
            login_env = dict(env)
            login_env["PROTON_PASS_PERSONAL_ACCESS_TOKEN"] = token
            login = subprocess.run(
                [str(cli), "login"],
                env=login_env,
                capture_output=True,
                text=True,
                timeout=45,
            )
            if login.returncode != 0:
                err = (login.stderr or login.stdout).strip()[:300]
                console.print(f"  [red]pass-cli login failed: {err}[/red]")
                return None
    except (OSError, subprocess.TimeoutExpired) as exc:
        console.print(f"  [red]Couldn't establish a session: {exc}[/red]")
        return None

    try:
        res = subprocess.run(
            [str(cli), "vault", "list", "--output", "json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        console.print(f"  [red]Couldn't list vaults: {exc}[/red]")
        return None

    if res.returncode != 0:
        console.print(f"  [red]pass-cli vault list failed: {(res.stderr or res.stdout).strip()[:200]}[/red]")
        return None

    try:
        payload = json.loads(res.stdout.strip() or "[]")
    except json.JSONDecodeError:
        console.print("  [red]pass-cli vault list returned non-JSON.[/red]")
        return None

    rows = payload.get("vaults") if isinstance(payload, dict) else payload
    names: List[str] = []
    for v in rows or []:
        if isinstance(v, dict):
            name = v.get("name")
            if isinstance(name, str):
                names.append(name)
    return names
