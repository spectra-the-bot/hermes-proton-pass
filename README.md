# hermes-proton-pass

A **[Proton Pass](https://proton.me/pass)** secret source for the
[Hermes agent](https://hermes-agent.nousresearch.com/).

Hermes can pull API keys from an external secret manager at process
startup instead of storing them in `~/.hermes/.env`. Out of the box it
ships one backend — Bitwarden Secrets Manager. This package adds
**Proton Pass** as a second backend, using the official
[`pass-cli`](https://protonpass.github.io/pass-cli/), and wires it in
behind the same `hermes secrets …` interface:

```
hermes secrets proton-pass setup     # store PAT, pick a vault, test fetch
hermes secrets proton-pass status    # show config + pass-cli + session
hermes secrets proton-pass sync      # fetch now (dry-run; --apply to export)
hermes secrets proton-pass disable   # turn it off
```

Once enabled, every other provider key (OpenAI, Anthropic, OpenRouter,
…) can live in a Proton Pass vault and be injected into the environment
at startup. The only bootstrap secret that stays in `.env` is your
Proton Pass **Personal Access Token (PAT)**.

---

## How it works

```
.env  ──(PAT)──►  pass-cli  ──►  vault items  ──►  os.environ  ──►  Hermes
```

At startup, after `.env` is loaded but before Hermes reads credentials,
the integration:

1. Ensures a live `pass-cli` session in an **isolated session dir**
   (so it never clobbers your interactive `pass-cli` login). If there's
   no session, it logs in non-interactively with the PAT.
2. Lists items in the configured vault and maps them to environment
   variables (see [Mapping convention](#mapping-convention)).
3. Sets those env vars **non-destructively** by default — values
   already present in `.env` or the shell win unless
   `override_existing` is true.

Results are cached in-process and on disk for `cache_ttl_seconds` so
back-to-back `hermes` invocations don't re-hit Proton Pass. **Failures
never block startup** — a missing CLI, no network, or an expired PAT
emits a one-line warning and Hermes continues with whatever credentials
`.env` already had.

### Mapping convention

A Proton Pass vault holds *items*, not flat `KEY=VALUE` pairs, so the
integration uses a simple, predictable convention:

| Item type   | Becomes                              | Env-var name        | Value              |
|-------------|--------------------------------------|---------------------|--------------------|
| **Login**   | one env var                          | the item **title**  | the **password**   |
| **Custom**  | one env var **per custom field**     | each field **name** | each field value   |

- One-secret-per-item → use a **login** item (title = `OPENAI_API_KEY`,
  password = the key).
- A whole `.env` in one place → use a **custom** item and add one field
  per key (field name = `ANTHROPIC_API_KEY`, value = the key).

Names that aren't valid POSIX env-var identifiers (must match
`[A-Za-z_][A-Za-z0-9_]*`) are skipped with a warning. Empty values are
skipped silently. Items of other types (notes, cards, …) are ignored.

> **Tip:** put a dedicated vault (e.g. `Hermes-Env`) aside for this so
> only the secrets you intend to expose get pulled.

---

## Requirements

- A working **Hermes** install (a directory containing `agent/` and
  `hermes_cli/`).
- **`pass-cli`** installed and on `PATH`
  ([install guide](https://protonpass.github.io/pass-cli/get-started/installation/)).
- A Proton Pass **Personal Access Token**. `pass-cli` agent sessions are
  read-only, which is exactly what a secret source wants.

---

## Install

```bash
git clone https://github.com/spectra-the-bot/hermes-proton-pass.git
cd hermes-proton-pass
python install.py            # auto-detects your Hermes root
```

`install.py` is **idempotent** and **reversible**. It:

- copies the `hermes_proton_pass` package next to `agent/` and
  `hermes_cli/` so it's importable;
- adds a `secrets.proton_pass` block to `hermes_cli/config.py`;
- patches `hermes_cli/env_loader.py` to pull from Proton Pass at startup
  (applied independently of Bitwarden — it runs whether or not the
  Bitwarden backend is enabled);
- registers the `hermes secrets proton-pass …` subcommand in
  `hermes_cli/main.py`.

Every edit is guarded by a unique marker comment, and a `*.pp-bak`
backup is written before the first change to each file. Re-running is a
no-op.

Auto-detection order: `--hermes-root` flag → `$HERMES_AGENT_ROOT` →
the `Project:` path reported by `hermes --version` → `~/.hermes/hermes-agent`.

```bash
python install.py --hermes-root /path/to/hermes-agent   # explicit
python install.py --uninstall                           # remove cleanly
```

> Re-run `python install.py` after a Hermes upgrade if an update ever
> overwrites the patched files.

---

## Configure

```bash
hermes secrets proton-pass setup
```

The wizard stores your PAT in `~/.hermes/.env`, lets you pick a vault,
and runs a test fetch showing which env vars would be set (values
hidden). It writes config to `config.yaml`:

```yaml
secrets:
  proton_pass:
    enabled: true
    access_token_env: PROTON_PASS_PERSONAL_ACCESS_TOKEN
    vault_name: Hermes-Env
    agent_reason: "Hermes startup: loading configured API credentials"
    session_dir: ""          # empty => <hermes_home>/cache/proton-pass-session
    cache_ttl_seconds: 300
    override_existing: true
```

| Key                 | Meaning                                                                 |
|---------------------|-------------------------------------------------------------------------|
| `enabled`           | Master switch.                                                          |
| `access_token_env`  | Env var (in `.env`) holding the PAT. The one bootstrap secret.          |
| `vault_name`        | Vault to pull secrets from.                                            |
| `agent_reason`      | Reason string Proton Pass requires for each `item view`.               |
| `session_dir`       | Isolated `pass-cli` session dir. Empty → a default under `cache/`.     |
| `cache_ttl_seconds` | How long to cache fetched secrets. `0` disables caching.              |
| `override_existing` | If true, vault values overwrite existing env vars (good for rotation). |

The PAT used to authenticate is **never** overwritten by a vault item of
the same name.

---

## Security notes

- The PAT is the only secret in `.env`; everything else can live in
  Proton Pass and rotate centrally.
- The disk cache (`<hermes_home>/cache/proton_pass_cache.json`) holds
  fetched secret **values** (mode `0600`), never the PAT. It's
  plaintext-equivalent to `.env`. Set `cache_ttl_seconds: 0` to disable
  it.
- `pass-cli` agent reads require a human-readable reason; the configured
  `agent_reason` is sent with every `item view`, so accesses are
  auditable on the Proton side.
- The integration is read-only — it never writes to your vault.

---

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

The test suite mocks `pass-cli` entirely (no network, no real vault) and
covers item→env mapping, the fetch path, login/override semantics, the
bootstrap-token guard, and the two-layer cache.

---

## License

MIT — see [LICENSE](LICENSE).

Not affiliated with Proton AG or Nous Research. "Proton Pass" and
"Hermes" are trademarks of their respective owners.
