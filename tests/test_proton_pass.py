"""Hermetic tests for the Proton Pass secret source.

These mock ``pass-cli`` entirely (no network, no real vault) and exercise:

* item-JSON -> env-var mapping (login + custom items, invalid names)
* the full fetch path with a fake subprocess runner
* the non-destructive apply semantics (override_existing, bootstrap token)
* the two-layer cache (in-process + disk)

Run with:  pytest tests/ -q
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hermes_proton_pass import proton_pass as pp


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


def _login_item(title: str, password: str) -> dict:
    return {
        "item": {
            "id": "i" * 88,
            "share_id": "s" * 88,
            "content": {
                "title": title,
                "note": "",
                "content": {
                    "Login": {
                        "email": "",
                        "username": "user",
                        "password": password,
                        "urls": [],
                        "totp_uri": "",
                        "passkeys": [],
                    }
                },
                "extra_fields": [],
            },
        }
    }


def _custom_item(fields: list[tuple[str, str]]) -> dict:
    return {
        "item": {
            "id": "c" * 88,
            "share_id": "s" * 88,
            "content": {
                "title": "Hermes Env",
                "note": "",
                "content": {"Custom": {"sections": []}},
                "extra_fields": [
                    {"name": name, "content": {"Hidden": value}}
                    for name, value in fields
                ],
            },
        }
    }


@pytest.fixture(autouse=True)
def _clean_cache(tmp_path):
    pp._reset_cache_for_tests(tmp_path)
    yield
    pp._reset_cache_for_tests(tmp_path)


# ---------------------------------------------------------------------------
# extract_env_from_item
# ---------------------------------------------------------------------------


def test_extract_login_item_title_to_password():
    env, warns = pp.extract_env_from_item(_login_item("OPENAI_API_KEY", "sk-123"))
    assert env == {"OPENAI_API_KEY": "sk-123"}
    assert warns == []


def test_extract_login_item_invalid_name_warns():
    env, warns = pp.extract_env_from_item(_login_item("not a name", "v"))
    assert env == {}
    assert any("not a valid env-var name" in w for w in warns)


def test_extract_login_item_empty_password_skipped():
    env, warns = pp.extract_env_from_item(_login_item("FOO", ""))
    assert env == {}


def test_extract_custom_item_each_field():
    env, warns = pp.extract_env_from_item(
        _custom_item([("ANTHROPIC_API_KEY", "ak-1"), ("GROQ_API_KEY", "gk-2")])
    )
    assert env == {"ANTHROPIC_API_KEY": "ak-1", "GROQ_API_KEY": "gk-2"}
    assert warns == []


def test_extract_custom_item_skips_invalid_and_empty():
    env, warns = pp.extract_env_from_item(
        _custom_item([("GOOD_KEY", "v"), ("bad name", "x"), ("EMPTY", "")])
    )
    assert env == {"GOOD_KEY": "v"}
    assert any("bad name" in w for w in warns)


def test_extract_custom_item_text_field_variant():
    item = {
        "item": {
            "content": {
                "title": "Env",
                "extra_fields": [{"name": "TOKEN_X", "content": {"Text": "tv"}}],
                "content": {"Custom": {"sections": []}},
            }
        }
    }
    env, _ = pp.extract_env_from_item(item)
    assert env == {"TOKEN_X": "tv"}


def test_extract_non_item_payload_is_empty():
    assert pp.extract_env_from_item({}) == ({}, [])
    assert pp.extract_env_from_item({"item": "nope"}) == ({}, [])


# ---------------------------------------------------------------------------
# fetch_proton_pass_secrets (mock the CLI runner)
# ---------------------------------------------------------------------------


class _FakeCLI:
    """Stand-in for pass-cli that answers info/login/item-list/item-view."""

    def __init__(self, list_payload, view_map, *, session_ok=True):
        self.list_payload = list_payload
        self.view_map = view_map  # {item_id: item_json}
        self.session_ok = session_ok
        self.calls: list[list[str]] = []

    def __call__(self, cli, args, env, timeout=30):
        self.calls.append(list(args))
        import subprocess as _sp

        def cp(code, out=""):
            return _sp.CompletedProcess(args, code, stdout=out, stderr="")

        if args[:1] == ["info"]:
            return cp(0 if self.session_ok else 1)
        if args[:1] == ["login"]:
            self.session_ok = True
            return cp(0)
        if args[:2] == ["item", "list"]:
            return cp(0, json.dumps(self.list_payload))
        if args[:2] == ["item", "view"]:
            uri = args[2]  # pass://SHARE/ITEM
            item_id = uri.split("/")[-1]
            payload = self.view_map.get(item_id)
            if payload is None:
                return cp(1, "")
            return cp(0, json.dumps(payload))
        return cp(1, f"unexpected args {args}")


def _patch_runner(monkeypatch, fake: _FakeCLI):
    monkeypatch.setattr(pp, "_run", fake)
    monkeypatch.setattr(pp, "find_pass_cli", lambda: Path("/fake/pass-cli"))


def test_fetch_collects_login_and_custom(monkeypatch, tmp_path):
    list_payload = {
        "items": [
            {"id": "L1", "share_id": "S", "item_type": "login"},
            {"id": "C1", "share_id": "S", "item_type": "custom"},
            {"id": "N1", "share_id": "S", "item_type": "note"},  # skipped
        ]
    }
    view_map = {
        "L1": _login_item("OPENAI_API_KEY", "sk-1"),
        "C1": _custom_item([("ANTHROPIC_API_KEY", "ak-1")]),
    }
    fake = _FakeCLI(list_payload, view_map)
    _patch_runner(monkeypatch, fake)

    secrets, warns = pp.fetch_proton_pass_secrets(
        access_token="pat_abc",
        vault_name="Hermes-Env",
        cli=Path("/fake/pass-cli"),
        use_cache=False,
        home_path=tmp_path,
    )
    assert secrets == {"OPENAI_API_KEY": "sk-1", "ANTHROPIC_API_KEY": "ak-1"}
    # Note item must NOT trigger an item view call.
    viewed = [c for c in fake.calls if c[:2] == ["item", "view"]]
    assert len(viewed) == 2


def test_fetch_logs_in_when_no_session(monkeypatch, tmp_path):
    fake = _FakeCLI(
        {"items": [{"id": "L1", "share_id": "S", "item_type": "login"}]},
        {"L1": _login_item("FOO", "bar")},
        session_ok=False,
    )
    _patch_runner(monkeypatch, fake)
    secrets, _ = pp.fetch_proton_pass_secrets(
        access_token="pat_abc",
        vault_name="V",
        cli=Path("/fake/pass-cli"),
        use_cache=False,
        home_path=tmp_path,
    )
    assert secrets == {"FOO": "bar"}
    assert ["login"] in fake.calls


def test_fetch_uses_disk_cache(monkeypatch, tmp_path):
    fake = _FakeCLI(
        {"items": [{"id": "L1", "share_id": "S", "item_type": "login"}]},
        {"L1": _login_item("FOO", "bar")},
    )
    _patch_runner(monkeypatch, fake)
    kw = dict(
        access_token="pat_abc",
        vault_name="V",
        cli=Path("/fake/pass-cli"),
        cache_ttl_seconds=300,
        home_path=tmp_path,
    )
    s1, _ = pp.fetch_proton_pass_secrets(**kw)
    n_after_first = len(fake.calls)
    # Clear in-process cache; disk cache should still satisfy the next call.
    pp._CACHE.clear()
    s2, _ = pp.fetch_proton_pass_secrets(**kw)
    assert s1 == s2 == {"FOO": "bar"}
    assert len(fake.calls) == n_after_first  # no new CLI calls


def test_fetch_missing_cli_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(pp, "find_pass_cli", lambda: None)
    with pytest.raises(RuntimeError, match="pass-cli not found"):
        pp.fetch_proton_pass_secrets(
            access_token="pat_abc",
            vault_name="V",
            use_cache=False,
            home_path=tmp_path,
        )


# ---------------------------------------------------------------------------
# apply_proton_pass_secrets
# ---------------------------------------------------------------------------


def test_apply_disabled_is_noop(tmp_path):
    res = pp.apply_proton_pass_secrets(enabled=False, home_path=tmp_path)
    assert res.ok
    assert res.applied == []


def test_apply_missing_token_errors(monkeypatch, tmp_path):
    monkeypatch.delenv("PROTON_PASS_PERSONAL_ACCESS_TOKEN", raising=False)
    res = pp.apply_proton_pass_secrets(
        enabled=True, vault_name="V", home_path=tmp_path
    )
    assert not res.ok
    assert "not set" in (res.error or "")


def test_apply_sets_env_and_respects_existing(monkeypatch, tmp_path):
    monkeypatch.setenv("PROTON_PASS_PERSONAL_ACCESS_TOKEN", "pat_abc")
    monkeypatch.setenv("ALREADY_SET", "keep-me")
    fake = _FakeCLI(
        {
            "items": [
                {"id": "L1", "share_id": "S", "item_type": "login"},
                {"id": "L2", "share_id": "S", "item_type": "login"},
            ]
        },
        {
            "L1": _login_item("NEW_KEY", "new-val"),
            "L2": _login_item("ALREADY_SET", "should-not-apply"),
        },
    )
    _patch_runner(monkeypatch, fake)

    res = pp.apply_proton_pass_secrets(
        enabled=True,
        vault_name="V",
        override_existing=False,
        home_path=tmp_path,
    )
    assert res.ok, res.error
    assert "NEW_KEY" in res.applied
    assert "ALREADY_SET" in res.skipped
    import os

    assert os.environ["NEW_KEY"] == "new-val"
    assert os.environ["ALREADY_SET"] == "keep-me"


def test_apply_override_existing(monkeypatch, tmp_path):
    monkeypatch.setenv("PROTON_PASS_PERSONAL_ACCESS_TOKEN", "pat_abc")
    monkeypatch.setenv("OVERRIDE_ME", "old")
    fake = _FakeCLI(
        {"items": [{"id": "L1", "share_id": "S", "item_type": "login"}]},
        {"L1": _login_item("OVERRIDE_ME", "fresh")},
    )
    _patch_runner(monkeypatch, fake)
    res = pp.apply_proton_pass_secrets(
        enabled=True, vault_name="V", override_existing=True, home_path=tmp_path
    )
    import os

    assert os.environ["OVERRIDE_ME"] == "fresh"
    assert "OVERRIDE_ME" in res.applied


def test_apply_never_overrides_bootstrap_token(monkeypatch, tmp_path):
    monkeypatch.setenv("PROTON_PASS_PERSONAL_ACCESS_TOKEN", "pat_real")
    fake = _FakeCLI(
        {"items": [{"id": "L1", "share_id": "S", "item_type": "login"}]},
        {"L1": _login_item("PROTON_PASS_PERSONAL_ACCESS_TOKEN", "pat_evil")},
    )
    _patch_runner(monkeypatch, fake)
    res = pp.apply_proton_pass_secrets(
        enabled=True, vault_name="V", override_existing=True, home_path=tmp_path
    )
    import os

    assert os.environ["PROTON_PASS_PERSONAL_ACCESS_TOKEN"] == "pat_real"
    assert "PROTON_PASS_PERSONAL_ACCESS_TOKEN" in res.skipped


def test_is_valid_env_name():
    assert pp._is_valid_env_name("OPENAI_API_KEY")
    assert pp._is_valid_env_name("_X")
    assert not pp._is_valid_env_name("1ABC")
    assert not pp._is_valid_env_name("has space")
    assert not pp._is_valid_env_name("")
