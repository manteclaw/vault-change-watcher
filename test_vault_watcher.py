#!/usr/bin/env python3
"""Tests for the vault-watcher's changed/unchanged contract.

Run: python3 -m pytest test_vault_watcher.py   (or just python3 test_vault_watcher.py)

Uses throwaway workspaces in temp dirs and a fake vault script that records
its invocations, so no real secrets or vault are involved.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("vault_watcher", HERE / "vault-watcher.py")
vw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vw)

FAKE_VAULT = """#!/usr/bin/env python3
import os, sys
marker = os.environ.get("FAKE_VAULT_MARKER")
if marker:
    with open(marker, "a") as f:
        f.write("encrypt\\n")
sys.exit(0 if os.environ.get("VAULT_PASSWORD") else 3)
"""


def make_workspace(tmp: Path) -> tuple:
    ws = tmp / "ws"
    ws.mkdir()
    (ws / "credential-vault.py").write_text(FAKE_VAULT)
    state = ws / ".state" / "state.json"
    return ws, state


def run_check(ws: Path, state: Path, marker: Path) -> int:
    env = dict(os.environ)
    env["VAULT_PASSWORD"] = "test-only-not-a-real-password"
    env["FAKE_VAULT_MARKER"] = str(marker)
    old_pw, old_marker = os.environ.get("VAULT_PASSWORD"), os.environ.get("FAKE_VAULT_MARKER")
    os.environ["VAULT_PASSWORD"] = env["VAULT_PASSWORD"]
    os.environ["FAKE_VAULT_MARKER"] = env["FAKE_VAULT_MARKER"]
    try:
        return vw.check_changes(ws, state, ws / "credential-vault.py")
    finally:
        if old_pw is None:
            os.environ.pop("VAULT_PASSWORD", None)
        else:
            os.environ["VAULT_PASSWORD"] = old_pw
        if old_marker is None:
            os.environ.pop("FAKE_VAULT_MARKER", None)
        else:
            os.environ["FAKE_VAULT_MARKER"] = old_marker


def test_first_run_records_baseline_and_encrypts():
    with tempfile.TemporaryDirectory() as td:
        ws, state = make_workspace(Path(td))
        (ws / ".env").write_text("EXAMPLE_KEY=placeholder\n")
        marker = Path(td) / "calls.txt"
        assert run_check(ws, state, marker) == 0
        saved = json.loads(state.read_text())
        assert ".env" in saved["files"]
        assert saved["last_vault"] is not None
        assert marker.read_text().count("encrypt") == 1


def test_unchanged_second_run_does_not_encrypt():
    with tempfile.TemporaryDirectory() as td:
        ws, state = make_workspace(Path(td))
        (ws / ".env").write_text("EXAMPLE_KEY=placeholder\n")
        marker = Path(td) / "calls.txt"
        assert run_check(ws, state, marker) == 0
        assert run_check(ws, state, marker) == 0
        assert marker.read_text().count("encrypt") == 1  # no second encrypt


def test_edit_triggers_reencrypt():
    with tempfile.TemporaryDirectory() as td:
        ws, state = make_workspace(Path(td))
        env_file = ws / ".env"
        env_file.write_text("EXAMPLE_KEY=one\n")
        marker = Path(td) / "calls.txt"
        assert run_check(ws, state, marker) == 0
        env_file.write_text("EXAMPLE_KEY=two\n")
        assert run_check(ws, state, marker) == 0
        assert marker.read_text().count("encrypt") == 2


def test_delete_is_a_change():
    with tempfile.TemporaryDirectory() as td:
        ws, state = make_workspace(Path(td))
        env_file = ws / ".env"
        env_file.write_text("EXAMPLE_KEY=one\n")
        marker = Path(td) / "calls.txt"
        assert run_check(ws, state, marker) == 0
        env_file.unlink()
        assert run_check(ws, state, marker) == 0
        assert marker.read_text().count("encrypt") == 2
        assert json.loads(state.read_text())["files"] == {}


def test_examples_and_venvs_are_excluded():
    with tempfile.TemporaryDirectory() as td:
        ws, state = make_workspace(Path(td))
        (ws / ".env.example").write_text("EXAMPLE_KEY=x\n")
        venv = ws / ".venv"
        venv.mkdir()
        (venv / ".env").write_text("EXAMPLE_KEY=x\n")
        hashes = vw.scan_hashes(ws)
        assert hashes == {}


def test_no_password_means_no_encrypt_and_failure():
    with tempfile.TemporaryDirectory() as td:
        ws, state = make_workspace(Path(td))
        (ws / ".env").write_text("EXAMPLE_KEY=one\n")
        os.environ.pop("VAULT_PASSWORD", None)
        rc = vw.check_changes(ws, state, ws / "credential-vault.py")
        assert rc == 1


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {t.__name__}: {e}")
    sys.exit(1 if failed else 0)
