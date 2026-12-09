#!/usr/bin/env python3
"""
Vault Watcher — detect .env changes and trigger re-encryption into a credential vault.

The gap this closes: you edit a key in a plaintext .env, and the encrypted
vault copy silently goes stale until someone remembers to re-run the vault.
This watcher hashes every .env file in a workspace, compares the hashes
against a state file, and when anything changed (edited, added, deleted) it
runs your vault's encrypt command so the vault copy is current again.

It only ever hashes file contents for change detection. It never reads,
prints, or logs secret values.

Usage:
    python3 vault-watcher.py                 # single check (default)
    python3 vault-watcher.py daemon          # same, intended for cron
    python3 vault-watcher.py force           # re-encrypt regardless of changes
    python3 vault-watcher.py install-cron    # add a */5 crontab entry

Configuration (CLI flag > env var > default):
    --workspace DIR     VAULT_WATCHER_WORKSPACE   default: current directory
    --state FILE        VAULT_WATCHER_STATE       default: <workspace>/.state/vault-watcher-state.json
    --vault-script F    VAULT_SCRIPT              default: <workspace>/credential-vault.py
    --log-file FILE     VAULT_WATCHER_LOG         default: <workspace>/.state/vault-watcher.log

The vault password is read from the VAULT_PASSWORD environment variable and
passed through to the vault script's environment only. It is never written
to disk or printed by this tool.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

EXCLUDE_PARTS = ("example", "template", "sample", "venv", "node_modules", "__pycache__")


def find_env_files(workspace: Path) -> list:
    """Find all .env files under workspace, excluding examples/templates/venvs."""
    files = []
    for env_file in sorted(workspace.rglob(".env")):
        path_str = str(env_file)
        if any(x in path_str for x in EXCLUDE_PARTS):
            continue
        files.append(env_file)
    return files


def compute_hash(filepath: Path) -> str:
    """SHA-256 (truncated) of file contents — change detection only."""
    try:
        return hashlib.sha256(filepath.read_bytes()).hexdigest()[:16]
    except OSError:
        return ""


def load_state(state_file: Path) -> dict:
    if state_file.exists():
        try:
            return json.loads(state_file.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return {"files": {}, "last_check": None, "last_vault": None}


def save_state(state_file: Path, state: dict) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(state, indent=2))


def trigger_vault_encrypt(vault_script: Path) -> bool:
    """Run the vault's encrypt command. Password comes from VAULT_PASSWORD env."""
    pw = os.getenv("VAULT_PASSWORD")
    if not pw:
        print("VAULT_PASSWORD not set, skipping auto-encrypt")
        return False
    if not vault_script.exists():
        print(f"Vault script not found: {vault_script}")
        return False

    env = os.environ.copy()
    env["VAULT_PASSWORD"] = pw
    try:
        result = subprocess.run(
            [sys.executable, str(vault_script), "encrypt"],
            env=env, capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as e:
        print(f"Vault encrypt error: {e}")
        return False
    if result.returncode != 0:
        print(f"Vault encrypt failed: {result.stderr[:200]}")
        return False
    return True


def scan_hashes(workspace: Path) -> dict:
    """Map workspace-relative path -> content hash for every tracked .env."""
    return {
        str(f.relative_to(workspace)): compute_hash(f)
        for f in find_env_files(workspace)
    }


def check_changes(workspace: Path, state_file: Path, vault_script: Path) -> int:
    state = load_state(state_file)
    new_hashes = scan_hashes(workspace)
    old_hashes = state.get("files", {})

    changed = False
    for rel, h in new_hashes.items():
        old = old_hashes.get(rel)
        if old != h:
            if old is not None:
                print(f"   Changed: {rel}")
            changed = True
    for old_file in old_hashes:
        if old_file not in new_hashes:
            print(f"   Deleted: {old_file}")
            changed = True

    if not changed:
        print(f"No .env changes since last check ({state.get('last_check', 'never')})")
        return 0

    print(f"{len(new_hashes)} .env files tracked, changes detected")

    # Update state BEFORE encrypting, so a failing vault run cannot loop.
    state["files"] = new_hashes
    state["last_check"] = datetime.now().isoformat()
    save_state(state_file, state)

    print("Triggering vault re-encryption...")
    if trigger_vault_encrypt(vault_script):
        state["last_vault"] = datetime.now().isoformat()
        save_state(state_file, state)
        print("Vault updated")
        return 0
    print("Vault update FAILED — encrypted copy may be stale")
    return 1


def force_encrypt(workspace: Path, state_file: Path, vault_script: Path) -> int:
    state = load_state(state_file)
    state["files"] = scan_hashes(workspace)
    state["last_check"] = datetime.now().isoformat()
    save_state(state_file, state)
    return 0 if trigger_vault_encrypt(vault_script) else 1


def install_cron(workspace: Path, log_file: Path) -> int:
    script = Path(__file__).resolve()
    cron_line = (
        f"*/5 * * * * cd {workspace} && {sys.executable} {script} daemon "
        f">> {log_file} 2>&1"
    )
    result = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    current = result.stdout if result.returncode == 0 else ""
    if "vault-watcher" in current:
        print("Already in crontab")
        return 0
    new_cron = current.rstrip("\n")
    if new_cron:
        new_cron += "\n"
    new_cron += "# vault-watcher — re-encrypts .env changes into the vault\n"
    new_cron += cron_line + "\n"
    proc = subprocess.run(["crontab", "-"], input=new_cron, text=True)
    if proc.returncode == 0:
        print("Cron installed: checks every 5 minutes")
        return 0
    print("Cron install failed")
    return 1


def resolve_config(args) -> tuple:
    workspace = Path(
        args.workspace or os.getenv("VAULT_WATCHER_WORKSPACE") or Path.cwd()
    ).resolve()
    state_file = Path(
        args.state or os.getenv("VAULT_WATCHER_STATE")
        or workspace / ".state" / "vault-watcher-state.json"
    )
    vault_script = Path(
        args.vault_script or os.getenv("VAULT_SCRIPT")
        or workspace / "credential-vault.py"
    )
    log_file = Path(
        args.log_file or os.getenv("VAULT_WATCHER_LOG")
        or workspace / ".state" / "vault-watcher.log"
    )
    return workspace, state_file, vault_script, log_file


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("command", nargs="?", default="check",
                        choices=["check", "daemon", "force", "install-cron"])
    parser.add_argument("--workspace")
    parser.add_argument("--state")
    parser.add_argument("--vault-script")
    parser.add_argument("--log-file")
    args = parser.parse_args(argv)

    workspace, state_file, vault_script, log_file = resolve_config(args)

    if args.command in ("check", "daemon"):
        return check_changes(workspace, state_file, vault_script)
    if args.command == "force":
        return force_encrypt(workspace, state_file, vault_script)
    if args.command == "install-cron":
        return install_cron(workspace, log_file)
    return 1


if __name__ == "__main__":
    sys.exit(main())
