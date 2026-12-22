# vault-change-watcher

Close the gap between editing a `.env` and encrypting it.

You edit a key in a plaintext `.env`. Your encrypted credential vault still
holds the old copy. Nothing tells you the two have drifted — until the day
you restore from the vault and the key doesn't work. This watcher hashes
every `.env` file in a workspace, compares the hashes against a state file,
and when anything changes (edit, new file, deletion) it triggers your
vault's encrypt command so the encrypted copy is current again.

It is the change-detection trigger that sits in front of an encryption tool
such as [credential-vault](https://github.com/manteclaw/credential-vault)
(the encryption/Shamir layer itself). This repo is only the watcher.

## How it works

1. Scan the workspace for `.env` files, skipping anything whose path
   contains `example`, `template`, `sample`, `venv`, `node_modules`, or
   `__pycache__`.
2. SHA-256 hash each file's contents (truncated to 16 hex chars — change
   detection only).
3. Compare against the hashes in the state file. Any difference — changed,
   new, or deleted — counts as drift.
4. On drift: update the state file first (so a failing vault run can't
   loop), then run `<vault-script> encrypt` with `VAULT_PASSWORD` passed
   through the environment.

**It never reads, prints, or logs secret values.** Hashes are one-way; the
state file contains paths and hashes only.

## Usage

```bash
# single check
python3 vault-watcher.py

# same check, intended for cron
python3 vault-watcher.py daemon

# re-encrypt regardless of changes
python3 vault-watcher.py force

# add a */5 crontab entry
python3 vault-watcher.py install-cron

# run the tests
python3 test_vault_watcher.py
```

## Configuration

CLI flag beats env var beats default.

| Setting | Flag | Env var | Default |
|---|---|---|---|
| Workspace to scan | `--workspace` | `VAULT_WATCHER_WORKSPACE` | current directory |
| State file | `--state` | `VAULT_WATCHER_STATE` | `<workspace>/.state/vault-watcher-state.json` |
| Vault script | `--vault-script` | `VAULT_SCRIPT` | `<workspace>/credential-vault.py` |
| Cron log file | `--log-file` | `VAULT_WATCHER_LOG` | `<workspace>/.state/vault-watcher.log` |

`VAULT_PASSWORD` is read from the environment and passed through to the
vault script's environment only. It is never written to disk or printed.
If it is unset, the watcher reports the drift, updates its state, and exits
non-zero so the failure is visible instead of silent.

Your vault script just needs to accept an `encrypt` subcommand and read its
password from `VAULT_PASSWORD`. Any tool with that shape works; it does not
have to be credential-vault.

## Limits

- Hash comparison detects *that* a file changed, not *what* changed. There
  is no diffing and no per-key granularity.
- A change made and reverted between two checks is invisible (same hash).
- The watcher is only as timely as how often you run it — cron every 5
  minutes still leaves a 5-minute window of drift.
- Deleting a `.env` triggers a re-encrypt, but whether the vault drops the
  deleted file's keys is the vault tool's behaviour, not the watcher's.

## ⚠️ Security note

This is unaudited security-adjacent code written by one operator for his
own workflow. Review it before trusting it anywhere near real secrets. It
ships with no `.env`, vault, or shard content — and neither should your
fork: never commit real `.env` files, state files from a live workspace, or
vault output to a public repo.

## License

MIT

---
<!-- manteclaw-funnel -->
**More from Manteclaw:** free MCP server with 100 tools (no API key) — add `https://manteclaw-mcp-lite.fly.dev/mcp` to your MCP client. Paid per-call x402 APIs (signed receipts, five chains): https://manteclaw-x402.fly.dev/ · Offline dev-tool bundles: [DeFi Risk & Yield Toolkit](https://payhip.com/b/oFU23) and more at https://payhip.com/Manteclaw
