# Enclave Session Agent (`sec-agent`) — Operations & Parameter Guide (v2.24.1)

This manual is the authoritative CLI command matrix, flag reference, environment variable catalog, exit code contract, and operator runbook for `sec-agent` (alias `sec`). Every command and flag is verified directly against `cmd/sec-agent/registry.go` and `cmd/sec-agent/main.go`.

> **Related Documentation**: [User Guide](user_guide.md) · [Architecture Overview](architecture/ARCHITECTURE.md) · [Disaster Recovery & Backups](disaster_recovery_and_backups.md) · [Vault Transfer Guide](vault_transfer_guide.md) · [Workspace & Migration Guide](workspace_and_migration_guide.md)

---

## 1. Global Flags & Opaque Invocation

Place global flags before the subcommand:

```bash
sec-agent [global-flags] <command> [command-flags] [args...]
```

| Global Flag | Alias | Description |
| :--- | :--- | :--- |
| `--profile <name>` | `-P <name>` | Target vault profile (overrides `.secrc` and `SEC_PROFILE`) |
| `--env <alias>` | `-E <alias>` | Target `.secrc` Schema v2 environment alias for a single command |
| `--auto-open` | `--gui` | Trigger background biometric unlock when session is locked (not for AI agents) |
| `--confirm-prod` | — | Explicitly authorize a mutating command on a `tier: "prod"` environment |
| `--json` | `--json-errors` | Emit structured JSON output or machine-readable JSON errors to `stderr` |
| `--verbose` | `-V` | Enable extended diagnostic messages on `stderr` |
| `--help` | `-h` | Display command usage and exit `0` without side effects |

### Opaque CLI Invocation (Process-Table Privacy)

To hide profile names, key paths, and backup job names from `ps aux` / `pstree`, invoke `sec-agent` in opaque mode (capped at `64 KiB`, immediately zeroed in RAM, no extra CLI arguments allowed):

| Syntax | Input Source | Supported Payload Formats |
| :--- | :--- | :--- |
| `sec -` | `stdin` (FD 0) | Lossless JSON string array (`["--profile","acme-prod","status"]`) or POSIX shell-quoted line |
| `sec --cmd-fd <n>` | Inherited FD `n >= 3` | Same as `sec -`, keeping `stdin` (FD 0) free for TTYs or `set --stdin` |

---

## 2. Complete Categorized CLI Command & Flag Matrix

### 2.1. Session & Setup

| Command | Aliases | Key Flags / Subcommands | Description |
| :--- | :--- | :--- | :--- |
| `sec open` | — | `--ttl`, `--grace`, `--timeout` | Unlock vault via Touch ID and start/attach background daemon (`8h` TTL, `30m` grace, `120s` prompt timeout default) |
| `sec extend` | — | `--ttl`/`-t`, `--grace`/`-g`, `--token` | Extend active daemon session TTL in RAM without Touch ID |
| `sec clear` | `close`, `lock` | — | Immediately lock active session and zero-fill daemon RAM |
| `sec restart` | — | `--hot-reload` | Restart daemon (or hot-reload binary in memory via kernel pipe handoff without Touch ID) |
| `sec init` | `setup` | `--vault`, `--skill`, `--scope`, `--non-interactive` | Initialize `~/.config/sec-agent/`, optionally enroll Dual-Slot vault and AI skills |
| `sec session` | — | `recover`, `rotate-seed`, `--profile`, `--seed`, `--no-single-line` | Recover Slot 0 Keychain via 24-word BIP39 mnemonic or rotate recovery seed across profiles (TTY-locked) |
| `sec gui` | — | `--port` / `-p` (default `9876`) | Launch hardened localhost HTTP/JSON Web GUI inspector (`127.0.0.1:9876`) |
| `sec prompt` | — | `--format plain\|starship\|p10k`, `--profile` | Output `<5ms` shell prompt status badge |
| `sec init-shell` | — | `zsh`, `bash` | Install `alias sec=sec-agent` and native shell completions into `~/.zshrc` / `~/.bashrc` |
| `sec completion` | `shell-completion` | `zsh`, `bash`, `fish` | Print native shell completion script to `stdout` |
| `sec init-direnv` | — | — | Install native `use sec-agent` helper into `~/.config/direnv/direnvrc` |
| `sec init-ide` | — | — | Generate VS Code / Antigravity `launch.json` debug integration snippet |
| `sec skill` | — | `install`, `install-rules`, `show`, `status`, `update`, `--target`, `--scope`, `--global`, `--workspace` | Manage embedded `SKILL.md` integration across Antigravity, Copilot, Cursor, Claude, and Windsurf |
| `sec install-rules` | — | `--global`, `--workspace` | Install Turn-1 anti-stall AI rule files |

### 2.2. Core Secrets

| Command | Aliases | Key Flags | Description |
| :--- | :--- | :--- | :--- |
| `sec set <path> [<val>]` | — | `--stdin`, `--no-trim`, `--allow-command-string`, `--force`, `--quick`/`-q`, `--desc`/`--description`, `--notes`, `--comment`/`-c`, `--env-alias`/`-a`, `--expires`/`-e`, `--rotate-cmd`, `--rotate-ttl`, `--meta`/`-m` | Store a secret with optional two-tier metadata, expiry, alias, and rotation hook |
| `sec get <path>` | — | `--prefix`, `--record`, `--copy`/`-C`, `--raw`/`-r`, `--show`, `--show-expired`, `--auto-extend`, `--json`, `--comment`/`-c`, `--meta`/`-m` | Retrieve a secret value, structured record subtree, comment, or metadata tag |
| `sec pipe <path>` | — | — | Stream exact raw secret bytes to `stdout` with zero formatting for shell piping |
| `sec describe <path>` | — | `--json` | Display full metadata, version, timestamps, access counts, description, and multiline notes (no plaintext) |
| `sec edit-notes <path>` | — | — | Edit multiline operational notes in `$EDITOR` via a shredded `0600` temp file |
| `sec relabel <path>` | `edit-meta` | `--desc`/`--description`, `--notes`, `--comment`/`-c`, `--env-alias`/`-a`, `--expires`/`-e`, `--meta`/`-m`, `--clear-alias`, `--clear-desc`, `--clear-notes` | Update secret metadata without re-entering or exposing plaintext |
| `sec gen <path>` | `generate` | `--length` (default `32`), `--no-symbols`, `--comment` | Generate a `crypto/rand` password directly inside the daemon and save to `<path>` |
| `sec ls [<prefix>]` | `list` | `--long`/`-l`, `--stale [N]`, `--expiring [N]`, `--incomplete`, `--hygiene`/`--audit-hygiene`, `--trash`, `--json` | List secret paths, metadata audits, expiring/stale keys, or soft-deleted trash |
| `sec mv <old> <new>` | `rename` | `--prefix` | Rename a secret path or entire prefix subtree |
| `sec cp <src> <dst>` | `copy` | `--prefix`, `--from-profile`, `--to-profile` | Duplicate a secret or prefix subtree within or across vault profiles in memory |
| `sec rm <path>` | `delete` | `--prefix`, `--permanent` | Soft-delete a secret or prefix group (pass `--permanent` for hard erasure) |
| `sec restore-deleted <path>` | — | — | Recover a soft-deleted secret from the vault trash bin |
| `sec history <path>` | — | — | View chronological version audit history for a secret |
| `sec rollback <path>` | — | `--version <N>` | Non-destructively revert a secret to a prior version |
| `sec diff [<file>]` | — | `--other-profile <p>` | Compare secret key paths against another profile or `.env` file (zero plaintext) |

### 2.3. Profiles, Workspaces & Execution Scope

| Command | Aliases | Key Flags / Subcommands | Description |
| :--- | :--- | :--- | :--- |
| `sec profile` | — | `new`, `ls`/`list`, `describe`/`info`, `enroll-recovery`, `which`, `set-env dev\|dta\|staging\|prod`, `--summary`, `--comment`, `--description`, `--clear-summary`, `--seed`, `--reuse-seed`/`--existing-seed`, `--secrc`/`--no-secrc`, `--no-single-line`, `--long`/`-l`, `--json`, `--force`, `--dry-run` | Create, inspect, tag, and manage isolated profile vaults and unencrypted summaries |
| `sec which [<path>]` | — | `--json` | Statelessly resolve workspace `.secrc` profile, environment alias, and tier for a directory |
| `sec use [<alias>]` | — | `--clear`/`-c`, `--export` | Output shell exports (`SEC_ENV`, `SEC_PROFILE`) for zero-disk context switching |
| `sec env [ls\|<prefix>]` | — | `ls`, `list`, `--json` | List `.secrc` environments with tier badges, or export a secret prefix as shell variables |
| `sec load [<prefix>]` | — | `--format env\|json` | Batch-load scoped group secrets for `eval $(sec load <prefix>)` |
| `sec diff-profiles <p1> <p2>` | — | `--prefix` | Side-by-side key presence matrix between two vault profiles |
| `sec run -- <cmd>` | — | `--redact`, `--no-redact`, `--dry-run`, `--confirm-prod`, `--auto-extend`, `--timeout`, `--group`, `--allow-keys`, `--temp-file`, `--stdin-key`, `--stdin-raw`, `--stdin-no-newline`, `--ssh-key`, `--ssh-key-secret`/`--key-secret`, `--ssh-passphrase-key` | Execute child process with in-memory secret injection, redaction, ephemeral temp files, stdin injection, or ephemeral SSH agent |
| `sec exec` | — | `save`, `show`, `list`/`ls`, `rm`/`delete`, `<name> [-- <args>]`, `--stdin`, `--command`/`-c`, `--description`/`-d`, `--no-trace`, `--trace`, `--shell`, `--dir`, `--redact`, `--no-redact`, `--json`, `--permanent` | Store and execute scripts (`exec/<name>`) via memory-piped stdin with `NoTrace` metadata-leak suppression |
| `sec ssh` | — | `init`, `import-key`, `sanitize`, `host-key show`, `reset-host-key`, `[<target>\|user@host] [-- <cmd>]`, `--ssh-key`/`-i`, `--ssh-key-secret`/`--key-secret`, `--ssh-passphrase-key`, `--port`/`-p`, `--openssh`, `--no-trace`, `--tofu`/`--trust-first-use`, `--insecure`/`--no-verify`, `--update-host-key`, `--host`, `--user`, `--password`, `--key`, `--import-key`, `--shred`, `--keep-pub`, `--shared`, `--sanitize`/`--no-sanitize`, `--passphrase-key`, `--all`, `--secrc`/`--no-secrc` | Native pure-Go SSH client (`golang.org/x/crypto/ssh`), zero-disk key ingestion/shredding, shared key references, TOFU vault pinning, and `known_hosts` sanitizer |
| `sec stream` | — | `--file`/`-f`, `--template`/`-t` | Evaluate `{{key_path}}` and cross-profile `{{@profile:key_path}}` templates in RAM |
| `sec ide-proxy -- <cmd>` | — | `--profile` | Execute target under IDE debug sessions with enclave secrets |
| `sec env-file -- <cmd>` | — | `--profile` | Run a command requiring a physical `.env` file and auto-shred it on exit |

### 2.4. Security, Audits & Maintenance

| Command | Aliases | Key Flags / Subcommands | Description |
| :--- | :--- | :--- | :--- |
| `sec status` | — | `--quick`, `--all`, `--json` | Inspect session health, TTL, active `.secrc` binding, and multi-profile inventory |
| `sec doctor` | — | `--skip-keychain`, `--probe-keychain`, `--repair` | Run workstation security diagnostics, Slot 1 audit, and offline nested-envelope repair |
| `sec audit` | `log` | `--limit`, `--verbose`, `--json` | Inspect `~/.config/sec-agent/audit.log` security event trail |
| `sec scan [<path>]` | — | `--json`, `--output`/`-o`, `--git-history`, `--deep`, `--verify-live`, `--install-tools` | Hybrid multi-engine credential scanner (`sec-native` + `gitleaks` + `trufflehog`) with 3-tier remediation Action List |
| `sec check` | — | `--scan`/`--scan-workspace`, `--required`/`-r`, `--template`/`-t`, `--scan-weak`/`-w`, `--leaks`/`--scan-leaks`/`-l`, `--history`, `--scripts`/`--scan-scripts`, `--ping-host`, `--remote`, `--uci`, `--env` | Validate schemas, password entropy, shell history leaks, script password flags, TCP reachability, and remote drift |
| `sec githook` | — | `install [--global]`, `check` | Install or run Git pre-commit privacy guard scanning staged diffs and active vault values |
| `sec lease <path>` | — | `--ttl`, `revoke <token>` | Issue or revoke self-destructing temporary lease tokens for subagents |
| `sec rotate <path>` | — | `--rotate-cmd` | Run registered rotation hook in memory and reset secret expiration |
| `sec redact` | — | — | Filter `stdin` to `stdout`, redacting active profile secrets plus Base64 and URL-encoded variants |
| `sec keychain` | — | `status`/`info`, `prune`, `--profile`/`-p`, `--all`/`-a`, `--json` | Inspect macOS Keychain biometric binding and re-seal ACLs to purge historical binary hashes |
| `sec cleanup` | — | `--dry-run` | Preview and purge legacy rolling backup files and orphaned sockets/PIDs while protecting active vaults |
| `sec dedupe` | — | `--from`, `--to`, `--prefix`, `--dry-run` | Deduplicate and consolidate secret keys between profiles |

### 2.5. Backup, Snapshots & Migration

| Command | Aliases | Key Flags / Subcommands | Description |
| :--- | :--- | :--- | :--- |
| `sec backup` | — | `init`, `add-folder`, `remove-folder`, `show`, `jobs`, `run`, `batch`, `export`, `import`, `list`; `--local`, `--pull`, `--target`, `--local-base`/`--source-base`, `--remote-base`/`--dest-base`, `--ssh-key-secret`/`--key-secret`, `--ssh-password-key`, `--port`/`-p`, `--remote-rsync`, `--modify-window`, `--partial-dir`, `--exclude`, `--folder`, `--dest`, `--history-prefix`, `--slug`, `--file`/`-f`, `--stdin`, `--max-attempts`, `--timeout`, `--no-progress-timeout`, `--server-alive-interval`, `--server-alive-count-max`, `--sparse`, `--no-status-file`, `--backup-dir`, `--log-file`, `--dry-run`/`-n`, `--verbose`/`-v`, `--suggest-excludes`, `--no-trace`, `--trace`, `--tofu`, `--insecure`, `--update-host-key`, `--json`, `--password`, `--custom-password`, `--merge`/`-m`, `--overwrite`, `--full-metadata` | Manage 3-mode zero-leak encrypted multi-folder `rsync` backup jobs (`ssh`, `local`, `ssh-pull`) with destination `backup_status_<slug>.{json,md}` files, OR export/import KeePassXC `.kdbx` archives |
| `sec restore <file.kdbx>` | — | `--password`/`-p`, `--merge`/`-m`, `--overwrite`, `--full-metadata` | Import/restore secrets from a KeePassXC `.kdbx` archive (supports `-` for stdin streaming) |
| `sec snapshot` | `snapshots` | `list`/`ls`, `create`/`add`/`new`, `restore`, `prune`, `--all-profiles`/`--all`, `--keep`, `--comment`, `--force`, `--verbose`, `--json` | Manage point-in-time vault snapshots under `~/.config/sec-agent/snapshots/<profile>/` (default retention: `25`) |
| `sec enroll-recovery` | — | `--profile`, `--seed`, `--force`, `--all-profiles`, `--dry-run`, `--no-single-line` | Enroll or re-wrap Slot 1 (24-word BIP39) recovery seed on existing vault(s) (TTY-locked) |
| `sec migrate-v2` | — | `--dry-run`, `--all-profiles`, `--seed`, `--force`, `--no-single-line` | Upgrade v1.0 vault(s) to v2.0 Dual-Slot envelope format (TTY-locked) |
| `sec migrate-local <file>` | — | `--prefix` | Bulk-import a `.env` file into the vault and sanitize disk values to `<migrated_to_sec>` |
| `sec import <file>` | — | `--format doppler\|aws\|json`, `--prefix` | Bulk-import secrets from JSON, Doppler, or AWS Secrets Manager exports |
| `sec export` | — | `--format`/`-f json\|env\|aws\|doppler\|template`, `--all-profiles`, `--envelope`/`--no-envelope` | Export decrypted vault data in lock-in-free open formats |
| `sec sync` | — | `export <file>`, `import <file>` | Export/import encrypted `.kdbx` vault packages for team distribution |

### 2.6. System & Internal Commands

| Command | Aliases | Key Flags / Subcommands | Description |
| :--- | :--- | :--- | :--- |
| `sec version` | `-v`, `--version` | — | Print CLI and active daemon version + build metadata |
| `sec feedback` | — | `--example`, `--json` | Print structured feature/bug proposal templates and upstream issue pointer |
| `sec daemon` | — | `list`/`ps`, `--json` | List active background daemon instances (including opaque `--cmd-fd` daemons via `0600` PID lockfiles) |
| `sec clipboard-wipe` | — | `--ttl` (default `15s`) | Internal helper that clears the system clipboard after a delay |

---

## 3. Environment Variables Catalog

Verified against `cmd/sec-agent/` and `internal/`:

| Environment Variable | Default / Accepted Values | Scope & Behavior |
| :--- | :--- | :--- |
| `SEC_PROFILE` | `default` (or `.secrc`) | Overrides active vault profile when `-P`/`--profile` and `-E`/`--env` are not passed |
| `SEC_ENV` | `.secrc` default alias | Selects an environment alias declared in Schema v2 `.secrc` (set by `eval $(sec use <alias>)`) |
| `SEC_CONFIG_DIR` | `~/.config/sec-agent` | Relocates vault files, sockets, snapshots, audit logs, and backup guards |
| `SEC_SESSION_TOKEN` | Ephemeral RAM token | Process-isolated session token exported by `eval $(sec open)` |
| `SEC_CONFIRM_PROD` | `0` / `1` | Set to `1` to authorize non-interactive mutating commands against `tier: "prod"` profiles |
| `SEC_PROMPT_TIMEOUT` | `120s` | Duration before active Touch ID prompts time out and exit with code `4` |
| `SEC_MAX_SNAPSHOTS` | `25` | Maximum point-in-time `.enc` snapshots retained per profile during automatic pruning |
| `SEC_AUTO_OPEN` | `0` / `1` | Opt-in automatic biometric unlock on locked sessions (suppressed by `SEC_NO_AUTO_OPEN=1` or `SEC_DISABLE_AUTO_OPEN=1`) |
| `SEC_NO_SOUND` | `0` / `1` | Set to `1` to suppress macOS alert chimes and desktop notifications on biometric timeout |
| `SEC_ACTOR` | `terminal` | Custom actor label recorded in snapshot metadata and `operations.log` |
| `SEC_KNOWN_HOSTS_PATH` | `~/.ssh/known_hosts` | Custom path targeted by `sec ssh sanitize` |
| `SEC_LOCAL_RSYNC_BIN` | `rsync` on `$PATH` | Override local `rsync` binary path used by `sec backup` (e.g., `/opt/homebrew/bin/rsync`) |
| `SEC_ALLOW_NON_TTY_GET` | `0` / `1` | Explicitly permits non-TTY `sec get` calls where interactive safeguards apply |
| `SEC_VERBOSE_DAEMON` | `0` / `1` | Enables verbose diagnostic logging inside newly spawned daemon processes |
| `EDITOR` / `VISUAL` | System default | Text editor launched by `sec edit-notes <path>` |

> **Note on Session TTL**: Session duration is configured via `--ttl <duration>` on `sec open` / `sec extend` or `"ttl": "24h"` in `.secrc` (there is no `SEC_TTL` environment variable).

---

## 4. Authoritative Machine-Readable Exit Code Matrix

Verified against `cmd/sec-agent/main.go` and `internal/biometrics/biometrics.go`:

| Exit Code | Symbol / JSON Error Code | Meaning & Operator / Automation Action |
| :---: | :--- | :--- |
| **`0`** | `AuthSuccess` | Command succeeded cleanly / vault unlocked |
| **`1`** | `OPERATION_FAILED` / `ErrUserCanceled` | General runtime error or operator canceled Touch ID prompt |
| **`2`** | `SECRET_NOT_FOUND` / `INVALID_ARGUMENTS` / `PROD_MUTATION_CONFIRMATION_REQUIRED` / `ErrUnavailable` | Secret key not found, invalid CLI arguments/opaque payload, missing `--confirm-prod` on prod mutation, or biometrics unavailable |
| **`3`** | `DAEMON_NOT_RUNNING` / `SESSION_LOCKED` | Daemon offline or session expired/locked — execute `sec open` |
| **`4`** | `BIOMETRIC_TIMEOUT` (`ErrTimeout`) | 120s biometric prompt timed out (operator AFK) — defer vault-dependent steps and continue offline work |
| **`5`** | `BIOMETRIC_LOCKOUT` (`ErrLockout`) | macOS locked biometrics after excessive failures — operator must unlock macOS with login password |
| **`6`** | `BIOMETRIC_FAILED` (`ErrAuthFailed`) | Biometric sensor rejected fingerprint |
| **`78`** | `INTERACTIVE_BLOCKER` (`EX_CONFIG`) | TTY safety barrier hit in non-interactive environment (`profile new`, `migrate-v2`, `enroll-recovery`, `session recover`) — relay command to human terminal |

---

## 5. Operator Runbooks

### Runbook 1: Daily Startup & Unattended Long-Job Extension

```bash
# 1. Unlock workspace profile(s) with one Touch ID tap
eval $(sec open --ttl 12h --grace 45m)

# 2. Before starting a multi-hour build, test suite, or backup, check TTL and extend without Touch ID
sec status --quick
sec extend --ttl 24h
```

### Runbook 2: 30-Second `.env` Onboarding

```bash
cd ~/projects/payment-api
sec profile new payment-api-dev --summary "Payment API local development"
sec migrate-local .env --prefix "" --profile payment-api-dev
sec scan .
```

Verify `.env` contains only `<migrated_to_sec>` placeholders and run your application with `sec run --redact -- <command>`.

### Runbook 3: Scoped Least-Privilege Execution for AI Subagents

```bash
# Restrict subagent to two specific variables with live output redaction
sec run --profile acme-dev --allow-keys API_URL,API_ENTERPRISE_ID --redact -- make test-unit

# Or delegate a 15-minute self-destructing lease token for a single path
lease_token=$(sec lease acme-dev/api_token --ttl 15m)
# ... subagent finishes ...
sec lease revoke "$lease_token"
```

### Runbook 4: Hardened Web GUI Operation (`SecAgent.app` / `sec gui`)

1. Run `sec-agent gui` (or open `/Applications/SecAgent.app`).
2. Your browser opens `http://127.0.0.1:9876/?gui_token=<single-use-token>`, which swaps the launch token for an `HttpOnly; SameSite=Strict` cookie and strips the query token from browser history.
3. Keep the inspector in a single tab; the UI sends an `X-Tab-ID` heartbeat to `/api/heartbeat` every 6 seconds and rejects duplicate tabs with `403 Forbidden`.
4. Click **Stop GUI** in the header (or press `Ctrl+C`) to shut down the local HTTP server.

### Runbook 5: Emergency Daemon Reset & Offline Envelope Repair

```bash
# 1. Inspect health and check for nested envelope anomalies
sec doctor

# 2. If doctor reports nesting_depth > 1, flatten offline (creates .bak_nested automatically)
sec doctor --repair

# 3. Clean orphaned sockets/PIDs and restart daemon
sec clear
sec cleanup --dry-run
sec restart
eval $(sec open)
```

### Runbook 6: Enrolling Slot 1 (BIP39) & Rotating Recovery Seeds

```bash
# Interactive TTY required (exits 78 in non-TTY runners)
sec enroll-recovery --all-profiles
# Pass --no-single-line for strict paper-only transcription (4-column grid only)

# Rotate the 24-word recovery seed across all v2.0 vaults without breaking Touch ID
sec session rotate-seed
```

### Runbook 7: BIP39 Recovery After Touch ID Invalidation

When fingerprints are added/removed in System Settings or hardware changes invalidate Slot 0:

```bash
# Run in a physical terminal (TTY required)
sec session recover --profile acme-prod
# Enter 24-word mnemonic -> Argon2id (~5s) unwraps master key -> re-enrolls Touch ID Slot 0

eval $(sec --profile acme-prod open)
```

### Runbook 8: Configuring & Running a Zero-Leak Multi-Folder Backup

```bash
# 1. Register SSH credentials in vault (zero disk keys)
sec ssh import-key backup-nas ~/.ssh/id_ed25519_nas --shred
sec ssh init backup-nas --host 10.0.0.50 --user backup --key-secret ssh/backup-nas/private_key

# 2. Define zero-leak encrypted backup job (SSH push; or pass --local / --pull for local or SSH pull modes)
sec backup init workstation-nas \
  --target backup-nas \
  --local-base ~ \
  --remote-base /Volumes/Archive/Workstation \
  --timeout 180 \
  --server-alive-interval 30 \
  --server-alive-count-max 4
sec backup add-folder workstation-nas "Projects" --exclude "node_modules/" --exclude ".venv/"

# 3. Verify derived destination paths and execute via opaque CLI (zero ps aux exposure)
sec backup show workstation-nas
exec sec - <<<'["backup","run","workstation-nas","--tofu"]'
```

### Runbook 9: Post-Upgrade Keychain ACL Pruning

```bash
# Check binary hash alignment and Keychain protection policy
sec keychain status

# Re-seal all profile Keychain items to the current binary CDHash
sec keychain prune --all
```
