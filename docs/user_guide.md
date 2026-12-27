# Enclave Session Agent (`sec-agent`) — User Guide (v2.24.0)

`sec-agent` (invoked via `sec-agent` or its short shell alias `sec`) is a 100% offline, local secrets manager for macOS developer workstations. It combines Apple Secure Enclave Touch ID enforcement, an encrypted AES-256-GCM Dual-Slot vault, a memory-isolated session daemon, a pure-Go SSH client, and a zero-leak encrypted backup and memory-piped execution engine—eliminating plaintext `.env` files and protecting credentials against supply-chain dependency RCE, terminal hijacking, and process-table leakage.

> **Related Documentation**: [Architecture Overview](architecture/ARCHITECTURE.md) · [Operations & Parameter Guide](operations_and_parameter_guide.md) · [Disaster Recovery & Backups](disaster_recovery_and_backups.md) · [Vault Transfer Guide](vault_transfer_guide.md) · [Workspace & Migration Guide](workspace_and_migration_guide.md) · [Security & Comparisons](security_and_comparisons.md) · [Roadmap](ROADMAP.md)

---

## Table of Contents

1. [Security Architecture & Threat Model](#1-security-architecture--threat-model)
2. [Installation & Initial Setup](#2-installation--initial-setup)
3. [Sessions, Touch ID & Shell Integration](#3-sessions-touch-id--shell-integration)
4. [Profiles & Multi-Environment `.secrc` Workspaces](#4-profiles--multi-environment-secrc-workspaces)
5. [Core Secret CRUD, Two-Tier Metadata & Versioning](#5-core-secret-crud-two-tier-metadata--versioning)
6. [Zero-Plaintext Execution & Stream Injection](#6-zero-plaintext-execution--stream-injection)
7. [Opaque CLI Invocation (`sec -` / `--cmd-fd`)](#7-opaque-cli-invocation-sec----cmd-fd)
8. [Native Pure-Go SSH Client & Key Lifecycle (`sec ssh`)](#8-native-pure-go-ssh-client--key-lifecycle-sec-ssh)
9. [3-Mode Zero-Leak Encrypted Backups (`sec backup`)](#9-3-mode-zero-leak-encrypted-backups-sec-backup)
10. [Security Scanning, Git Hooks & Drift Checks](#10-security-scanning-git-hooks--drift-checks)
11. [Hardened Web GUI (`sec-agent gui` / `SecAgent.app`)](#11-hardened-web-gui-sec-agent-gui--secagentapp)
12. [Subagent Leases, Snapshots & Keychain Governance](#12-subagent-leases-snapshots--keychain-governance)
13. [Troubleshooting & Diagnostics](#13-troubleshooting--diagnostics)

---

## 1. Security Architecture & Threat Model

`sec-agent` stores all configuration, encrypted vaults, snapshots, and audit logs under `~/.config/sec-agent/` (legacy `~/.config/sec/` directories are automatically detected and migrated on first run).

* **Hardware-Bound Biometric Protection (Slot 0)**: Every v2.0+ vault seals its 32-byte AES-256-GCM master key in the macOS Keychain under `kSecAccessControlBiometryCurrentSet | kSecAccessControlUserPresence`. Adding or removing a fingerprint in macOS System Settings automatically invalidates Slot 0.
* **Portable Offline Recovery (Slot 1)**: The same master key is wrapped with AES-256-GCM using an Argon2id key derived from an offline 24-word BIP39 recovery mnemonic, enabling hardware-independent recovery and laptop transfer.
* **Hardened RAM Session Daemon**: `sec open` unlocks the vault into a Hardened Runtime background daemon (`0600` Unix domain socket, `LOCAL_PEERCRED` peer PID verification, 256 MB soft memory limit, explicit byte zeroing on lock/exit).
* **Anti-Hijacking Guardrails**: Every secret query verifies the caller process tree and rejects active `sshd` or macOS Screen Sharing (`screensharingd`) sessions, wiping RAM state immediately if hijacking is detected.

```mermaid
flowchart LR
  accTitle: sec-agent Workstation Security & Execution Flow
  accDescr: Shows how a developer or script unlocks the Dual-Slot vault via Touch ID, loads decrypted secrets into the Hardened Runtime daemon RAM over a 0600 Unix socket, and injects them into child processes or SSH sessions without writing plaintext to disk.

  User["Developer / Script"] -->|"1. sec open (Touch ID)"| Enclave["macOS Keychain Slot 0\n(BiometryCurrentSet)"]
  Vault["~/.config/sec-agent/\nsecrets_<profile>.enc\n(AES-256-GCM Dual-Slot)"] -->|"2. Decrypt into RAM"| Daemon["sec-agent Daemon\n(Hardened Runtime,\n8h TTL, 0600 Socket)"]
  Enclave -->|"Master Key"| Daemon
  Recovery["Offline 24-Word BIP39\nSlot 1 (Argon2id)"] -.->|"Disaster Recovery /\nDevice Transfer"| Vault
  Daemon -->|"3a. sec run --redact\n(In-Memory ENV / --temp-file)"| Child["Child Process\n(terraform, go test, npm)"]
  Daemon -->|"3b. sec ssh / sec exec\n(Pure-Go RAM Transport)"| Remote["Remote Host / Shell\n(Zero Disk Keys)"]

  classDef actor fill:#1e3a5f,stroke:#60a5fa,color:#f8fafc,stroke-width:2px
  classDef hw fill:#4c1d95,stroke:#c084fc,color:#f8fafc,stroke-width:2px
  classDef store fill:#1e293b,stroke:#94a3b8,color:#f8fafc,stroke-width:2px
  classDef daemon fill:#065f46,stroke:#34d399,color:#f8fafc,stroke-width:2px
  classDef target fill:#7c2d12,stroke:#fb923c,color:#f8fafc,stroke-width:2px

  class User actor
  class Enclave,Recovery hw
  class Vault store
  class Daemon daemon
  class Child,Remote target
```

<details>
<summary>Accessible Walkthrough & Plain-ASCII Architecture Diagram</summary>

1. The operator unlocks a profile once via `sec open`, authenticating with Touch ID against macOS Keychain Slot 0 (`kSecAccessControlBiometryCurrentSet | kSecAccessControlUserPresence`).
2. The Hardened Runtime `sec-agent` daemon decrypts `~/.config/sec-agent/secrets_<profile>.enc` (AES-256-GCM) into private RAM for the session TTL (default `8h`, sliding inactivity grace `30m`).
3. Child processes (`sec run`), scripts (`sec exec`), pure-Go SSH connections (`sec ssh`), and zero-leak encrypted backups (`sec backup`) query the daemon over a `0600` Unix domain socket with `LOCAL_PEERCRED` peer verification—never writing plaintext secrets to `.env` files or `/tmp`.
4. If Touch ID is invalidated or you move to a new Mac, Slot 1 (24-word BIP39 mnemonic + Argon2id) unwraps the master key offline.

```text
+--------------------+     Touch ID (Slot 0)     +-----------------------------+
| Developer / Script | ------------------------> | macOS Keychain              |
+--------------------+                           | (BiometryCurrentSet)        |
                                                 +--------------+--------------+
                                                                | Master Key
+-----------------------------------+                           v
| ~/.config/sec-agent/              |   AES-256-GCM   +-------------------------+
| secrets_<profile>.enc (Dual-Slot) | --------------> | sec-agent Daemon (RAM)  |
+-----------------+-----------------+                 | 0600 Socket + PEERCRED  |
                  ^                                   +----+---------------+----+
                  | Recovery / Transfer                    |               |
+-----------------+-----------------+                      v               v
| Offline 24-Word BIP39 (Slot 1)    |             +-------------+   +--------------+
+-----------------------------------+             | sec run     |   | sec ssh /    |
                                                  | (RAM ENV)   |   | sec exec     |
                                                  +-------------+   +--------------+
```

</details>

---

## 2. Installation & Initial Setup

### 2.1. Install via Homebrew (Recommended)

```bash
brew install iafilius/tap/sec-agent
```

To upgrade an existing Homebrew installation and refresh installed AI coding skills:

```bash
brew update && brew upgrade sec-agent && sec-agent skill update
```

### 2.2. Pre-Built Release Archive

Download the macOS Hardened Runtime signed archive for `v2.24.0` from [GitHub Releases](https://github.com/iafilius/sec-agent/releases/latest):

```bash
tar -xzf sec-agent_v2.24.0_darwin_arm64.tar.gz
sudo mv sec-agent /usr/local/bin/
```

### 2.3. Build from Source

```bash
make clean build codesign
```

### 2.4. First-Time Initialization & Shell Alias

```bash
# Initialize ~/.config/sec-agent/, optionally enroll Touch ID + 24-word BIP39 seed, and install AI skills
sec-agent init --vault

# Idempotently install `alias sec=sec-agent` and native tab completions (zsh or bash)
sec-agent init-shell zsh

# Or generate completion scripts manually for Zsh, Bash, or Fish
sec-agent completion fish > ~/.config/fish/completions/sec-agent.fish
```

In headless CI/automation setup, pass `--non-interactive` to create `~/.config/sec-agent/` and `~/.config/sec-agent/snapshots/` without interactive menus.

---

## 3. Sessions, Touch ID & Shell Integration

### 3.1. Unlocking and Extending a Session

```bash
# Unlock default profile (or workspace .secrc profile) for 8h with 30m sliding grace
eval $(sec open)

# Unlock with custom hard TTL, inactivity grace, and biometric prompt timeout
eval $(sec open --ttl 12h --grace 45m --timeout 120s)

# Extend an active session in RAM without prompting for Touch ID
sec extend --ttl 24h

# Lock immediately and zero-fill daemon RAM
sec clear    # aliases: sec close, sec lock

# Hot-reload the daemon binary in memory after upgrades without Touch ID
sec restart --hot-reload
```

* **Single-Tap Multi-Profile Unlock**: Running `eval $(sec open)` inside a repository with `.secrc` unlocks both `default` and the workspace profile concurrently in one Touch ID tap.
* **AFK Biometric Timeout**: Touch ID prompts time out cleanly after `120s` (configurable via `--timeout`, `.secrc` `"prompt_timeout"`, or `SEC_PROMPT_TIMEOUT`), alerting you via macOS notification and exiting with code `4`.
* **Automatic Low-TTL Extension**: Pass `--auto-extend` to `sec run` or `sec get` (or set `"auto_extend": true` in `.secrc`) to extend remaining TTL automatically whenever it drops below 15 minutes.

### 3.2. Shell Prompts & `direnv`

```bash
# Ultra-fast (<5ms) prompt indicator for Starship, Powerlevel10k, Zsh, or Fish
sec prompt --format starship

# Install native `use sec-agent` helper into ~/.config/direnv/direnvrc
sec init-direnv
```

---

## 4. Profiles & Multi-Environment `.secrc` Workspaces

Isolate every project and deployment tier in its own encrypted vault file (`~/.config/sec-agent/secrets_<profile>.enc`) and daemon socket.

### 4.1. Creating & Inspecting Profiles

```bash
# Guided Dual-Slot profile creation (choose new 24-word seed or link existing master seed)
sec profile new acme-dev --summary "Acme staging & development credentials"

# Link an existing 24-word master recovery seed directly (cryptographically independent per profile)
sec profile new acme-prod --reuse-seed --summary "Acme production credentials"

# Tag profile environment tier (dev | dta | staging | prod)
sec profile set-env prod --profile acme-prod

# Zero-biometric profile inventory and unencrypted metadata inspection
sec profile ls --long
sec profile describe acme-prod
sec profile describe acme-prod --summary "Updated production API vault"
```

### 4.2. Schema v2 Multi-Environment `.secrc`

Commit a `.secrc` file (also recognized as `.secenv` or `.sec.json`) at your repository root to bind environments, tiers, and default session policies without storing any secrets:

```json
{
  "version": 2,
  "default": "dev",
  "environments": {
    "dev":     { "profile": "acme-dev",     "tier": "dev",     "ttl": "12h", "auto_extend": true },
    "staging": { "profile": "acme-staging", "tier": "staging" },
    "prod":    { "profile": "acme-prod",    "tier": "prod" }
  }
}
```

Legacy v1 files (`{"profile": "acme-dev", "prefix": ""}`) remain 100% supported, along with `"extends": "global-shared"` for multi-profile key inheritance and `"flag_aliases"` for legacy flag injection.

### 4.3. Context Switching & Production Blast-Radius Guardrails

```bash
# Inspect resolved workspace profile and tier for any directory (zero disk writes)
sec which
sec env ls

# Switch active shell context strictly in process memory (zero disk writes)
eval $(sec use staging)
eval $(sec use --clear)

# One-off command targeting a specific environment alias
sec -E staging run -- npm test
sec -E prod get payment-api/base_url
```

Any mutating command (`set`, `rm`, `mv`, `rollback`, `restore-deleted`, `rotate`) targeting a `tier: "prod"` environment requires interactive confirmation (`yes`) in a TTY, or an explicit `--confirm-prod` flag (or `SEC_CONFIRM_PROD=1`) in scripts and CI—preventing accidental production edits.

---

## 5. Core Secret CRUD, Two-Tier Metadata & Versioning

### 5.1. Storing Secrets Safely

```mermaid
flowchart TD
  accTitle: Secret Ingestion Modes and Exposure Comparison
  accDescr: Compares interactive hidden prompt, piped stdin, random generator, dotenv migration, and positional CLI arguments by shell history and process-table exposure risk.

  Start["Need to store a secret"] --> Persona{"Caller type?"}
  Persona -->|"Human developer"| Interactive["sec set <path>\n(Hidden TTY prompt,\n0% history/ps exposure)"]
  Persona -->|"Script / AI / PEM key"| Stdin["... | sec set <path> --stdin [--no-trim]\n(Pipe stream,\n0% history/ps exposure)"]
  Persona -->|"New random password"| Gen["sec gen <path> --length 32\n(In-daemon crypto/rand,\n0% exposure)"]
  Persona -->|"Existing .env file"| Migrate["sec migrate-local .env\n(Bulk ingest + sanitize,\n0% exposure)"]

  classDef start fill:#1e3a5f,stroke:#60a5fa,color:#f8fafc,stroke-width:2px
  classDef decision fill:#4c1d95,stroke:#c084fc,color:#f8fafc,stroke-width:2px
  classDef safe fill:#065f46,stroke:#34d399,color:#f8fafc,stroke-width:2px

  class Start start
  class Persona decision
  class Interactive,Stdin,Gen,Migrate safe
```

<details>
<summary>Accessible Walkthrough & Plain-ASCII Ingestion Guide</summary>

* **Human developers**: Run `sec set <path>` with no value argument to enter the secret at a hidden terminal prompt (zero shell history or `ps aux` exposure).
* **Scripts, AI agents, and multiline keys/certs**: Pipe via `sec set <path> --stdin` (add `--no-trim` for PEM/OpenSSH keys to preserve trailing newlines).
* **New passwords**: Use `sec gen <path> --length 32` so the daemon generates entropy directly via `crypto/rand`.
* **Existing `.env` files**: Use `sec migrate-local .env --prefix <namespace>` to bulk-import and replace disk values with `<migrated_to_sec>`.
* Avoid passing production secrets as positional CLI arguments (`sec set <path> "raw-value"`), as positional arguments appear in shell history and process tables.

```text
Need to store a secret?
  |-- Human developer  --> sec set <path>                          (hidden TTY prompt)
  |-- Script / AI / PEM -> ... | sec set <path> --stdin [--no-trim] (stdin pipe)
  |-- Random password  --> sec gen <path> --length 32              (in-daemon crypto/rand)
  +-- Existing .env    --> sec migrate-local .env                  (bulk import + sanitize)
```

</details>

### 5.2. Two-Tier Metadata, Inspection & Relabeling

Every secret supports a 1-line `--desc`, multiline operational `--notes` (editable in `$EDITOR`), `--comment`, custom `--meta key=value` tags, `--env-alias`, `--expires`, and `--rotate-cmd`:

```bash
# Store with two-tier metadata, expiry, and environment alias
sec set payment-api/api_key --stdin \
  --desc "Primary payment gateway token" \
  --notes "Rotate every 90d in billing console" \
  --env-alias PAYMENT_API_KEY \
  --expires 90d \
  --meta owner=payments

# Inspect full metadata, version, access metrics, and notes (without printing plaintext)
sec describe payment-api/api_key
sec describe payment-api/api_key --json

# Edit multiline operational runbooks in $EDITOR (0600 temp file, shredded on close)
sec edit-notes payment-api/api_key

# Update metadata without touching or retyping the secret value
sec relabel payment-api/api_key --expires 180d --meta tier=critical

# Audit hygiene: find bare secrets missing description, notes, or expiration
sec ls --incomplete        # alias: sec ls --hygiene
sec ls --expiring 14
sec ls --stale 30
sec ls --long
```

### 5.3. Reading, Copying, Versioning & Soft-Delete Recovery

```bash
# Retrieve a value, metadata field, or complete record subtree
sec get payment-api/api_key
sec get payment-api/ --record --json
sec get payment-api/api_key --meta owner

# Rename, copy across profiles, and diff profiles without exposing values
sec mv legacy/ payment-api/ --prefix
sec cp shared/ca_cert tls/ca_cert --from-profile global-shared --to-profile acme-prod
sec diff-profiles acme-dev acme-prod

# Chronological version history and non-destructive rollback
sec history payment-api/api_key
sec rollback payment-api/api_key --version 2

# Soft-delete by default, inspect trash, restore, or hard-delete
sec rm payment-api/old_key
sec ls --trash
sec restore-deleted payment-api/old_key
sec rm payment-api/old_key --permanent

# Execute a registered rotation command and reset expiry
sec rotate payment-api/api_key
```

---

## 6. Zero-Plaintext Execution & Stream Injection

Never write secrets back to disk to run your tools. Choose the injection primitive that fits the target tool:

```bash
# 1. Process ENV injection with real-time stdout/stderr redaction (including Base64 & URL-encoded forms)
sec run --redact -- go test ./...

# 2. Least-privilege key scoping & dry-run preview (zero Touch ID needed for dry-run plan check when unlocked)
sec run --allow-keys PAYMENT_API_URL,PAYMENT_API_KEY --dry-run -- make deploy
sec run --group cloud-infra/staging -- terraform plan

# 3. Ephemeral mode-0600 temp files (zero-filled and shredded on exit or SIGINT/SIGTERM)
sec run --temp-file KUBECONFIG=clusters/dev-kubeconfig -- kubectl get pods -A
sec run --temp-file NETRC=auth/netrc -- curl --netrc-file "$NETRC" https://api.internal/health

# 4. In-memory stdin injection and raw binary piping
sec run --stdin-key kdbx/master_key -- keepassxc-cli ls archive.kdbx
sec pipe kdbx/master_key | keepassxc-cli ls archive.kdbx

# 5. Template evaluation with cross-profile interpolation (@<profile>:<key>)
sec stream --template "export API_KEY='{{payment-api/api_key}}' CA='{{@global-shared:pki/ca_cert}}'" | sh

# 6. Vault-stored executable scripts executed in RAM via stdin (zero .zsh_history, temp files, or audit.log trace)
echo 'curl -fsS -H "Authorization: Bearer $API_TOKEN" https://api.internal/status' | sec exec save healthcheck --stdin
sec exec healthcheck

# 7. Standalone log stream redactor
cat application.log | sec redact

# 8. IDE debug proxy & launch.json helper (VS Code / Antigravity)
sec init-ide
sec ide-proxy --profile acme-dev -- go test ./...
```

---

## 7. Opaque CLI Invocation (`sec -` / `--cmd-fd`)

For sensitive or long-running commands (`sec backup run`, `sec exec`, `sec ssh`, or targeted `--profile` reads), avoid putting profile names, key paths, or job names in `ps aux` by passing the command vector over stdin (`sec -`) or an inherited file descriptor (`sec --cmd-fd <n>`, `n >= 3`):

```bash
# JSON string array (lossless) with `exec` so the outer shell disappears from pstree immediately
exec sec - <<<'["--profile", "acme-prod", "backup", "run", "nas-sync"]'

# POSIX shell-quoted line fallback
exec sec - <<<'--profile acme-dev get "payment-api/api_key"'

# Keep stdin (FD 0) free for `set --stdin` or TTYs using --cmd-fd 3
printf 'my-secret-value' | sec --cmd-fd 3 3<<<'["--profile","acme-prod","set","api/token","--stdin"]'
```

* Payloads are capped at `64 KiB`, zeroed in memory immediately after parsing, reject recursive opaque invocations, and exit with code `2` on malformed input.
* Background daemons spawned by `sec open` and `sec restart --hot-reload` automatically launch via `--cmd-fd` and omit `SEC_PROFILE` from `cmd.Env`, keeping unlocked profile names hidden in `ps aux` and `ps eww`.
* **Residual-Trace Note**: In interactive shells or AI tool runners, the shell's own invocation line can still appear in shell history or tool transcripts before `exec` completes. Never place raw secret values inside the command vector itself; pipe secrets separately via `--stdin` or reference vault keys.

---

## 8. Native Pure-Go SSH Client & Key Lifecycle (`sec ssh`)

`sec ssh` uses an embedded pure-Go SSH engine (`golang.org/x/crypto/ssh`) for both password and private-key authentication—requiring **zero external `sshpass` tools** and **zero private key files on disk**.

```bash
# Ingest an OpenSSH/PEM private key into vault, shred source + companion .pub, and sanitize known_hosts
sec ssh import-key edge-01 ~/.ssh/id_ed25519 --shred

# Preserve companion .pub if required by an external portal
sec ssh import-key edge-01 ~/.ssh/id_ed25519 --shred --keep-pub

# Ingest a shared fleet key for O(1) single-point rotation across many hosts
sec ssh import-key --shared fleet_admin ~/.ssh/id_ed25519_fleet --shred
sec ssh init leaf-01 --host 10.10.0.11 --user admin --key-secret fleet_admin

# Connect interactively or execute remote commands (host keys pinned in vault via TOFU)
sec ssh leaf-01
sec ssh leaf-01 --tofu -- "uname -a"

# Inspect or reset vault-pinned host key fingerprints
sec ssh host-key show leaf-01
sec ssh reset-host-key leaf-01

# Scrub target hostnames, IPs, and HMAC-SHA1 hashed entries from ~/.ssh/known_hosts
sec ssh sanitize --all

# Ephemeral in-memory SSH agent for git/ansible/terraform without disk keys
sec run --ssh-key-secret ssh/shared/fleet_admin/private_key -- git fetch origin
```

If a legacy environment specifically requires `/usr/bin/ssh`, pass `--openssh --no-trace` to delegate through an ephemeral in-memory agent with `UserKnownHostsFile=/dev/null` and `IdentitiesOnly=yes`, preventing hostname and endpoint metadata leakage into `~/.ssh/known_hosts`.

---

## 9. 3-Mode Zero-Leak Encrypted Backups (`sec backup`)

`sec backup` runs vault-encrypted, privacy-preserving multi-folder `rsync` jobs across three transports:

1. **SSH Push (`ssh`, default)**: Local folder -> remote SSH host via `sec-agent`'s in-memory Go SSH bridge (`sec ssh-stdio`), zero local `ps aux` host/path exposure.
2. **Local Direct (`--local`)**: Local folder -> local external drive with fail-closed macOS `/Volumes/<MountName>` `statfs` `Fsid` mount verification and an ephemeral `0700` symlink staging dir (`/tmp/s<rand>/`).
3. **SSH Pull (`--pull`)**: Remote Linux/macOS host -> local external drive (`rsync --server --sender`, strictly read-only on remote) combining the encrypted Go SSH bridge with mount-guarded local staging.

```bash
# Mode 1: SSH push backup
sec backup init nas-push \
  --target backup@10.0.0.50 \
  --local-base ~ \
  --remote-base /Volumes/Archive/Workstation \
  --timeout 180 --server-alive-interval 30 --server-alive-count-max 4
sec backup add-folder nas-push "Documents" --exclude "tmp/"

# Mode 2: Local external disk backup (fail-closed /Volumes mount guard)
sec backup init usb-disk --local --local-base ~ --dest-base /Volumes/BackupDisk/Workstation --folder projects

# Mode 3: Remote-to-local SSH pull backup
sec backup init server-pull --pull --target app-server --source-base ~ --dest-base /Volumes/BackupDisk/AppServer --folder configs

# Run with privacy-preserving summary output (zero filenames/paths by default)
exec sec - <<<'["backup","run","nas-push"]'

# Print deduplicated exclude suggestions for TCC/permission errors
sec backup run usb-disk --suggest-excludes
```

Key v2.24.0 safety and observability guarantees:
* **Destination Status & Reconstruction Files**: Automatically writes `backup_status_<slug>.json` and `backup_status_<slug>.md` at `dest_base` with source/destination mapping, `last_run`, `last_success`, 5-run rolling `recent_runs`, effective `rsync` flags/excludes, overwrite/retention policy, and a credential-free `reconstruct_command` (opt out with `--no-status-file` or `"disable_status_file": true`).
* **Network-Mount Hardening**: Detects `smbfs`/`cifs`/`nfs`/`afpfs`/`webdav` sources, runs a `5s` pre-flight probe, auto-excludes Windows SMB junk (`$RECYCLE.BIN`, `System Volume Information`, `Thumbs.db`), and applies safe stall timeouts.
* **Watchdog & Overlap Guard**: Opt-in `--no-progress-timeout <dur>` stall watchdog (requires GNU `rsync`, `brew install rsync`) and always-on atomic overlap guards in `~/.config/sec-agent/backup-guards/`.
* **Unavoidable-Trace Note**: Generic `rsync` flags lacking environment-variable equivalents (such as `--modify-window`, `--timeout`, `--partial`, `--stats`, `--exclude-from=/dev/fd/3`) and `rsync`'s own `rsync --server ... . t` invocation of `$RSYNC_RSH` remain visible in `ps aux`; they contain zero folder names, volume paths, hostnames, or credentials.

See [Disaster Recovery & Backups](disaster_recovery_and_backups.md) for full details and KeePassXC `.kdbx` export/import workflows.

---

## 10. Security Scanning, Git Hooks & Drift Checks

```bash
# Hybrid multi-engine credential scan (sec-native + gitleaks + optional trufflehog)
# Produces a 3-tier Security Improvement Action List (READY_NOW, NEEDS_WORKSPACE_ADAPTATION, SEC_AGENT_EXTENSION_OPPORTUNITY)
sec scan .
sec scan . --git-history --deep --output .sec-audit-actions.json

# Install built-in pre-commit privacy guard (blocks staged .env files, tokens, and active vault matches)
sec githook install
sec githook install --global

# Audit shell scripts for plaintext password flags (-p, --password)
sec check --scripts .

# Audit weak password entropy and workstation shell history leaks
sec check --scan-weak
sec check --leaks

# Verify remote host configuration parity without exposing plaintext
sec check --remote deploy@api.prod --env API_TOKEN=prod/api_token
sec check --ping-host 10.0.0.50:22
```

---

## 11. Hardened Web GUI (`sec-agent gui` / `SecAgent.app`)

Launch the local visual vault inspector from your terminal or Spotlight:

```bash
sec-agent gui                 # serves on http://127.0.0.1:9876
sec-agent gui --port 9900     # custom localhost port
```

* **Architecture**: Localhost-only HTTP/JSON REST server (`127.0.0.1:9876`, zero WebSockets, zero remote origins).
* **Session Hardening**: Opens your browser with a single-use `gui_token`, immediately exchanging it for an `HttpOnly; SameSite=Strict` session cookie and enforcing single-tab ownership via an `X-Tab-ID` header on a 6-second `/api/heartbeat` loop (duplicate tabs receive `403 Forbidden`).
* **Clipboard Auto-Wipe**: One-click secret copies automatically schedule `sec clipboard-wipe --ttl 15s` to clear macOS clipboard contents.

---

## 12. Subagent Leases, Snapshots & Keychain Governance

### 12.1. Self-Destructing Subagent Leases (`sec lease`)

```bash
# Delegate time-bound access to a single key path for an AI subagent
lease_token=$(sec lease acme-dev/api_token --ttl 15m)

# Revoke immediately upon task completion
sec lease revoke "$lease_token"
```

### 12.2. Point-in-Time Vault Snapshots (`sec snapshot`)

Every vault mutation automatically creates an indexed `.enc` + `.meta.json` snapshot under `~/.config/sec-agent/snapshots/<profile>/` and prunes older entries beyond `25` per profile (`SEC_MAX_SNAPSHOTS`):

```bash
sec snapshot list
sec snapshot create --comment "Before production key rotation"
sec snapshot restore <SNAPSHOT_ID> --force
sec snapshot prune --keep 15 --all
```

### 12.3. Keychain Biometric Binding & Downgrade Prevention (`sec keychain`)

After upgrading `sec-agent`, the first `sec open` automatically evicts older-version daemons and re-seals macOS Keychain items to the active binary's `CDHash`, purging historical binary ACLs. Inspect or prune manually at any time:

```bash
sec keychain status
sec keychain prune --all
```

---

## 13. Troubleshooting & Diagnostics

```bash
# Fast (<5ms) session & socket check
sec status --quick

# Global multi-profile inventory & namespace summary
sec status --all

# Deep workstation diagnostics (vault envelopes, Slot 1 presence, Keychain, permissions, Hardened Runtime)
sec doctor
sec doctor --repair           # offline auto-repair for multi-nested vault envelopes

# View recent daemon security audit trail
sec audit --limit 50

# Preview and reclaim legacy snapshot/socket clutter
sec cleanup --dry-run
sec cleanup

# Verify macOS Hardened Runtime code signature
codesign -d --verbose "$(which sec-agent)"
```
