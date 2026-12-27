# Disaster Recovery, Vault Snapshots & Zero-Leak Encrypted Backups (v2.24.0)

This handbook covers all four durability and recovery layers in `sec-agent` (alias `sec`): Dual-Slot BIP39 vault recovery, automatic 25-snapshot point-in-time rollbacks, portable KeePassXC (`.kdbx`) exports/imports, and the `v2.24.0` 3-mode zero-leak encrypted `rsync` backup engine with destination reconstruction files.

> **Related Documentation**: [Vault Transfer Guide](vault_transfer_guide.md) · [Operations & Parameter Guide](operations_and_parameter_guide.md) · [User Guide](user_guide.md) · [Architecture Overview](architecture/ARCHITECTURE.md)

---

## 1. Recovery Decision Flow

```mermaid
flowchart TD
  accTitle: sec-agent Disaster Recovery Decision Flow
  accDescr: Guides operators from an incident symptom (Touch ID failure, corrupted or accidental secret deletion, lost workstation, or filesystem restore) to the exact recovery command.

  Incident["Incident / Recovery Need"] --> Cause{"What happened?"}
  Cause -->|"Touch ID invalidated /\nfingerprints changed"| BIP39["Run in physical TTY:\nsec session recover --profile <p>\n(Unwraps Slot 1 via 24-word BIP39)"]
  Cause -->|"Accidental delete /\nwrong secret update"| SoftOrSnap{"Single key or\nfull vault?"}
  SoftOrSnap -->|"Single key"| Soft["sec restore-deleted <path>\nor sec rollback <path> --version N"]
  SoftOrSnap -->|"Whole vault state"| Snap["sec snapshot list\nsec snapshot restore <ID> --force\nsec restart && eval $(sec open)"]
  Cause -->|"Nested envelope error /\ncipher auth failed"| Doctor["sec doctor --repair\n(Flattens offline + writes .bak_nested)"]
  Cause -->|"New Mac or offline\nKDBX archive"| KDBX["Copy secrets_<p>.enc (Slot 1)\nor sec backup import vault.kdbx --merge"]
  Cause -->|"Restore backed-up\nproject directories"| ZeroLeak["Inspect dest_base/backup_status_<slug>.md\n& <Prefix>-History/<YYYY-MM-DD>/"]

  classDef start fill:#1e3a5f,stroke:#60a5fa,color:#f8fafc,stroke-width:2px
  classDef decision fill:#4c1d95,stroke:#c084fc,color:#f8fafc,stroke-width:2px
  classDef action fill:#065f46,stroke:#34d399,color:#f8fafc,stroke-width:2px

  class Incident start
  class Cause,SoftOrSnap decision
  class BIP39,Soft,Snap,Doctor,KDBX,ZeroLeak action
```

<details>
<summary>Accessible Walkthrough & Plain-ASCII Recovery Decision Tree</summary>

1. **Touch ID invalidated or hardware changed**: Open a physical terminal and run `sec session recover --profile <name>` to unwrap Slot 1 via your 24-word BIP39 mnemonic and re-enroll Slot 0 in macOS Keychain.
2. **Accidental single-key edit or delete**: Run `sec restore-deleted <path>` (from trash) or `sec rollback <path> --version <N>` (from key version history).
3. **Whole-vault rollback**: Inspect `~/.config/sec-agent/snapshots/<profile>/` via `sec snapshot list`, run `sec snapshot restore <SNAPSHOT_ID> --force`, then `sec restart && eval $(sec open)`.
4. **Envelope decryption / nesting anomaly**: Run `sec doctor` and, if `nesting_depth > 1` is detected, run `sec doctor --repair` offline before re-entering recovery seeds.
5. **New workstation or KeePassXC archive**: Copy `secrets_<profile>.enc` (see [Vault Transfer Guide](vault_transfer_guide.md)) or import via `sec backup import <file.kdbx> --merge`.
6. **File/folder backup restoration**: Read `backup_status_<slug>.md` (and `.json`) at your backup destination alongside `<Prefix>-History/<YYYY-MM-DD>/` to inspect the exact transfer history and copy-pasteable `reconstruct_command`.

```text
Incident / Recovery Need
  |-- Touch ID invalidated    --> sec session recover --profile <p> (physical TTY)
  |-- Single key deleted/edit --> sec restore-deleted <path> / sec rollback <path> --version N
  |-- Whole vault rollback    --> sec snapshot list -> sec snapshot restore <ID> --force -> sec restart
  |-- Nested envelope error   --> sec doctor --repair (offline flatten + .bak_nested)
  |-- New Mac / KDBX archive  --> Copy .enc (Slot 1) OR sec backup import <file.kdbx> --merge
  +-- Project folder backup   --> Read dest_base/backup_status_<slug>.{md,json} + -History/<date>
```

</details>

---

## 2. Dual-Slot Vault Architecture (v2.0+)

Every v2.0+ vault envelope (`~/.config/sec-agent/secrets_<profile>.enc`, schema: [vault_envelope.schema.json](schemas/vault_envelope.schema.json)) protects its 32-byte AES-256-GCM master key with two independent key slots:

| Slot | Mechanism | Protection Policy | Primary Use |
| :--- | :--- | :--- | :--- |
| **Slot 0** | macOS Keychain (Secure Enclave) | `kSecAccessControlBiometryCurrentSet \| kSecAccessControlUserPresence` | Daily single-tap Touch ID unlock |
| **Slot 1** | 24-Word BIP39 Mnemonic + Argon2id (`AES-256-GCM`) | Unique random Argon2id salt per profile envelope | Offline recovery after Touch ID invalidation, OS reinstall, or laptop transfer |

### Enrolling or Rotating Slot 1 (BIP39 Recovery Seed)

```bash
# Enroll Slot 1 on an existing vault (or upgrade v1.0 -> v2.0 Dual-Slot)
# Interactive physical TTY required (exits 78 in headless/scripted environments)
sec enroll-recovery --all-profiles
# Legacy equivalent: sec migrate-v2 --all-profiles

# Strict paper-only transcription (prints 4-column grid only, omits single-line raw mnemonic)
sec enroll-recovery --no-single-line

# Rotate the 24-word recovery seed across all active v2.0 vaults without invalidating Touch ID
sec session rotate-seed
```

> [!IMPORTANT]
> **Recovery Phrase Hygiene**: Store your 24-word mnemonic on offline paper or directly inside an encrypted password manager vault. Never paste it into chat windows, AI agent prompts, plain-text notes, or screenshots.

### Recovering Access When Touch ID Fails (`sec session recover`)

```bash
# 1. Run in an interactive physical terminal (exits 78 if no TTY is detected)
sec session recover --profile acme-prod

# 2. Enter your 24-word space-separated mnemonic when prompted
#    -> Argon2id derives the Slot 1 wrapping key (~5s, RAM-only)
#    -> Test-decrypts the vault payload to confirm correctness
#    -> Re-enrolls the master key in macOS Keychain under BiometryCurrentSet

# 3. Start a fresh unlocked session and verify diagnostics
eval $(sec --profile acme-prod open)
sec doctor
```

If decryption fails with `cipher: message authentication failed`, run `sec doctor` first; if it reports `Depth Anomaly Detected (nesting_depth > 1)`, run `sec doctor --repair` to flatten the envelope offline (automatically saving a `.bak_nested` backup) before re-running recovery.

---

## 3. Point-in-Time Vault Snapshots (`sec snapshot`)

Before every vault write mutation and snapshot restore, `sec-agent` atomically writes an encrypted `.enc` snapshot plus an indexed `.meta.json` sidecar under `~/.config/sec-agent/snapshots/<profile>/` and automatically prunes older snapshots to retain the newest **`25`** per profile (`DefaultMaxSnapshots = 25`, configurable via `SEC_MAX_SNAPSHOTS`).

```bash
# List point-in-time snapshots with key SHA-256 fingerprint match & secret counts
sec snapshot list                    # alias: sec snapshots
sec snapshot list --all-profiles --verbose

# Create a manual snapshot before high-risk changes
sec snapshot create --comment "Before production credential rotation"

# Restore a snapshot (creates an automatic pre-restore safety snapshot first)
sec snapshot restore <SNAPSHOT_ID> --force
sec restart
eval $(sec open)

# Manually prune older snapshots across one or all profiles
sec snapshot prune --keep 15
sec snapshot prune --keep 10 --all
```

### Audit & Metadata Schemas

* **Vault Envelope Schema**: [schemas/vault_envelope.schema.json](schemas/vault_envelope.schema.json)
* **Snapshot Metadata Sidecar (`<snap_id>.meta.json`)**: [schemas/snapshot_meta.schema.json](schemas/snapshot_meta.schema.json) — records `id`, `profile`, `created_at`, `trigger_reason`, `actor`, `master_key_sha256`, `schema_version`, `secret_count`, `comment`, and `key_match`.
* **Operations Flight Data Recorder (`~/.config/sec-agent/operations.log`)**: [schemas/operations_log.schema.json](schemas/operations_log.schema.json) — structured JSONL audit log for snapshot creation, restoration, and administrative mutations.

---

## 4. Portable KeePassXC Archives (`.kdbx`)

Export your vault into a standard, vendor-neutral KeePassXC `.kdbx` database for offline cold storage or migration:

```bash
# Export using v2.0 deterministic Argon2id key derived from your 24-word mnemonic
sec backup export ~/acme-prod_backup.kdbx

# Export using an explicit custom password
sec backup export ~/acme-prod_backup.kdbx --custom-password

# List discovered local backups and zero-leak encrypted backup jobs
sec backup list

# Restore / merge from KeePassXC archive (preserving URLs, notes, and custom StringData fields)
sec backup import ~/acme-prod_backup.kdbx --merge --full-metadata
# Equivalent: sec restore ~/acme-prod_backup.kdbx --merge --full-metadata

# Overwrite active vault completely from archive
sec restore ~/acme-prod_backup.kdbx --overwrite --full-metadata

# Zero-disk-exposure stdin stream import
cat ~/acme-prod_backup.kdbx | sec restore - --password "$KDBX_PASS" --merge --full-metadata
```

After restoring a vault archive, reload the daemon and re-authorize your shell:

```bash
sec restart
eval $(sec open)
```

---

## 5. 3-Mode Zero-Leak Encrypted Backups (`sec backup`, v2.24.0)

Beyond vault snapshots, `sec-agent` manages encrypted multi-folder `rsync` backup manifests (`backup/<name>`) across three transports while minimizing process-table (`ps aux`), shell history, and disk traces:

| Mode | Flag | Direction & Transport | Guardrails |
| :--- | :--- | :--- | :--- |
| **SSH Push** *(default)* | *(default)* | Local source -> Remote SSH host via pure-Go `ssh-stdio` bridge | Vault-pinned host keys, in-memory `keepalive@openssh.com`, zero local disk keys |
| **Local Direct** | `--local` | Local source -> Local / external volume (`--dest-base`) | Fail-closed `/Volumes/<MountName>` `statfs` `Fsid` check + ephemeral `0700` symlink stage dir (`/tmp/s<rand>/`) |
| **SSH Pull** | `--pull` | Remote Linux/macOS host -> Local external volume (`--dest-base`) | Strictly read-only remote (`rsync --server --sender`) + pure-Go SSH bridge + fail-closed `/Volumes` mount check |

### 5.1. Layout & File Handling Semantics

For every backed-up folder, `sec-agent` derives a clean "one level higher" layout inside `dest_base` / `remote_base`:

* **Current Mirror**: `<dest_base>/<folder>/` (preserves modification time `-t` with `--modify-window`, retains deleted source files because `--delete` is NOT enabled).
* **Incremental History**: `<dest_base>/<Prefix>-History/<YYYY-MM-DD>/` (`-b --backup-dir`: previous destination versions of overwritten/changed files are moved here before replacement).
* **Transfer Log**: `<dest_base>/rsync_<slug>_<YYYY-MM-DD_HHMM>.log`.
* **Destination Status & Reconstruction Pair (`v2.24.0`)**: `<dest_base>/backup_status_<slug>.json` (schema: [schemas/backup_status.schema.json](schemas/backup_status.schema.json)) and `<dest_base>/backup_status_<slug>.md`.

### 5.2. Destination Status & Reconstruction Files (`backup_status_<slug>.{json,md}`)

Enabled by default across all three transports (skipped on `--dry-run`, non-fatal on write errors, opt-out via `--no-status-file` or `"disable_status_file": true`):

* Written atomically locally (`local` / `ssh-pull`) or over the existing in-memory Go SSH connection (`ssh` push, bounded `10s` timeout, zero local `ps aux` exposure).
* Records `source` (`host`, `path`, `fs_type`), `destination` (`path`, `history_dir_pattern`, `latest_history_dir`, `latest_log_file`), effective `rsync` parameters (`flags`, `includes`, merged `excludes` including defaults and auto-injected SMB excludes, `modify_window`, `partial_dir`, `sparse`, `delete`, `timeout_sec`, `no_progress_timeout`, `remote_rsync_bin`), explicit `file_handling` policy, `last_run`, `last_success` (preserved across failed or stalled runs), a 5-run rolling `recent_runs` history, and a copy-pasteable `reconstruct_command` free of opaque transport placeholders or credentials.
* Contains **zero** secrets, private keys, vault paths, or profile names. *(Note: destination status files intentionally record source host, source path, and exclude patterns on the receiving backup disk; pass `--no-status-file` if you prefer zero source topology metadata on the destination.)*

### 5.3. Resilience, Network-Mount Hardening, Watchdog & Overlap Guard

* **Exit-Code-Aware Retries**: Retries transient network/SSH/timeout errors (`10, 12, 30, 35, 255`) up to `max_attempts` (default `5`) with exponential backoff (`5s` up to `30m`); treats `rsync` exit `24` (vanished source files) as non-fatal; stops immediately on exit `23` (macOS TCC/permission error) without re-walking the tree. Pass `--suggest-excludes` when troubleshooting to print ready-to-run `sec backup add-folder <job> <folder> --exclude "..."` suggestions.
* **Network-Mounted Source Hardening**: Automatically detects `smbfs`, `cifs`, `nfs`, `afpfs`, and `webdav` sources on macOS via `unix.Statfs`, runs a `5s` pre-flight read probe (fail-fast if wedged), auto-excludes Windows SMB system trees (`$RECYCLE.BIN`, `System Volume Information`, `Thumbs.db`), applies safe stall defaults (`--timeout=180` + `15m` watchdog on GNU `rsync`; override with `--no-progress-timeout 0`), and performs a `3s` post-stall mount diagnosis on watchdog aborts.
* **Opt-In No-Progress Watchdog (`--no-progress-timeout`)**: Monitors GNU `rsync` `--info=name0,flist2,progress2` + `ssh-stdio` payload bytes (fails closed on macOS `/usr/bin/rsync` `openrsync`; install `brew install rsync`). On stall: aborts job without retrying, runs bounded `SIGTERM` (`15s`) -> `SIGKILL` (`10s`) shutdown, and honestly reports unconfirmed termination if macOS kernel I/O holds the process in `U` state.
* **Atomic Per-Job Overlap Guard**: Always active under `~/.config/sec-agent/backup-guards/` (`0700` dir / `0600` hashed `<sha256>` files, zero sensitive metadata) using `unix.Flock` plus `(boot_time, pid, start_time, comm)` verification to prevent overlapping runs across crashes, PID reuse, and reboots.
* **Unavoidable Residual-Trace Note**: Generic `rsync` flags lacking environment-variable equivalents (`--modify-window`, `--timeout`, `--partial`, `--stats`, `--exclude-from=/dev/fd/3`) and `rsync`'s `rsync --server ... . t` invocation of `$RSYNC_RSH` remain visible in `ps aux`; they contain zero folder names, volume paths, hostnames, or credentials. Always launch long runs via `exec sec - <<<'["backup","run","<job>"]'` so the outer shell disappears from `pstree` immediately.
