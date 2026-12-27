# sec-agent — Enterprise Architecture & Security Design

**Release:** `v2.24.1` | **Platform:** macOS (Apple Silicon / Intel) | **Standard:** ArchiMate 3.2 | **License:** GPL-3.0-or-later | **Date:** December 2026

> **Architecture Deliverables:** This document is the authoritative `v2.24.1` system architecture and threat model for `sec-agent`. Companion artifacts include five pure-vector **ArchiMate 3.2 SVG viewpoints** (`diagrams/svg/`), version-controlled **PlantUML sources** (`diagrams/src/`), an importable **Open Group ArchiMate 3.2 Open Exchange XML model** ([sec-agent-archimate-3.2.xml](model/sec-agent-archimate-3.2.xml)), an **Executive A4 PDF** ([sec-agent-architecture.pdf](sec-agent-architecture.pdf)), and synchronized **JSON Schemas** ([../schemas/](../schemas/)).

---

## 1. Executive Summary & Architectural Principles

`sec-agent` is a local-first, hardware-anchored secrets session daemon and CLI/GUI platform built exclusively for macOS. It solves the **"Secret Zero" paradox** — where traditional secret managers eliminate plaintext database passwords only to leave plaintext bootstrap tokens, API keys, or key files sitting on disk — by sealing the vault master key inside the **Apple Silicon Secure Enclave** behind physical **Touch ID** presence (`kSecAccessControlBiometryCurrentSet`) and holding decrypted secrets strictly in volatile daemon RAM.

### Core Architectural Principles

1. **Zero Plaintext Secrets or Session Tokens on Disk:** Master keys reside exclusively in the macOS Keychain Secure Enclave slot or transiently in daemon RAM. Legacy disk session tokens are purged on startup; IPC peer identity is enforced by the kernel (`SOL_LOCAL` / `LOCAL_PEERPID`).
2. **Hardware-Bound Human Consent with Autonomous AI Safety:** Physical Touch ID presence gates session unlock (`sec open`), while scoped ephemeral execution (`sec run --redact`, `sec exec`, `sec ssh`, `sec lease`, `sec extend`) lets developers and AI coding agents execute workflows without exposing raw secrets to prompts, logs, or disk.
3. **Dual-Slot Cryptographic Recovery:** Every v2.0 vault pairs hardware-sealed daily access (Slot 0, wiped automatically by Secure Enclave if biometric enrollment changes) with offline, vendor-neutral 24-word BIP39 + Argon2id recovery (Slot 1).
4. **Fail-Closed Security & Minimal Subprocess Footprint:** Remote SSH/VNC hijack attempts wipe daemon RAM immediately; production mutations require explicit `--confirm-prod`; external subprocesses receive transport configs, excludes, and scripts via `cmd.Env`, anonymous pipes (`/dev/fd/3`, `--cmd-fd`, `stdin`), and `0700` opaque symlink staging directories.
5. **No Cloud Lock-In & Verifiable Integrity:** Standard AES-256-GCM cryptography, atomic `fsync` + rename writes, automatic 25-snapshot retention per profile, KeePassXC `.kdbx` roundtrip portability, and JSON/dotenv/AWS/Doppler export.

---

## 2. Motivation & Unified Threat Model (ArchiMate Viewpoint 1)

`sec-agent` is engineered against six primary workstation threat vectors that defeat conventional `.env` files, shell profiles, and disk-token secret managers.

![ArchiMate 3.2 Motivation & Security Threat-Control Viewpoint](diagrams/svg/01_motivation_security_threat_model.svg)

<details>
<summary>Accessible Text Walkthrough & Plain-ASCII Diagram — Viewpoint 1: Motivation & Security Threat-Control</summary>

**Linear Walkthrough:**

1. **Drivers:** Plaintext credential sprawl across local repositories, autonomous AI agent secret exposure, remote session hijacking, process-table (`ps aux`) and shell history leaks, unmounted external backup drive corruption, and offline hardware loss.
2. **Threat Assessments:** Six concrete threat vectors — Workstation RCE / infostealer disk scan, Rogue Admin / MDM fingerprint injection, Remote SSH/VNC session hijack, Local `ps aux` / shell history forensic leakage, Unmounted `/Volumes` stub write, and Stolen encrypted disk / harvest-now-decrypt-later.
3. **Security Principles & Requirements:** Zero disk tokens, hardware-anchored `BiometryCurrentSet`, active process-tree hijack interception, minimal subprocess footprint (`--cmd-fd` / `NoTrace`), fail-closed mount & production guardrails, and Dual-Slot AES-256-GCM + Argon2id cryptography.
4. **Realizing Controls:** Secure Enclave hardware trap, `LOCAL_PEERPID` + `ps e -ww` + `AppleVNCServer` detector, opaque FD/stdin invocation, `statfs` `Fsid` mount gate, `BackupManifest` overlap guard + watchdog, and 24-word BIP39 Slot 1 recovery.

```text
+-------------------------------------------------------------------------+
|       VIEW 1: MOTIVATION & SECURITY THREAT-CONTROL (ARCHIMATE 3.2)      |
+-------------------------------------------------------------------------+
| DRIVERS                                                                 |
|  [Plaintext .env Sprawl] [AI Agent Exposure] [Forensic Leak] [DR Loss]  |
|                                   |                                     |
| THREAT ASSESSMENTS                v                                     |
|  * Workstation RCE / Infostealer  * Rogue Admin Fingerprint Injection   |
|  * Remote SSH / VNC Hijack        * ps aux & Shell History Leakage      |
|  * Unmounted /Volumes Stub Write  * Stolen Disk / Offline Brute-Force   |
|                                   |                                     |
| PRINCIPLES & REQUIREMENTS         v                                     |
|  [Zero Disk Token] [BiometryCurrentSet] [Fail-Closed] [Dual-Slot KDF]   |
|                                   | Realization                         |
| SECURITY CONTROLS                 v                                     |
|  [Secure Enclave Slot 0] [LOCAL_PEERPID + Anti-Hijack] [Opaque --cmd-fd]|
|  [statfs Fsid Guard]     [Hex-Safe Redactor & NoTrace] [Slot 1 BIP39]   |
+-------------------------------------------------------------------------+
```

</details>

### Unified Threat, Trust-Boundary & Mitigation Matrix

| Threat Vector | Trust Boundary | Attack Scenario | Realizing Control in `sec-agent` (`v2.24.0`) |
| :--- | :--- | :--- | :--- |
| **Workstation RCE / Infostealer** | Local Filesystem (`~/.config/sec-agent/`) | Malware reads `.env`, `~/.aws`, or CLI session tokens from disk. | Zero plaintext secrets or session tokens on disk. Vaults are AES-256-GCM encrypted (`0600`); master key lives only in Secure Enclave / daemon RAM. |
| **Rogue Admin / MDM Biometric Tamper** | Apple Silicon Secure Enclave (`Security.framework`) | Admin resets macOS password and enrolls an attacker fingerprint to unlock the Mac. | Slot 0 Keychain item uses `kSecAccessControlBiometryCurrentSet`. Enrolling any new fingerprint permanently invalidates Slot 0 in silicon; only the offline 24-word BIP39 Slot 1 seed can recover access. |
| **Remote SSH / VNC Hijack** | macOS Console vs. Remote TTY / Display | Attacker enters via `sshd`, Screen Sharing, or `AppleVNCServer` and queries an already-unlocked daemon. | On every IPC request, daemon inspects `LOCAL_PEERPID` ancestry (`sshd`), peer environment (`ps e -ww` for `SSH_CLIENT`/`SSH_TTY`/`SSH_CONNECTION`), and active `screensharingd`/`AppleVNCServer`. Detection immediately wipes RAM and locks. |
| **Process Table (`ps aux`) & History Leakage** | OS Process Table (`argv`) & Shell Logs | Credentials, profile names, backup paths, or hostnames appear in `ps aux` or `~/.zsh_history`. | Opaque CLI invocation (`sec -`, `sec --cmd-fd <n>`), hidden daemon spawn args (`--cmd-fd 3`), `sec exec` stdin piping, `0700` symlink staging for `rsync`, `RSYNC_RSH` / `/dev/fd/3` env/FD passing, and `NoTrace` audit suppression. |
| **Cross-Origin / Multi-Tab Browser Abuse** | Loopback HTTP (`127.0.0.1:9876`) | Malicious webpage or duplicate tab queries the local GUI API. | Loopback-only bind, strict `Host`/`Origin`/`Sec-Fetch-Site` middleware, single-use launch token exchanged for `HttpOnly; SameSite=Strict` cookie, `X-GUI-Token` header, and single-tab `X-Tab-ID` 6s heartbeat lock (403 on conflict). |
| **AI Agent Leakage & Production Blast Radius** | Agent Subprocess / Stdout / Prod Tier | Autonomous agent prints a secret to LLM logs or mutates a `prod` secret unintentionally. | `sec run --redact` (hex-collision-safe streaming redactor), self-destructing `sec lease` tokens, structured exit codes (`0`–`6`, `78`), and fail-closed `--confirm-prod` guard on `prod`-tier profiles. |
| **Memory Dumping / Debugger Attach** | Process Address Space (SIP / Hardened Runtime) | Unprivileged user attaches `lldb`/`dtrace` to read decrypted secrets from daemon RAM. | Codesigned with macOS Hardened Runtime (`codesign --options runtime`), SIP debugger protection, `256 MiB` soft memory cap, and explicit byte-slice zeroing on lock/expiry/exit. |
| **Unmounted Volume Stub Writes & Hung SMB** | macOS `/Volumes` Mount Boundary | Backup runs while an external USB/SMB volume is unmounted or wedged, filling boot SSD or hanging indefinitely. | Fail-closed `unix.Statfs` `Fsid` verification against root `/` before any write; `5s` SMB/NFS pre-flight read probe; automatic Windows SMB excludes; opt-in monotonic no-progress stall watchdog (`SIGTERM` -> `SIGKILL`) and atomic `flock` + `kern.boottime` overlap guard. |

---

## 3. Layered System Architecture (ArchiMate Viewpoint 2)

The flagship Layered Viewpoint maps how Business Actors consume `sec-agent` Business Services, realized by eight cohesive Application Components running atop macOS hardware, kernel, storage, and external network technology nodes.

![ArchiMate 3.2 Layered System Architecture Viewpoint](diagrams/svg/02_layered_system_architecture.svg)

<details>
<summary>Accessible Text Walkthrough & Plain-ASCII Diagram — Viewpoint 2: Layered System Architecture</summary>

**Linear Walkthrough:**

1. **Business Layer:** Four actors — Human Developer, AI Coding Agent (Antigravity, Copilot, Cursor, Claude, Windsurf), CI / Local Automation (direnv, Git hooks, IDE debuggers), and Local OS Environment — consume five services: Biometric Session Lifecycle, Scoped Secret Injection, Zero-Leak Remote Execution & Encrypted Backup, Continuous Hygiene & Drift Scanning, and Portable Vault Migration.
2. **Application Layer:** Eight application components realize these services: CLI Controller & Workspace Resolver (`cmd/sec-agent`), Enclave Session Daemon (`internal/daemon`), Hardened Local Web GUI Inspector (`gui*.go` / `SecAgent.app`), Vault & Cryptographic Storage Engine (`internal/store`, `internal/crypto`, `internal/config`, `internal/backup`), Biometrics & Keychain Bridge (`internal/biometrics`, `internal/keychain`), Memory-Piped Execution & Native SSH Engine (`cmd_exec.go`, `cmd_ssh.go`, `cmd_redact.go`, `cmd_stream.go`), Zero-Leak Multi-Folder Backup Engine (`backup_*.go`), and Security Audit & Scanner Engine (`internal/audit`, `cmd_scan.go`, `cmd_githook.go`).
3. **Technology & Physical Layer:** Anchored on the Apple Silicon Secure Enclave + Touch ID sensor, macOS Frameworks (`LocalAuthentication`, `Security`, `CoreFoundation`, `AppKit`) + Hardened Runtime/SIP, OS IPC primitives (Unix Domain Sockets `0600`, `LOCAL_PEERPID`, `flock`, `/dev/fd/3` pipes, `statfs`/`sysctl`), Loopback HTTP `127.0.0.1:9876`, Local Encrypted Storage (`~/.config/sec-agent/`), and External Peers (Remote SSH/NAS hosts, `/Volumes` USB/SMB mounts, offline BIP39 paper backup).

```text
+-------------------------------------------------------------------------+
|         VIEW 2: LAYERED SYSTEM ARCHITECTURE (ARCHIMATE 3.2)             |
+-------------------------------------------------------------------------+
| BUSINESS LAYER                                                          |
|  [Developer]  [AI Coding Agent]  [CI / Hooks / IDE]  [Local OS Session] |
|       |               |                  |                    |         |
|       v               v                  v                    v         |
|  (Biometric Session) (Scoped Injection) (Zero-Leak SSH/Bck) (Hygiene/DR)|
+-------------------------------------------------------------------------+
| APPLICATION LAYER (Go 1.26.4 Single Binary: sec-agent / sec)            |
|  [CLI & Opaque Resolver] <---> [Enclave Session Daemon (RAM-only)]      |
|  [Hardened Web GUI]      <---> [Vault & Crypto Engine (v2.0 Dual-Slot)] |
|  [Piped Exec & Go SSH]   <---> [Biometrics & Keychain CGO Bridge]       |
|  [3-Mode Backup Engine]        [Hybrid Scanner & Git Pre-Commit Hook]   |
+-------------------------------------------------------------------------+
| TECHNOLOGY & PHYSICAL LAYER (macOS Apple Silicon)                       |
|  [Secure Enclave & Touch ID] [Keychain & LocalAuth] [Hardened Runtime]  |
|  [Unix Socket 0600 + PEERPID] [Loopback 127.0.0.1:9876] [flock/statfs]  |
|  [~/.config/sec-agent/ (0700)] [Remote SSH / NAS] [/Volumes USB & SMB]  |
+-------------------------------------------------------------------------+
```

</details>

### Codebase Package-to-Component Mapping (`v2.24.0`)

| ArchiMate Component | Repository Packages / Modules | Primary Responsibilities |
| :--- | :--- | :--- |
| **CLI Controller & Workspace Resolver** | `cmd/sec-agent/`: `main.go`, `registry.go`, `usage.go`, `completion.go`, `opaque_args.go`, `cmd_safety.go`, `cmd_skills_init.go` | 53 commands in `CommandRegistry` SSOT, 5-tier `.secrc`/`.secenv` resolver, `sec -` / `--cmd-fd <n>` opaque dispatcher, `--confirm-prod` gate, embedded `SKILL.md` (`//go:embed`), Zsh/Bash/Fish completion. |
| **Enclave Session Daemon** | `internal/daemon/`: `daemon.go`, `daemon_ipc.go`, `daemon_lease.go`, `daemon_lock.go` | Per-profile Unix domain socket (`0600`) JSON-RPC broker, 22 typed `IPCAction`s, `LOCAL_PEERPID` + anti-hijack guard, RAM-only decrypted cache (`256 MiB` soft cap), TTL/grace/idle expiry, hot-reload `SEC_REEXEC_FD` handoff, leases, `NoTrace` audit control. |
| **Hardened Local Web GUI** | `cmd/sec-agent/`: `gui.go`, `gui_auth.go`, `gui_db.go`, `gui_routes.go`, `gui_ws.go` + `SecAgent.app` | Localhost HTTP/JSON REST server (`127.0.0.1:9876`), Host/Origin/`Sec-Fetch-Site` protection, single-use launch token -> `HttpOnly; SameSite=Strict` cookie, single-tab `X-Tab-ID` 6s heartbeat lock, in-browser Touch ID unlock. |
| **Vault & Cryptographic Engine** | `internal/store/`, `internal/crypto/`, `internal/config/`, `internal/backup/` | v2.0 Dual-Slot `VaultEnvelope`, AES-256-GCM + BIP39/Argon2id (`m=64 MiB, t=3, p=4`), atomic `fsync` + rename persistence, 25-snapshot auto-retention/pruning, versioning/soft-delete, KeePassXC `.kdbx`, nested-envelope self-healing. |
| **Biometrics & Keychain Bridge** | `internal/biometrics/`, `internal/keychain/` | CGO bridges to macOS `LocalAuthentication`, `Security`, `CoreFoundation`, and `AppKit`; Touch ID prompt with structured timeout exit codes (`0`–`6`), `BiometryCurrentSet` ACL sealing & resealing (`sec keychain prune`). |
| **Memory-Piped Exec & Native SSH Engine** | `cmd/sec-agent/`: `cmd_exec.go`, `cmd_ssh.go`, `cmd_redact.go`, `cmd_stream.go`, `cmd_temp_file.go` | In-memory `golang.org/x/crypto/ssh` client, vault-pinned host keys (TOFU), `known_hosts` HMAC-SHA1 sanitizer, stdin script execution (`exec/<name>`), cross-profile `{{@env:key}}` streaming, hex-safe output redaction, zero-filled temp files. |
| **Zero-Leak Encrypted Backup Engine** | `cmd/sec-agent/`: `cmd_backup.go`, `backup_*.go`, `internal/store/backup_manifest.go` | Vault-encrypted `BackupManifest` (`ssh`, `local`, `ssh-pull`), `sec ssh-stdio` Unix-socket bridge, `0700` symlink stage, `/dev/fd/3` excludes, `statfs` `/Volumes` + SMB probe, `flock`+`kern.boottime` overlap guard, stall watchdog, `backup_status_<slug>.{json,md}`. |
| **Security Audit & Scanner Engine** | `internal/audit/`, `cmd/sec-agent/`: `cmd_scan.go`, `cmd_check.go`, `cmd_githook.go`, `cmd_diagnostics.go` | Multi-engine plaintext scanner (regex + Shannon entropy + exact vault match + optional `gitleaks`/`trufflehog`), `.secignore`, git pre-commit guard, shell history auditor, `sec doctor` workstation diagnostics. |

---

## 4. Application Cooperation, Ephemeral IPC & Hardened Web GUI (ArchiMate Viewpoint 3)

All vault interactions flow through a strongly-typed JSON-RPC IPC boundary over a per-profile Unix domain socket (`~/.config/sec-agent/sec-agent[_<profile>].sock`, mode `0600`), with strict kernel peer verification and zero disk tokens.

![ArchiMate 3.2 Application Cooperation, IPC & Hardened Web GUI Viewpoint](diagrams/svg/03_application_cooperation_ipc_gui.svg)

<details>
<summary>Accessible Text Walkthrough & Plain-ASCII Diagram — Viewpoint 3: Application Cooperation & IPC/GUI</summary>

**Linear Walkthrough:**

1. **Opaque CLI & Daemon Launch:** Operators and AI agents can invoke `sec -` (stdin) or `sec --cmd-fd <n>` (FD >= 3) with JSON arrays or POSIX lines (capped at 64 KiB, zeroed after parse). Background daemons are spawned with `--cmd-fd 3` and without `SEC_PROFILE` in `cmd.Env`, keeping `ps aux` and `ps eww` completely opaque.
2. **IPC Verification & Anti-Hijack Gate:** On every socket connection, the daemon resolves the peer PID via `SOL_LOCAL` / `LOCAL_PEERPID`, inspects parent ancestry (`sshd`) and peer environment (`ps e -ww` for `SSH_CLIENT`/`SSH_TTY`/`SSH_CONNECTION`), and checks for `screensharingd`/`AppleVNCServer`. Any violation immediately wipes the in-memory vault and refuses the call.
3. **22 Typed IPC Actions & Hot-Reload:** Authorized requests dispatch across 22 strongly-typed `IPCAction` handlers (`open`, `ping`, `get`, `set`, `delete`, `restore`, `backup`, `restore_deleted`, `audit`, `list`, `get_group`, `rename`, `copy`, `clear`, `status`, `history`, `rollback`, `reexec`, `lease`, `relabel`, `confirm_prod`, `extend`). `reexec` transfers the live master key and TTL state across binary upgrades via kernel pipe `SEC_REEXEC_FD` / `SEC_REEXEC_ACK_FD` with zero Touch ID re-prompt.
4. **Hardened Loopback Web GUI (`127.0.0.1:9876`):** Uses pure HTTP/JSON REST (not WebSockets). A single-use `gui_token` launch parameter is exchanged for an `HttpOnly; SameSite=Strict` `sec_gui_auth` cookie plus `X-GUI-Token` header. Browser tabs coordinate via `BroadcastChannel` and a 6-second `/api/heartbeat` with `X-Tab-ID`; duplicate tabs receive HTTP `403`.

```text
+-------------------------------------------------------------------------+
|     VIEW 3: APPLICATION COOPERATION, EPHEMERAL IPC & WEB GUI            |
+-------------------------------------------------------------------------+
|                                                                         |
|  [Opaque CLI: sec - / --cmd-fd]     [Browser Tab (127.0.0.1:9876)]      |
|               |                      (Single-use token -> HttpOnly      |
|               |                       cookie + X-Tab-ID 6s heartbeat)   |
|               |                                     |                   |
|               |                                     v                   |
|               |                     [Hardened HTTP/JSON GUI Server]     |
|               |                     (/api/status, /unlock, /secrets)    |
|               |                                     |                   |
|               +------------------+------------------+                   |
|                                  |                                      |
|                                  v                                      |
|            (Unix Domain Socket 0600 + LOCAL_PEERPID Gate)               |
|                                  |                                      |
|  +-------------------------------v-----------------------------------+  |
|  | ENCLAVE SESSION DAEMON (Per-Profile, RAM-Only, 256 MiB Soft Cap)  |  |
|  |  [Anti-Hijack Guard] -> [22 IPCAction Handlers] -> [RAM Vault]    |  |
|  |  [Lease Token Issuer]   [Hot-Reload SEC_REEXEC_FD] [Audit/NoTrace]|  |
|  +---------+---------------------------------------------+-----------+  |
|            |                                             |              |
|            v                                             v              |
|   [Touch ID + Keychain Slot 0]                [Vault Files & Snapshots] |
+-------------------------------------------------------------------------+
```

</details>

### Typed Daemon IPC Action Surface (`internal/daemon/daemon_ipc.go`)

| Category | `IPCAction` Identifiers | Key Security & Consistency Semantics |
| :--- | :--- | :--- |
| **Session Lifecycle** | `open`, `ping`, `status`, `extend`, `clear`, `reexec` | Touch ID unlock (Slot 0) or BIP39 fallback (Slot 1); sliding TTL + `extend` without biometric re-prompt; 1h idle auto-exit; zero-downtime `reexec` over `SEC_REEXEC_FD`; explicit RAM zeroing on `clear`. |
| **Secret Read & Query** | `get`, `list`, `get_group`, `history`, `audit` | Strictly RAM-served; respects `NoTrace` audit suppression; `list` and `describe` return metadata without exposing plaintext values. |
| **Secret Mutation & Recovery** | `set`, `delete`, `restore_deleted`, `rename`, `copy`, `relabel`, `rollback`, `confirm_prod` | Serialized via per-daemon mutex; atomic temp + `fsync` + rename write; automatic pre-save snapshot (retained up to 25); soft-delete trash bin (`DeletedAt`); `confirm_prod` gates `prod`-tier mutations. |
| **Portability & Delegation** | `backup`, `restore`, `lease` | KeePassXC `.kdbx` export/import; ephemeral time-bounded, key-scoped `lease_<hex>` tokens for subagents and short-lived scripts. |

### Minimal-Footprint & `NoTrace` Propagation Contract

Whenever `sec exec`, `sec backup run`, or `sec ssh --no-trace` executes, `NoTrace: true` is propagated across every auxiliary `daemon.IPCRequest` in the call chain — including host-key fingerprint verification (`vaultHostKeyCallback`) and shared-key pointer dereferencing (`ssh/shared/<name>/private_key`) — ensuring sensitive backup paths, hostnames, and key metadata are never exposed in local `audit.log` files or `ps aux`.

---

## 5. Technology & Zero-Leak Encrypted Backup Topology (ArchiMate Viewpoint 4)

The `v2.24.0` zero-leak encrypted backup engine supports three symmetric transports — **`ssh` (push)**, **`local` (direct disk/mount)**, and **`ssh-pull` (read-only remote pull)** — orchestrated from encrypted `backup/<job>` manifests stored inside the vault.

![ArchiMate 3.2 Technology & Zero-Leak Encrypted Backup Topology Viewpoint](diagrams/svg/04_technology_zero_leak_backup_topology.svg)

<details>
<summary>Accessible Text Walkthrough & Plain-ASCII Diagram — Viewpoint 4: Zero-Leak Encrypted Backup Topology</summary>

**Linear Walkthrough:**

1. **Pre-Flight Safety Guards (All Transports):** Before dialing SSH or touching destination paths, the runner acquires an atomic per-job overlap lock in `~/.config/sec-agent/backup-guards/<sha256>.{lock,json}` (`unix.Flock` + macOS `kern.boottime` + `kern.proc.pid`). For `/Volumes/<Mount>` targets, `unix.Statfs` verifies `Fsid != root /` so unmounted external drives fail closed. For network-mounted sources (`smbfs`, `cifs`, `nfs`, `afpfs`, `webdav`), a bounded `5s` directory read probe detects wedged mounts upfront and auto-injects Windows SMB system excludes (`$RECYCLE.BIN`, `System Volume Information`, `Thumbs.db`).
2. **Mode A (`ssh` push):** `rsync` runs with `cmd.Dir` set to the source folder, excludes fed via `/dev/fd/3`, and `RSYNC_RSH` pointed at the internal `sec ssh-stdio` Unix-socket bridge backed by `golang.org/x/crypto/ssh` (zero SSH private keys on disk, zero `~/.ssh/known_hosts` writes).
3. **Mode B (`local` direct):** Creates an ephemeral mode-`0700` staging directory `/tmp/s<rand>/` containing opaque single-letter symlinks (`s/`, `d/`, `h`, `l`) so local `rsync` executes using `. s/ d/` with zero volume, folder, date, or log names in `ps aux`.
4. **Mode C (`ssh-pull` read-only):** Combines the in-memory `sec ssh-stdio` bridge (`s:t/`) with the ephemeral `0700` local symlink stage (`d/`), invoking strictly read-only `rsync --server --sender` on the remote host.
5. **Resilience, Watchdog & Reconstruction Files:** Background daemon session auto-extend keepalives prevent mid-backup TTL expiry; opt-in `--no-progress-timeout` monitors GNU `rsync` progress and `ssh-stdio` bytes (bounded `SIGTERM` -> `SIGKILL` on stall); every completed or failed run atomically updates paired `backup_status_<slug>.json` and `backup_status_<slug>.md` reconstruction files (with `last_success`, 5-run `recent_runs`, and a credential-free `reconstruct_command`).

```text
+-------------------------------------------------------------------------+
|     VIEW 4: TECHNOLOGY & ZERO-LEAK ENCRYPTED BACKUP TOPOLOGY            |
+-------------------------------------------------------------------------+
| [Vault: backup/<job> Manifest] + [Overlap Guard: flock + kern.boottime] |
|                                |                                        |
|           +--------------------+--------------------+                   |
|           |                    |                    |                   |
|           v                    v                    v                   |
|    [MODE 1: ssh push]   [MODE 2: local]     [MODE 3: ssh-pull]          |
|    cmd.Dir + /dev/fd/3  /tmp/s<rand>/ 0700  0700 stage + ssh-stdio      |
|    RSYNC_RSH=ssh-stdio  symlinks s/,d/,h,l  read-only remote --sender   |
|           |             statfs Fsid guard   statfs Fsid guard           |
|           v                    v                    v                   |
|    [Go SSH Client]      [External /Volumes] [Go SSH -> Local /Volumes]  |
|    (Vault Host Pin)     (SMB Probe+Watchdog)(History + Status JSON/MD)  |
|           |                                                             |
|           v                                                             |
|    [Remote NAS / SSH Host: <dest>/ + <Prefix>-History/ + status JSON/MD]|
+-------------------------------------------------------------------------+
```

</details>

### Transport Comparison Matrix (`v2.24.0`)

| Property | `ssh` (Push, Default) | `local` (`--local`) | `ssh-pull` (`--pull`) |
| :--- | :--- | :--- | :--- |
| **Direction** | Local folder -> Remote SSH host | Local/SMB folder -> Local `/Volumes` disk | Remote SSH host -> Local `/Volumes` disk |
| **Transport Bridge** | Pure-Go `golang.org/x/crypto/ssh` via `sec ssh-stdio` Unix socket | Direct `rsync` inside `/tmp/s<rand>/` (`0700`) symlink stage | `sec ssh-stdio` bridge + `/tmp/s<rand>/` (`0700`) local symlink stage |
| **Remote Writes** | Destination, `<Prefix>-History/<YYYY-MM-DD>`, `backup_status_<slug>.{json,md}` | None (local only) | Strictly **read-only** (`rsync --server --sender`) |
| **Mount Safety** | Optional SMB/NFS source probe | Fail-closed `/Volumes` `statfs` `Fsid` check + SMB source probe | Fail-closed `/Volumes` `statfs` `Fsid` check before SSH dial |
| **Stall Watchdog** | GNU `rsync` progress + `ssh-stdio` channel bytes | GNU `rsync` progress (`--info=name0,flist2,progress2`) | GNU `rsync` progress + `ssh-stdio` channel bytes |

> **Unavoidable External Subprocess Trace Disclosure:** Although `sec-agent` eliminates hostnames, usernames, remote paths, volume names, folder names, and credentials from `argv` via `cmd.Env`, `/dev/fd/3`, and `0700` symlink staging, the external `rsync` binary protocol unavoidably exposes generic operational flags on the child command line (such as `-rtvP` / `-rtvPS`, `--modify-window=N`, `--exclude-from=/dev/fd/3`, `--info=name0,flist2,progress2`, and the `rsync --server ... . t` helper invocation passed to `$RSYNC_RSH`). None of these protocol arguments contain credentials, hostnames, usernames, or real folder paths.

---

## 6. Information & Cryptographic Data Architecture (ArchiMate Viewpoint 5)

`sec-agent` separates unencrypted structural metadata (required for fast discovery, fingerprinting, and recovery prompts without triggering Touch ID) from authenticated AES-256-GCM ciphertext payloads.

![ArchiMate 3.2 Information & Cryptographic Data Architecture Viewpoint](diagrams/svg/05_information_cryptographic_data.svg)

<details>
<summary>Accessible Text Walkthrough & Plain-ASCII Diagram — Viewpoint 5: Information & Cryptographic Data</summary>

**Linear Walkthrough:**

1. **Dual-Slot v2.0 `VaultEnvelope` (`secrets[_<profile>].enc`, mode `0600`):** Outer JSON envelope holds `schema_version` (`"2.0"`), unencrypted `summary` (profile tier, description, secret count, updated timestamp), `master_key_sha256` (16-hex prefix fingerprint), `slot1` (Argon2id `m=64 MiB, t=3, p=4`, 16-byte random salt, AES-256-GCM wrapped 32-byte master key derived from the 24-word BIP39 recovery mnemonic), and `payload` (base64 AES-256-GCM ciphertext with 12-byte random nonce).
2. **Slot 0 Hardware Keychain Binding:** The same 32-byte random master key is stored in the macOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `kSecAccessControlBiometryCurrentSet | kSecAccessControlUserPresence`.
3. **Decrypted `EncryptedStore` (RAM Only):** Maps strongly-typed `SecretKey` strings to `SecretEntry` records containing `Value`, two-tier metadata (`Description` summary + multiline `Notes`), `Comment`, `Metadata` map, lifecycle timestamps (`Created`, `LastModified`, `LastAccessed`, `AccessCount`, `Expires`), `Version`, `History []SecretVersion`, and soft-delete `DeletedAt`.
4. **Snapshots, Portability & Workspace Metadata:** Every vault write creates a pre-save snapshot under `~/.config/sec-agent/snapshots/<profile>/snap-*.enc` + `.meta.json` (automatically pruned to 25 newest per profile via `DefaultMaxSnapshots`). Optional exports produce standard `.kdbx` KeePassXC databases or encrypted `sync` packages. Workspaces store non-secret profile/tier/target mappings in `.secrc` (Schema v1/v2), while backup destinations store non-secret `backup_status_<slug>.{json,md}` files.

```text
+-------------------------------------------------------------------------+
|       VIEW 5: INFORMATION & CRYPTOGRAPHIC DATA ARCHITECTURE             |
+-------------------------------------------------------------------------+
|                                                                         |
|  [macOS Keychain Slot 0]             [Offline 24-Word BIP39 Mnemonic]   |
|  BiometryCurrentSet (Touch ID)                 |                        |
|           |                                    v Argon2id (64MiB,t=3,p=4)
|           |                         [Slot 1: Wrapped Master Key]        |
|           +------------------+-----------------+                        |
|                              | 32-Byte Master Key (RAM Only)            |
|                              v                                          |
|  +-------------------------------------------------------------------+  |
|  | VaultEnvelope v2.0 (secrets_<profile>.enc, 0600, atomic fsync)    |  |
|  |  * Unencrypted: schema_version | summary | master_key_sha256      |  |
|  |  * Encrypted Payload (AES-256-GCM, 12B nonce):                    |  |
|  |      EncryptedStore -> SecretEntry { Value, Description, Notes,   |  |
|  |        Metadata, Timestamps, Expires, Version, History[],         |  |
|  |        DeletedAt }                                                |  |
|  +---------------+---------------------------+-----------------------+  |
|                  |                           |                          |
|                  v                           v                          |
|   [Snapshots (25/profile)]       [KeePassXC .kdbx / .secrc v2 / Logs]   |
|   snap-*.enc + .meta.json        audit.log | backup_status_<slug>.json  |
+-------------------------------------------------------------------------+
```

</details>

### Synchronized JSON Data Schemas (`v2.24.0`)

| Schema File | Artifact / Scope | Key Validated Fields |
| :--- | :--- | :--- |
| [vault_envelope.schema.json](../schemas/vault_envelope.schema.json) | `secrets[_<profile>].enc` | `schema_version` (`2.0`), unencrypted `summary`, `master_key_sha256`, `slot1` (`kdf`, `salt`, `wrapped_master_key`), `payload`. |
| [audit_log.schema.json](../schemas/audit_log.schema.json) | `~/.config/sec-agent/audit.log` | Timestamp, profile, caller PID/command, all 13 emitted `AuditEventAction` constants plus all 22 typed `IPCAction` wire commands, target key, outcome, and hijack/denial reasons. |
| [operations_log.schema.json](../schemas/operations_log.schema.json) | Operational lifecycle events | Structured JSON audit records for snapshot, restore, and vault maintenance workflows. |
| [snapshot_meta.schema.json](../schemas/snapshot_meta.schema.json) | `snapshots/<profile>/snap-*.meta.json` | Snapshot ID, `schema_version`, profile, `master_key_sha256`, secret count, creation reason, and retention metadata. |
| [secrc.schema.json](../schemas/secrc.schema.json) | Workspace `.secrc` / `.sec.json` | Schema v1 (flat `profile`, `prefix`, `ttl`, `ssh_targets`) and Schema v2 (`version: 2`, `default`, `environments` map with `tier`: `dev`/`dta`/`staging`/`prod`). |
| [backup_status.schema.json](../schemas/backup_status.schema.json) | Destination `backup_status_<slug>.json` | Non-secret `source`, `destination`, effective `rsync` parameters, `file_handling`, `last_success`, 5-run `recent_runs`, and `reconstruct_command`. |

---

## 7. Build Security, Privacy Isolation & Governance

`sec-agent` enforces automated, fail-closed security and privacy gates prior to any local packaging or public synchronization:

* **Fail-Closed Vulnerability & Static Analysis Gate (`make sec-check`):** Executes `scripts/privacy_audit.sh`, `go vet ./...`, fail-closed `govulncheck ./...` (blocking releases on any reachable vulnerability), and `gosec ./...`.
* **macOS Hardened Runtime Signing (`make codesign`):** Signs both the CLI binary and `SecAgent.app` bundle with `--options runtime` to enforce SIP debugger protection against unauthorized process memory inspection.
* **Hermetic Test Isolation (`make test`):** Both `internal/daemon` and `cmd/sec-agent` test suites isolate `SEC_CONFIG_DIR` to ephemeral temporary directories, ensuring tests never touch live `~/.config/sec-agent/` vaults or snapshots.
* **Dual-Layer Privacy Isolation (`make sync`):** Private developer notes, RFCs, and drafts live exclusively under `docs/internal/` and are pruned on sync. `scripts/privacy_audit.sh` fails closed if any personal home path, local `file` URI, private identifier, or internal document enters `publish/`.
* **Reproducible Architecture Builds (`make docs-build`):** Compiles all five ArchiMate 3.2 `.puml` sources to pure-vector SVGs via `plantuml` and renders this document to `docs/architecture/sec-agent-architecture.pdf` via `pandoc` + `weasyprint`.
