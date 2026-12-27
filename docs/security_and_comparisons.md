# Security Model, Tool Comparisons & SWOT Analysis (v2.24.0)

This document compares `sec-agent` (alias `sec`) against common local and cloud secrets management approaches on macOS and Linux, explains why web-server `.env` threat models fail on developer workstations, and provides detailed SWOT analyses and security FAQs.

> **Related Documentation**: [Architecture Overview](architecture/ARCHITECTURE.md) · [User Guide](user_guide.md) · [Roadmap](ROADMAP.md) · [Disaster Recovery & Backups](disaster_recovery_and_backups.md)

---

## 1. Authoritative Tool Comparison Matrix

| Capability | Plaintext `.env` / `direnv` | `env -u` / Shell `export` | macOS Keychain (`security`) | GPG & `pass` | KeePassXC CLI | SaaS CLIs (1Password / Doppler) | `sec-agent` (v2.24.0) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Offline / Zero-SaaS** | Yes (100% local) | Yes (100% local) | Yes (100% local) | Yes (100% local) | Yes (100% local) | No (cloud required) | **Yes (100% offline)** |
| **At-Rest Encryption** | None (plaintext) | None (shell history) | macOS Keychain | GPG files (plaintext paths) | AES-256 `.kdbx` | Cloud + local cache | **AES-256-GCM Dual-Slot (encrypted paths)** |
| **Hardware Biometric Policy** | None | None | `BiometryAny` / Terminal ACL | PIN cache (`gpg-agent`) | Master password | Biometric daemon | **`BiometryCurrentSet \| UserPresence`** |
| **Prompt Ergonomics** | 0 taps | 0 taps | Popup per query unless ACL whitelisted | 0 after PIN unlock | Password per call | 1 tap per session | **1 Touch ID tap per 8h session (+ `sec extend`)** |
| **IPC & Peer Auth** | File read | `environ` block | OS Keychain API | Unix socket (no PID check) | Stdin / CLI | Named pipe / socket | **`0600` Unix socket + `LOCAL_PEERCRED` PID check** |
| **Process-Table (`ps aux`) Privacy** | N/A | Leaks in `ps eww` / history | Args visible | Args visible | Args visible | Args visible | **Opaque CLI (`sec -` / `--cmd-fd`), hidden daemon args, RAM SSH/exec** |
| **Subagent Lease Isolation** | No | No | No | No | No | No | **Yes (`sec lease --ttl`, self-destructing)** |
| **Remote Hijack Protection** | No | No | No | No | No | No | **Yes (blocks `sshd` & `screensharingd`, wipes RAM)** |
| **Portability / No Lock-In** | Plaintext | Shell script | iCloud-bound | Git + GPG keys | Portable `.kdbx` | Vendor cloud | **24-word BIP39 Slot 1 + `.kdbx` + JSON/AWS/Doppler export** |
| **Local Workstation RCE Risk** | Critical | High | Medium (Terminal ACL bypass) | Medium (no caller/SSH checks) | Medium (script password hacks) | Medium | **Low (Enclave + Peer PID + Hardened Runtime + leases)** |

---

## 2. Threat Model Nuance: Production Web Server vs. Developer Workstation

A frequent objection to local secret managers cites web-framework advice (*"Your `.env` file is secure enough"*). That reasoning holds on a **hardened single-purpose production web server**, but breaks down completely on a **developer workstation**:

```mermaid
flowchart LR
  accTitle: Production Web Server vs Developer Workstation Threat Models
  accDescr: Contrasts a production web server where NGINX blocks external HTTP requests to /.env against a developer workstation where unprivileged third-party packages or scripts running under the developer UID can read .env directly from disk and inspect process environments.

  subgraph Prod["Production Web Server (HTTP Threat Model)"]
    Crawler["External HTTP Crawler\nGET /.env"] --> Nginx["NGINX / Apache\n(Serves /public only)"]
    Nginx -->|"403 / 404 Blocked"| EnvProd["/var/www/app/.env\n(chmod 600 www-data)"]
  end

  subgraph Dev["Developer Workstation (Local Unprivileged RCE Model)"]
    Pkg["Malicious npm / pip / cargo\nPost-Install Script (same UID)"] -->|"fs.readFileSync('.env')"| EnvDev["Plaintext .env on Disk"]
    Pkg -->|"ps -E / sysctl / /proc"| EnvMem["Parent Shell environ"]
    EnvDev --> Exfil["Outbound HTTPS Exfiltration\n(Zero Root Needed)"]
    EnvMem --> Exfil
  end

  classDef safe fill:#065f46,stroke:#34d399,color:#f8fafc,stroke-width:2px
  classDef warn fill:#7f1d1d,stroke:#f87171,color:#f8fafc,stroke-width:2px
  classDef neutral fill:#1e3a5f,stroke:#60a5fa,color:#f8fafc,stroke-width:2px
  classDef box fill:#0f172a,stroke:#64748b,color:#f8fafc,stroke-width:2px

  class Prod,Dev box
  class Crawler,Nginx neutral
  class EnvProd safe
  class Pkg,EnvDev,EnvMem,Exfil warn
```

<details>
<summary>Accessible Walkthrough & Plain-ASCII Threat Model Comparison</summary>

* **Production Web Server**: The `.env` file lives outside the public web root (`/var/www/app/.env` while NGINX serves `/var/www/app/public/`) with `chmod 600` owned by `www-data`. External HTTP scanners requesting `/.env` are blocked with `403`/`404`.
* **Developer Workstation**: The primary threat is **local code execution under the developer's own UID** (`npm install`, `pip install`, `cargo build`, IDE plugins, or compromised subagents). Any unprivileged script can call `fs.readFileSync('.env')`, read `~/.zsh_history`, or inspect exported parent shell variables via `sysctl(KERN_PROCARGS2)` / `ps -E` (macOS) or `/proc/<pid>/environ` (Linux) and exfiltrate credentials over HTTPS without root privileges.
* **Why `env -u` Is Not Enough**: Stripping a key with `env -u KEY cmd` protects only the child command—it does not encrypt `.env` on disk, does not remove the secret from the parent shell's `environ`, and requires manually tracking every secret name.

```text
[Production Web Server]
  HTTP GET /.env --> NGINX (serves /public only) --> 403/404 Blocked (/var/www/app/.env safe)

[Developer Workstation (same UID)]
  Malicious npm/pip/cargo script
    |-- fs.readFileSync('.env')         --> Exfiltrates via HTTPS (no root needed)
    +-- sysctl / ps -E / /proc/environ  --> Exfiltrates parent shell secrets
```

</details>

---

## 3. Detailed Option Profiles & SWOT Analyses

### 3.1. Plaintext `.env` & `direnv`

* **Strengths**: Zero installation friction; universal language support.
* **Weaknesses**: Plaintext persistence on disk; high accidental Git commit risk; zero audit logging or access controls.
* **Opportunities**: Acceptable only for disposable, non-sensitive local dummy values.
* **Threats**: Trivial exfiltration by any third-party dependency, IDE plugin, backup tool, or local script running under the user's UID.

### 3.2. Shell Environment Exports & `env -u <KEY>`

* **Strengths**: POSIX standard builtin; no plaintext file footprint on disk; `env -u` prevents selected child processes from inheriting stripped variables.
* **Weaknesses**: Parent shell `environ` remains populated with plaintext secrets; manual list maintenance (`env -u K1 -u K2 ...`) drifts as schemas grow; shell invocations leak into `~/.zsh_history`.
* **Opportunities**: Useful defense-in-depth inside short-lived container entrypoints.
* **Threats**: Pre-execution code in the parent process or sibling tools running under the same UID can inspect `environ` or shell history.

### 3.3. Native macOS Keychain CLI (`/usr/bin/security`)

* **Strengths**: Pre-installed on macOS; hardware-backed Apple Secure Enclave storage.
* **Weaknesses**: Triggers a modal Keychain popup on every query unless the calling application is whitelisted in the item ACL; no time-bound session cache or scoped leases.
* **Opportunities**: Suitable for infrequent manual lookups outside scripting pipelines.
* **Threats**: **Terminal ACL Hijacking** — once Terminal, iTerm2, or VS Code is granted Keychain ACL access, any script, dependency, or subagent executing inside that terminal can silently query Keychain items with zero Touch ID prompts.

### 3.4. GPG & `pass`

* **Strengths**: Open UNIX standard across Linux and macOS; time-bound RAM caching via `gpg-agent`; Git-friendly backup layout.
* **Weaknesses**: High GPG key management overhead; directory/filename paths remain plaintext in `~/.password-store/`.
* **Opportunities**: Strong option for heterogeneous Linux-only server administration.
* **Threats**: `gpg-agent` lacks caller binary/lineage verification and remote SSH/VNC origin checks—an active remote SSH session can query `pass` silently while the cache is warm.

### 3.5. KeePassXC CLI (`keepassxc-cli`)

* **Strengths**: Single portable offline AES-256 `.kdbx` file; rich metadata, notes, and attachments; YubiKey challenge-response support.
* **Weaknesses**: No native CLI session daemon; every scripted query requires supplying the master password.
* **Opportunities**: Ideal cold-storage archive format (which `sec-agent` supports natively via `sec backup export` / `sec restore`).
* **Threats**: Developers automating `keepassxc-cli` frequently hardcode or pipe the master database password from plaintext scripts, undermining database encryption.

### 3.6. SaaS CLIs (1Password `op` / Bitwarden `bw` / Doppler)

* **Strengths**: Polished cross-platform UX; team-wide cloud sync; native cloud CI/CD integrations.
* **Weaknesses**: Cloud and internet dependency; recurring per-seat SaaS subscription cost; vendor lock-in.
* **Opportunities**: Strong fit for distributed multi-OS teams requiring centralized SaaS RBAC.
* **Threats**: Third-party cloud supply-chain breach; local daemon sockets generally lack per-command subagent lease scoping and remote hijack detection.

### 3.7. Enclave Session Agent (`sec-agent` v2.24.0)

* **Strengths**:
  * **Hardware-Enforced Biometric Policy (`BiometryCurrentSet | UserPresence`)**: Secure Enclave invalidates Slot 0 automatically if any fingerprint is added or removed; Keychain downgrade pruning (`sec keychain prune`) removes historical binary `CDHash` ACLs after upgrades.
  * **Zero-Disk Secret Workflows**: Pure-Go `sec ssh` (no disk keys or `sshpass`), in-memory `sec exec`, ephemeral zero-filled `--temp-file`, real-time stdout/stderr redaction (including Base64 & URL-encoded forms), opaque CLI (`sec -` / `--cmd-fd`), and 3-mode zero-leak encrypted `sec backup`.
  * **Caller & Hijack Enforcement**: `0600` Unix socket with `LOCAL_PEERCRED` PID validation, active `sshd` and `screensharingd` blocking, Hardened Runtime code signing, 256 MB memory limit, and explicit RAM zeroing on lock/exit.
  * **AI Subagent Governance**: Time-bound, self-destructing `sec lease` tokens, `--allow-keys` least-privilege scoping, and `--confirm-prod` production mutation guardrails.
  * **Zero Lock-In**: Portable 24-word BIP39 Slot 1 recovery, 25-snapshot retention, KeePassXC `.kdbx` export/import, and JSON/ENV/AWS/Doppler exporters.
* **Weaknesses**:
  * Hardware biometric Slot 0 is optimized for macOS (`LocalAuthentication` + `Security.framework`).
  * Requires installing the `sec-agent` binary and running the lightweight background session daemon during unlocked windows.
* **Opportunities**:
  * Direct-to-RAM **Zero-ENV SDKs** (Go, Node.js, Python, Rust) and Post-Quantum hybrid slot readiness (see [ROADMAP.md](ROADMAP.md)).
* **Threats**:
  * On macOS systems with System Integrity Protection (SIP) intentionally disabled, an attacker with full kernel/root privileges could inspect live RAM while a session is unlocked (mitigated by Hardened Runtime signing, short TTLs, and `sec clear`).

---

## 4. Decision Guide

* Choose **Plaintext `.env`** only for throwaway local mock data containing zero real credentials.
* Choose **macOS Keychain CLI** only for infrequent manual lookups where scripting and terminal isolation are unnecessary.
* Choose **GPG & `pass`** for Linux-only workflows where terminal/SSH hijack detection is not required.
* Choose **SaaS CLIs (1Password / Doppler)** when centralized cross-OS cloud team sharing is mandatory and SaaS custody is approved.
* Choose **`sec-agent`** when you want **100% offline data sovereignty on macOS**, single-tap Touch ID ergonomics for high-volume scripting and AI coding agents, zero-disk SSH/script/backup execution, and vendor-neutral `.kdbx` + BIP39 disaster recovery.

---

## 5. Security & UX FAQ

### Q1: Why not just use `sec get` everywhere instead of `sec run`?
`sec run --redact -- <cmd>` scopes secrets strictly to the child process, masks accidental secret echoes (including Base64 and URL-encoded forms) from stdout/stderr, and leaves zero secrets in your interactive shell's `environ` or history. Reserve `sec get` for deliberate single-value inspection or explicit scripting.

### Q2: How does `sec-agent` protect against AI coding agent or subagent leaks?
1. Use `sec run --allow-keys K1,K2 --redact -- <cmd>` to restrict visibility strictly to needed keys.
2. Issue single-path, time-bound tokens with `sec lease <path> --ttl 15m` and revoke them via `sec lease revoke`.
3. Production profiles (`tier: "prod"`) block non-interactive mutations unless `--confirm-prod` is explicitly passed.
4. Recovery and enrollment commands (`sec profile new`, `sec enroll-recovery`, `sec session recover`) enforce an interactive TTY lock (exit code `78`) so agents can never touch 24-word mnemonics.

### Q3: What about `ENV` inspection risks even inside `sec run`?
Process environment variables remain inspectable by same-UID tracers or crash reporters inside the child process itself. Eliminating `ENV` delivery entirely is the goal of the upcoming **Zero-ENV Direct-to-Memory SDK** phase documented in [ROADMAP.md](ROADMAP.md).
