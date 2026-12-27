<p align="center">
  <img src="docs/assets/hero-banner.jpg" alt="sec-agent — Apple Silicon Secure Enclave & Biometric Vault Hero Banner" width="100%" />
</p>

<p align="center">
  <img src="assets/AppIcon.png" alt="sec-agent App Icon" width="72" height="72" />
</p>

<h1 align="center">sec-agent</h1>

<p align="center">
  <strong>Zero-Plaintext, Apple Silicon Secure Enclave Secrets Agent for macOS Engineers &amp; AI Coding Agents</strong>
</p>

<p align="center">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Release-v2.24.1-10b981.svg?style=flat-square" alt="Release v2.24.1" /></a>
  <a href="https://www.apple.com/macos/"><img src="https://img.shields.io/badge/Platform-macOS%20(Apple%20Silicon%20%2F%20Intel)-0ea5e9.svg?style=flat-square&logo=apple" alt="Platform macOS" /></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26-00ADD8.svg?style=flat-square&logo=go" alt="Go 1.26" /></a>
  <a href="https://developer.apple.com/documentation/security"><img src="https://img.shields.io/badge/Security-Secure%20Enclave%20%2B%20Touch%20ID-ef4444.svg?style=flat-square" alt="Security: Secure Enclave" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square" alt="License: GPL-3.0-or-later" /></a>
</p>

---

`sec-agent` (invoked via its `sec` CLI alias or `sec-agent`) is a fully local, offline-first secrets session daemon for macOS. Like `ssh-agent` or `gpg-agent`—but built for API keys, database credentials, SSH keys, and operational scripts—it eliminates plaintext `.env` files, disk tokens, and shell history leaks by anchoring encryption keys in the **Apple Silicon Secure Enclave** behind physical **Touch ID** presence and keeping decrypted vaults strictly in RAM.

> [!WARNING]
> **macOS Exclusive:** `sec-agent` relies natively on macOS `LocalAuthentication` (Touch ID / Apple Watch), `Security.framework` Secure Enclave Keychain ACLs (`kSecAccessControlBiometryCurrentSet`), and macOS Hardened Runtime memory protections. Windows and Linux are not supported.

**Jump to:** [Quickstart](#-30-second-quickstart) · [Secret Zero Solved](#-the-secret-zero-paradox-solved) · [Architecture (ArchiMate 3.2)](#-architecture-overview-archimate-32) · [Security Model](#-hardware-security--web-ui) · [Capabilities](#-core-capabilities-v2240) · [Documentation Hub](#-documentation-hub)

---

## ⚡ 30-Second Quickstart

### 1. Install (Homebrew Recommended)

```bash
brew tap iafilius/tap
brew install sec-agent
```

Or download the signed macOS ARM64 release archive from [GitHub Releases](https://github.com/iafilius/sec-agent/releases):

```bash
tar -xzf sec-agent_v2.24.1_darwin_arm64.tar.gz
sudo mv sec-agent /usr/local/bin/ && sudo ln -sf /usr/local/bin/sec-agent /usr/local/bin/sec
```

### 2. Unlock with Touch ID & Migrate `.env`

```bash
# Unlock your enclave session via Touch ID (creates Dual-Slot v2.0 vault on first run)
eval $(sec open)

# Migrate an existing plaintext .env into an isolated profile vault
sec profile new acme-dev --env dev
sec migrate-local .env --profile acme-dev

# Execute any tool with RAM-injected secrets & real-time output redaction
sec run --redact -- go test ./...

# Install the bundled AI Agent Skill (Antigravity, Copilot, Cursor, Claude, Windsurf)
sec-agent skill install --target antigravity
```

> [!TIP]
> Running a long build, test suite, or unattended automation job? Check remaining session TTL with `sec status` and extend in memory without re-prompting Touch ID using `sec extend --ttl 24h`.

---

## 💡 The "Secret Zero" Paradox Solved

Traditional CLI secret managers (Vault, Doppler, SOPS, 1Password CLI) require a plaintext API token, session file, or key file on disk to fetch secrets—shifting the breach from a database password to a bootstrap file. `sec-agent` stores **zero plaintext keys or session tokens on disk**.

```mermaid
flowchart LR
    accTitle: The Secret Zero Paradox: Traditional Secret Managers versus sec-agent Secure Enclave Model
    accDescr {
        Comparison diagram with two horizontal tracks.
        Track 1 (Traditional Tools like Vault, Doppler, SOPS, 1Password CLI): A Secret Vault relies on a Plaintext Token or Key File stored on disk, which can be stolen by a local script, infostealer malware, or remote SSH attacker.
        Track 2 (sec-agent Secure Enclave Model): An Encrypted Store is sealed by a master key inside the Apple Silicon Secure Enclave Hardware Chip, gated by the physical Touch ID Finger Sensor, keeping credentials hardware-locked with zero plaintext files on disk.
    }

    subgraph Traditional["❌ Traditional CLI Secret Tools (Vault, Doppler, SOPS, 1Password CLI)"]
        direction LR
        T1["🗄️ Secret Vault"] --> T2["📄 Plaintext Token / Key File on Disk"]
        T2 --> T3["🚨 STOLEN BY ATTACKER / LOCAL SCRIPT"]
    end

    subgraph SecAgent["✅ sec-agent (Apple Silicon Secure Enclave Model)"]
        direction LR
        S1["🔐 Encrypted Store (secrets.enc)"] --> S2["🔒 macOS Secure Enclave Chip"]
        S2 --> S3["👆 Touch ID Finger Sensor"]
        S3 --> S4["🛡️ HARDWARE LOCKED IN RAM"]
    end

    classDef danger fill:#4a151b,stroke:#f85149,stroke-width:2px,color:#ffdcd7
    classDef warn fill:#3b2300,stroke:#d29922,stroke-width:2px,color:#fef3c7
    classDef safe fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#d1fae5
    classDef enclave fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe

    class T1,T2 warn
    class T3 danger
    class S1,S2,S3 enclave
    class S4 safe
```

<details>
<summary>♿ <b>Accessible Text Walkthrough &amp; Terminal ASCII Diagram</b></summary>

1. **Traditional Tools:** Require a plaintext bootstrap token, session file, or private key file on disk—readable by local infostealers, scripts, or remote SSH intruders.
2. **`sec-agent` Enclave Model:** Zero key or token files touch the disk. The 32-byte AES-256-GCM master key is sealed inside the Apple Silicon Secure Enclave and requires physical Touch ID contact to unlock in daemon RAM.

```text
TRADITIONAL TOOLS (Vault, Doppler, SOPS, 1Password CLI)
[ Secret Vault ] --> [ Plaintext Token / Key File on Disk ] --> [X] STOLEN BY ATTACKER

SEC-AGENT (Apple Silicon Secure Enclave Model)
[ Encrypted Vault ] --> [ macOS Secure Enclave ] --> [ Touch ID Sensor ] --> [OK] RAM-LOCKED
```

</details>

---

## 🏛️ Architecture Overview (ArchiMate 3.2)

`sec-agent` is formally modeled using **ArchiMate 3.2** across five viewpoints (Motivation/Threat Model, Layered System, Application Cooperation/IPC/GUI, Zero-Leak Encrypted Backup Topology, and Cryptographic Data).

![ArchiMate 3.2 Layered System Architecture](docs/architecture/diagrams/svg/02_layered_system_architecture.svg)

<details>
<summary>♿ <b>Accessible Text Walkthrough &amp; Terminal ASCII Diagram — Layered Architecture</b></summary>

1. **Business Layer:** Human Developers, AI Coding Agents, CI/Local Automation, and the Local OS Session consume Biometric Session, Scoped Injection, Zero-Leak Remote/Backup, Hygiene Scanning, and Portable Migration services.
2. **Application Layer:** Single Hardened-Runtime Go binary (`sec-agent` / `sec`) comprising the CLI & Opaque Dispatcher (`--cmd-fd`), Per-Profile RAM-Only Enclave Daemon, Hardened Loopback HTTP/JSON Web GUI (`127.0.0.1:9876`), Dual-Slot v2.0 Vault & Crypto Engine, CGO Biometrics/Keychain Bridge, Native Pure-Go SSH & Memory-Piped Exec Engine, 3-Mode Zero-Leak Backup Engine, and Hybrid Workspace Scanner/GitHook.
3. **Technology & Physical Layer:** Apple Silicon Secure Enclave + Touch ID, macOS Keychain & `LocalAuthentication`, Unix Domain Sockets (`0600`) with `LOCAL_PEERPID`, `~/.config/sec-agent/` (`0700`) encrypted vaults & 25-snapshot retention, and Remote SSH/NAS or `/Volumes` external/SMB targets.

```text
+-------------------------------------------------------------------------+
|               SEC-AGENT ARCHIMATE 3.2 LAYERED OVERVIEW                  |
+-------------------------------------------------------------------------+
| BUSINESS    : [Developer] [AI Agent] [CI / GitHook / IDE] [macOS User]  |
|                   |           |               |                 |       |
| APPLICATION : [CLI / --cmd-fd] <--> [Enclave Daemon (RAM-only, 0600)]   |
|               [Hardened GUI]   <--> [Vault v2.0 + Biometrics/Keychain]  |
|               [Go SSH & Exec]  <--> [3-Mode Zero-Leak Backup & Scanner] |
|                   |                               |                     |
| TECHNOLOGY  : [Apple Secure Enclave / Touch ID]   [~/.config/sec-agent] |
|               [LOCAL_PEERPID + Anti-Hijack]       [Remote SSH /Volumes] |
+-------------------------------------------------------------------------+
```

</details>

> 📐 **Full Enterprise Architecture Pack:** Read [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) (all 5 ArchiMate SVGs & unified STRIDE threat model), download the print-ready [Executive A4 PDF](docs/architecture/sec-agent-architecture.pdf), or import the [ArchiMate 3.2 Open Exchange XML](docs/architecture/model/sec-agent-archimate-3.2.xml) directly into Archi.

---

## 🔒 Hardware Security & Web UI

### Biometric Hardware Trap & Dual-Slot v2.0 Recovery

Every v2.0 vault (`~/.config/sec-agent/secrets[_<profile>].enc`) wraps its 32-byte AES-256-GCM master key in two independent slots: **Slot 0** (`kSecAccessControlBiometryCurrentSet` in the Secure Enclave) for daily `< 0.1s` Touch ID unlocks, and **Slot 1** (24-word BIP39 mnemonic + Argon2id `64 MiB`) for offline recovery or Mac-to-Mac transfer.

```mermaid
flowchart TD
    accTitle: sec-agent Secure Enclave Biometric Hardware Trap and Dual-Slot Recovery Architecture
    accDescr {
        Flowchart illustrating how sec-agent defends against local account takeover when an attacker or rogue administrator resets the macOS login password and enrolls a new fingerprint.
        The Apple Silicon Secure Enclave detects the biometric database change via kSecAccessControlBiometryCurrentSet and immediately destroys the Slot 0 Master Key in hardware.
        When the attacker taps Touch ID, access is denied because the hardware key was erased.
        Access can only be restored by the legitimate owner entering the offline 24-word BIP39 paper seed phrase via Slot 1 Argon2id key derivation.
    }

    A["🚨 Rogue Admin / Local Attacker<br/>Resets macOS Login Password &amp; Enrolls New Fingerprint"] --> B["🔒 Apple Silicon Secure Enclave<br/>Detects Biometry Set Mutation (BiometryCurrentSet)"]
    B --> C["💥 HARDWARE TRAP TRIGGERED<br/>Slot 0 Master Key Permanently Destroyed in Silicon"]
    C --> D["👆 Attacker Taps Touch ID on Console"]
    D --> E["❌ ACCESS DENIED<br/>Hardware Key Erased — Vault Remains AES-256-GCM Ciphertext"]

    F["👤 Legitimate Owner<br/>Enters Offline 24-Word BIP39 Recovery Seed"] --> G["⚙️ Slot 1 Argon2id KDF (64 MiB, t=3, p=4)<br/>Unwraps 32-Byte Master Key"]
    G --> H["✅ VAULT RECOVERED<br/>Auto Re-Seals Fresh Slot 0 Key in Secure Enclave"]

    classDef threat fill:#4a151b,stroke:#f85149,stroke-width:2px,color:#ffdcd7
    classDef trap fill:#3b2300,stroke:#d29922,stroke-width:2px,color:#fef3c7
    classDef enclave fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe
    classDef safe fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#d1fae5

    class A,D,E threat
    class B,C trap
    class F,G enclave
    class H safe
```

<details>
<summary>♿ <b>Accessible Text Walkthrough &amp; Terminal ASCII Diagram — Hardware Trap &amp; Recovery</b></summary>

1. If a rogue admin or attacker resets the macOS login password and enrolls a new fingerprint, the Apple Silicon Secure Enclave immediately invalidates Slot 0 (`kSecAccessControlBiometryCurrentSet`).
2. Touch ID fails closed and the vault remains unreadable AES-256-GCM ciphertext.
3. The legitimate owner recovers access offline using the 24-word BIP39 seed via Slot 1 (Argon2id), which automatically re-seals Slot 0 to the current Touch ID enrollment.

```text
[Rogue Admin Enrolls Finger] --> [Secure Enclave: BiometryCurrentSet]
                                           |
                                           v
                              [Slot 0 Destroyed in Silicon] --> [X] ACCESS DENIED

[Owner: 24-Word BIP39 Seed] --> [Slot 1 Argon2id KDF] --------> [OK] VAULT RECOVERED
```

</details>

### Hardened Local Web UI (`sec-agent gui` & `SecAgent.app`)

Launch the visual vault inspector via `sec-agent gui` or double-click `SecAgent.app` (`make install-app`). It binds strictly to loopback (`127.0.0.1:9876`) over HTTP/JSON REST with single-use token exchange (`HttpOnly; SameSite=Strict` cookie), `Host`/`Origin`/`Sec-Fetch-Site` enforcement, single-tab `BroadcastChannel` + `X-Tab-ID` 6-second heartbeat lock, multi-profile database switching, logical record card views, and direct in-browser Touch ID unlock.

```mermaid
flowchart TD
    accTitle: sec-agent Hardened Local Web GUI Single-Tab Security Architecture
    accDescr {
        Flowchart showing the hardened localhost HTTP/JSON Web GUI architecture for sec-agent gui and SecAgent.app.
        The launcher opens a single authorized browser tab with a single-use launch token on 127.0.0.1:9876, which is exchanged for an HttpOnly SameSite=Strict session cookie and bound to an active tab ID via BroadcastChannel and 6-second heartbeats.
        Any duplicate tab or cross-origin request is rejected with HTTP 403 Forbidden.
        Unlock requests trigger native macOS Touch ID via the local Enclave Daemon over a 0600 Unix domain socket.
    }

    subgraph Browser["🌐 Local Browser (Single-Tab Enforced)"]
        Tab1["✅ Authorized Active Tab<br/>HttpOnly SameSite=Strict Cookie + X-Tab-ID Heartbeat (6s)"]
        Tab2["🚫 Duplicate Tab / Cross-Origin Page<br/>Blocked via BroadcastChannel &amp; Origin Middleware"]
    end

    subgraph Server["🖥️ sec-agent gui Loopback Server (127.0.0.1:9876 HTTP/JSON)"]
        Auth["🛡️ Host / Origin / Sec-Fetch-Site Gate<br/>Single-Use Launch Token &amp; Active Tab Lock"]
        API["📋 Multi-Profile Inspector &amp; Logical Record Cards<br/>/api/databases · /api/status · /api/unlock · /api/secrets"]
    end

    subgraph Daemon["🔒 Per-Profile Enclave Daemon (Unix Socket 0600)"]
        Touch["👆 Native macOS Touch ID &amp; RAM-Only Vault Cache"]
    end

    Tab1 -->|"HTTPS-grade SameSite Cookie + X-GUI-Token"| Auth
    Tab2 -.->|"HTTP 403 Forbidden"| Auth
    Auth --> API
    API -->|"LOCAL_PEERPID Verified IPC"| Touch

    classDef safe fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#d1fae5
    classDef danger fill:#4a151b,stroke:#f85149,stroke-width:2px,color:#ffdcd7
    classDef enclave fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe

    class Tab1,Touch safe
    class Tab2 danger
    class Auth,API enclave
```

<details>
<summary>♿ <b>Accessible Text Walkthrough &amp; Terminal ASCII Diagram — Hardened Web GUI</b></summary>

1. `sec-agent gui` / `SecAgent.app` starts a loopback-only HTTP/JSON server on `127.0.0.1:9876` and opens a single tab with a one-time launch token.
2. The server swaps the token for an `HttpOnly; SameSite=Strict` cookie and locks the session to one browser tab (`BroadcastChannel` + `X-Tab-ID` 6s heartbeat); duplicate tabs or cross-origin callers receive HTTP `403`.
3. Users switch across discovered profile databases, inspect grouped logical record cards (with unified masking), and trigger Touch ID unlock directly from the browser via the local `0600` Unix socket daemon.

```text
[Authorized Tab: Cookie + X-Tab-ID] ---> [127.0.0.1:9876 HTTP/JSON Gate] ---> [Enclave Daemon]
[Duplicate Tab / External Origin]   -X-> (HTTP 403 Forbidden)                 (Touch ID + RAM)
```

</details>

---

## ⚡ Core Capabilities (`v2.24.1`)

| Capability | Highlights | Primary Commands |
| :--- | :--- | :--- |
| 🔒 **Hardware Enclave & Dual-Slot v2.0** | `BiometryCurrentSet` hardware trap + 24-word BIP39 / Argon2id offline recovery + 25-snapshot auto-retention (`~/.config/sec-agent/snapshots/`). | `sec open`, `sec session recover`, `sec snapshot list / prune` |
| 🛡️ **Active Hijack & Process Hygiene** | Blocks remote SSH (`sshd`, `SSH_CLIENT`) & VNC/screensharing by wiping RAM; opaque CLI (`sec -`, `--cmd-fd <n>`) prevents `ps aux` argument leaks. | `sec -`, `sec --cmd-fd 3`, `sec extend --ttl 24h` |
| 📁 **Multi-Environment Workspaces** | `.secrc` Schema v2 (`dev`, `dta`, `staging`, `prod`), zero-disk context switching, and fail-closed `--confirm-prod` mutation guard. | `sec use staging`, `sec env ls`, `sec profile new` |
| 🚀 **Zero-Plaintext Execution & Streaming** | RAM env injection with hex-safe log redaction, stdin secret streaming, cross-profile `{{@env:key}}` templates, and memory-piped vault scripts. | `sec run --redact`, `sec pipe`, `sec stream`, `sec exec` |
| 🌐 **Pure-Go Native SSH Automation** | In-memory `golang.org/x/crypto/ssh` client (zero key files on disk), vault-pinned host keys (TOFU), shared key pointers, `known_hosts` sanitizer. | `sec ssh`, `sec ssh import-key --shred`, `sec ssh sanitize` |
| 💾 **3-Mode Zero-Leak Encrypted Backups** | Encrypted `backup/<job>` manifests for `ssh` push, mount-guarded `local`, and read-only `ssh-pull`, with SMB hardening, stall watchdog & `backup_status_<slug>.{json,md}` reconstruction files. | `sec backup init / run / batch / show`, `sec backup export` |
| 🔍 **Hybrid Scanner & Git Privacy Guard** | Multi-engine plaintext detector (built-in regex + Shannon entropy + exact vault match + optional `gitleaks`/`trufflehog`) & pre-commit blocker. | `sec scan [path]`, `sec githook install`, `sec check` |
| 🤖 **AI Coding Agent Native Integration** | Embedded `SKILL.md` SSOT (`//go:embed`), Turn-1 anti-stall TTL protocol, structured exit codes (`0`–`6`, `78`), and ephemeral self-destructing leases. | `sec-agent skill install / update`, `sec lease` |
| 🖥️ **Hardened Web UI & Desktop App** | Loopback HTTP/JSON inspector (`127.0.0.1:9876`) with single-tab lock, multi-profile switcher, logical record cards, and Touch ID unlock. | `sec-agent gui`, `SecAgent.app` |

> [!NOTE]
> **Minimal Subprocess Footprint Disclosure:** For zero-leak encrypted `sec backup` runs, all hostnames, usernames, remote paths, volume names, folder names, and credentials are kept out of `ps aux` via `cmd.Env`, `/dev/fd/3`, and `0700` symlink staging. Only generic `rsync` protocol flags (such as `-rtvP`, `--modify-window`, `--exclude-from=/dev/fd/3`, and `rsync --server ... . t`) remain visible on child command lines as required by `rsync`. See [ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md#5-technology--zero-leak-encrypted-backup-topology-archimate-viewpoint-4) for details.

---

## ⚖️ How `sec-agent` Compares

| Security & DX Dimension | Plain `.env` | SaaS CLIs (Vault / Doppler) | `pass` / GPG | KeePassXC CLI | **`sec-agent`** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Zero plaintext key/token on disk** | ❌ | ❌ (disk token) | ⚠️ (key files) | ⚠️ (manual pass) | **✅ Secure Enclave** |
| **Blocks rogue admin fingerprint tamper** | ❌ | ❌ | ❌ | ❌ | **✅ `BiometryCurrentSet`** |
| **Auto-locks on remote SSH / VNC hijack** | ❌ | ❌ | ❌ | ❌ | **✅ Active Guard** |
| **100% Offline-first (zero cloud lock-in)** | ✅ | ❌ | ✅ | ✅ | **✅ + `.kdbx` Export** |
| **AI agent safe (redaction, leases, Skill)** | ❌ | ⚠️ | ❌ | ❌ | **✅ Native (`SKILL.md`)** |
| **Zero-leak SSH & 3-mode encrypted backups** | ❌ | ❌ | ❌ | ❌ | **✅ Built-in** |

For the full 7-tool breakdown, workstation RCE vs. web-server threat analysis, SWOT, and security FAQ, see [Security & Comparisons](docs/security_and_comparisons.md).

---

## 📚 Documentation Hub

Every guide, formal architecture model, and JSON schema is kept synchronized with `v2.24.1`:

### Architecture & Formal Models (ArchiMate 3.2)

| Artifact | Description |
| :--- | :--- |
| 🏛️ [**Enterprise Architecture & Security Design**](docs/architecture/ARCHITECTURE.md) | Complete `v2.24.1` system design, unified threat model, IPC/GUI/backup/crypto protocols, and all 5 ArchiMate 3.2 SVG viewpoints. |
| 📄 [**Executive Architecture PDF (A4)**](docs/architecture/sec-agent-architecture.pdf) | Print-ready executive architecture document with embedded pure-vector ArchiMate 3.2 diagrams. |
| 🧩 [**ArchiMate 3.2 Open Exchange XML**](docs/architecture/model/sec-agent-archimate-3.2.xml) | Standards-compliant Open Group Exchange XML (all elements, relationships, and 5 graphical views for direct import into Archi). |
| 📐 [**ArchiMate PlantUML Sources & SVGs**](docs/architecture/diagrams/src/) | Editable `.puml` sources (`01`–`05`) and compiled pure-vector SVGs in [docs/architecture/diagrams/svg/](docs/architecture/diagrams/svg/). |

### User, Operations & Recovery Guides

| Guide | Audience & Scope |
| :--- | :--- |
| 📘 [**User Guide (`v2.24.1`)**](docs/user_guide.md) | End-to-end handbook: onboarding, profiles, `.secrc` v2, CRUD, `sec run`/`exec`/`ssh`/`backup`, `sec scan`, `sec gui`, leases, and snapshots. |
| ⚙️ [**Operations & Parameter Manual**](docs/operations_and_parameter_guide.md) | Complete CLI command & flag matrix, environment variable catalog, exit-code contract, and numbered operator runbooks. |
| 🛟 [**Disaster Recovery & Backups**](docs/disaster_recovery_and_backups.md) | BIP39 Slot 1 recovery, 25-snapshot retention/pruning, KeePassXC `.kdbx` roundtrip, and 3-mode zero-leak encrypted backup + `backup_status` reconstruction. |
| 🔁 [**Vault Transfer Guide**](docs/vault_transfer_guide.md) | Step-by-step encrypted vault migration between macOS devices via Slot 1 recovery and automatic Touch ID re-enrollment. |
| 🗂️ [**Workspace & Migration Guide**](docs/workspace_and_migration_guide.md) | Canonical `<domain>/<subsystem>/<attribute>` taxonomy, `.secrc` v2 workspaces, pure-Go `sec ssh` migration, and lock-in-free export/import. |
| ⚖️ [**Security & Comparisons**](docs/security_and_comparisons.md) | Deep comparison against 7 secret management approaches, workstation RCE threat analysis, SWOT, and security FAQ. |
| 🗺️ [**Product Roadmap**](docs/ROADMAP.md) | Shipped `v2.x` milestones and upcoming phases including Zero-ENV Direct-to-RAM SDKs (Go, Node, Python, Rust) and PQC readiness. |
| 🤖 [**AI Agent Skill (`SKILL.md` SSOT)**](cmd/sec-agent/SKILL.md) | Canonical embedded operational manual installed via `sec-agent skill install / update`. |
| 📋 [**Changelog**](CHANGELOG.md) | Full release history through `v2.24.1`. |

### JSON Data Schemas (`docs/schemas/`)

* [vault_envelope.schema.json](docs/schemas/vault_envelope.schema.json) — v2.0 Dual-Slot `VaultEnvelope` (with unencrypted `summary` & `slot1`)
* [audit_log.schema.json](docs/schemas/audit_log.schema.json) — Security `audit.log` flight records (all 22 `IPCAction`s)
* [operations_log.schema.json](docs/schemas/operations_log.schema.json) — Vault operations flight log schema
* [snapshot_meta.schema.json](docs/schemas/snapshot_meta.schema.json) — Point-in-time snapshot `.meta.json` schema
* [secrc.schema.json](docs/schemas/secrc.schema.json) — Workspace `.secrc` configuration (Schema v1 & v2)
* [backup_status.schema.json](docs/schemas/backup_status.schema.json) — Destination `backup_status_<slug>.json` reconstruction schema

---

## 🛠️ Building from Source & License

```bash
make build codesign   # Build & sign with macOS Hardened Runtime
make install-app      # Build & install SecAgent.app into /Applications
make test             # Run hermetic Go unit & integration tests
make sec-check        # Run privacy audit, go vet, fail-closed govulncheck & gosec
make docs-build       # Recompile ArchiMate 3.2 SVGs & Executive A4 PDF
```

Licensed under the **GNU General Public License v3.0 (`GPL-3.0-or-later`)** — see [LICENSE](LICENSE).
