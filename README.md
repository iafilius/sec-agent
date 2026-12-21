# sec-agent: Enclave-Bound Session Agent for Developer Secrets

[![Platform: macOS Only](https://img.shields.io/badge/Platform-macOS%20Only-blue.svg?style=flat-square&logo=apple)](https://www.apple.com/macos/)
[![Security: Hardware Enclave](https://img.shields.io/badge/Security-Secure%20Enclave-red.svg?style=flat-square)](https://developer.apple.com/documentation/security)
[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square)](LICENSE)

**Zero-Plaintext, Hardware-Sealed Secrets Management for macOS Engineers & AI Coding Agents.**

`sec-agent` is a fully local, offline-first credentials manager designed to protect developer secrets (API keys, database credentials, cloud tokens, and certificates) from session takeover vectors (hijacked terminal sessions, remote SSH shell attackers, or administrative screen monitoring).

It functions similarly to `ssh-agent` or `gpg-agent`, but is engineered specifically for secure secret, variable, and key-value retrieval—completely eliminating the need for plaintext passwords, `.env` files, or stored credentials on disk, across local development environments and multi-tier cloud pipelines.

> [!WARNING]
> **macOS Exclusivity**: This tool utilizes macOS-specific APIs, including LocalAuthentication (Touch ID/Apple Watch hardware prompts), Keychain Services (Secure Enclave master key storage), and macOS Hardened Runtime memory protections. It is not compatible with Windows or Linux.

---

### ⚡ Core Capabilities at a Glance

| Capability | Description | Command / Feature |
| :--- | :--- | :--- |
| 🔒 **Hardware-Anchored Silicon Storage** | Master keys generated and sealed inside the Apple Silicon Secure Enclave. Zero plaintext keys on disk. | `kSecAccessControlBiometryCurrentSet` |
| 👆 **Touch ID Physical Presence Gate** | Physical sensor contact required. Unlocks in < 0.1s without typing master passwords. Blocks remote scripts. | `eval $(sec open)` |
| 🛡️ **Active Session Hijack Interceptor** | Process tree & environment scanner detects remote SSH (`sshd`, `SSH_CLIENT`) and VNC/screensharing, self-locking instantly. | Active daemon defense |
| 📁 **Multi-Tier Environment Contexts** | Switch between `dev`, `dta`, `staging`, `prod` in memory with zero disk writes. | `sec use staging` / `sec env ls` |
| 🚀 **Zero-Plaintext Process Injection** | Inject secrets into child processes with dynamic streaming log redaction (`[REDACTED_BY_SEC]`). | `sec run --redact -- <cmd>` |
| 🌊 **Subprocess Stdin Streaming** | Feed secrets into child process stdin or stdout stream pipes directly in memory with zero temp files. | `sec run --stdin-key` / `sec pipe` |
| 🔑 **Two-Tier Secret Metadata** | Separate concise summaries from multiline notes, inspectable via CLI or JSON, with interactive `$EDITOR` editing. | `sec describe` / `sec edit-notes` |
| 📄 **Cross-Profile Template Streaming** | Interpolate mustache `{{key}}` and cross-profile `{{@env:key}}` templates from files or stdin in memory. | `sec stream <file>` |
| 🛡️ **Git Pre-Commit Privacy Guard** | Staged file scanner combining Shannon entropy analysis and active vault exact-match leak detection. | `sec githook install / check` |
| 🔍 **Hybrid Workspace Security Scanner** | Multi-engine plaintext scanner (`sec-native` + Homebrew `gitleaks`/`trufflehog`) with a 3-Tier Integration Action List. | `sec scan [path] [--json]` |
| 🕵️ **Zero-Trace Script Runner & Backups** | Execute vault-stored scripts over stdin pipes and run stealth multi-folder `rsync` backups with zero `ps aux` or history leaks. | `sec exec` / `sec backup run` |
| 🤖 **Autonomous AI Coding Partner** | Turn-1 biometric protocol, dual-audience diagnostics, and bundled Agent Skill for Antigravity & IDEs. | `sec skill install / update` |
| 🖥️ **Hardened Web UI & Desktop App** | Local Web UI (`127.0.0.1:9876`) with single-tab `BroadcastChannel` binding and direct in-browser Touch ID. | `sec gui` / `SecAgent.app` |

---

## ⚠️ The Problem: Plaintext Dotenv Proliferation

In modern software development, hardcoding credentials in local `.env` files is incredibly common. What starts as a "temporary PoC or pre-prod password" often:
1.  **Accumulates over the years** across multiple project folders.
2.  **Leaks into shell history** log files (`.zsh_history`, `.bash_history`).
3.  **Gets committed accidentally** to public or private Git repositories.
4.  **Remains completely unencrypted**, leaving credentials accessible to any local process or remote SSH connection active on your machine.

---

### 💡 The "Secret Zero" Paradox Solved

Most secret management tools (Vault, Doppler, SOPS, 1Password CLI) suffer from the **"Secret Zero" Paradox**: to pull your encrypted secrets, they require a plaintext **API token**, **private key file**, or **bootstrap certificate** stored on your disk. They simply shift the vulnerability from a database password to a key file.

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
<summary>♿ <b>Accessible Text Walkthrough & Terminal ASCII Diagram (Screen Readers / Plain-Text View)</b></summary>

**Screen-Reader Linear Summary:**
1. **Traditional Tools Vulnerability**: Tools like Vault, Doppler, SOPS, and 1Password CLI require a bootstrap token, session file, or private key file on disk to authenticate. Any local malware or remote SSH attacker can read that plaintext file directly from the filesystem.
2. **`sec-agent` Enclave Solution**: `sec-agent` stores zero plaintext key files on disk. The master key is sealed inside the Apple Silicon Secure Enclave chip and requires physical finger contact on the Touch ID sensor to unlock secrets in memory.

```text
TRADITIONAL TOOLS (Vault, Doppler, SOPS, 1Password CLI)
[ Secret Vault ] ──▶ [ Plaintext Token / Key File on Disk ] ──▶ ❌ STOLEN BY ATTACKER / LOCAL SCRIPT

SEC-AGENT (Secure Enclave Model)
[ Encrypted Store ] ──▶ [ macOS Secure Enclave Hardware Chip ] ──▶ [ Touch ID Finger Sensor ] ──▶ ✅ HARDWARE LOCKED
```
</details>

* **No Plaintext Keys on Disk**: Zero secret key files, API tokens, or certificates sit anywhere on your filesystem.
* **Hardware-Anchored Silicon Storage**: Master keys are generated and sealed inside the **macOS Secure Enclave**. The master key never touches the disk.
* **Biometric Physical Presence Gate**: Decrypting secrets requires physical Touch ID sensor contact on the laptop console. Software scripts and remote attackers cannot fake physical presence.
* **Zero-Friction PoC/Dev Adoption**: Drop it into any local development project or PoC in 30 seconds with `sec-agent migrate-local .env`—requiring **zero cloud setup, zero API tokens, and zero codebase modifications.**

---

## 🔒 Security Architecture

`sec-agent` is built on a **secure-by-design** model to prevent credential leakage:

```mermaid
flowchart TD
    accTitle: sec-agent Secure Enclave Biometric Hardware Trap and Dual-Slot Recovery Architecture
    accDescr {
        Flowchart illustrating how sec-agent defends against local account takeover when an attacker or rogue administrator resets the macOS login password and enrolls a new fingerprint.
        The Apple Silicon Secure Enclave detects the biometric database change via kSecAccessControlBiometryCurrentSet and immediately destroys the Slot 0 Master Key in hardware.
        When the attacker taps Touch ID, access is denied because the hardware key was erased.
        Access can only be restored by the legitimate owner entering the offline 24-word BIP39 paper seed phrase via Slot 1 Argon2id key derivation.
    }

    subgraph Threat["⚠️ Threat Vector: Local Account / Admin Takeover"]
        A["🕵️ Attacker / Rogue Sysadmin<br/>Resets macOS Password & Enrolls New Fingerprint"]
    end

    subgraph HardwareTrap["🔒 Apple Silicon Secure Enclave Biometric Hardware Trap"]
        B["🛡️ kSecAccessControlBiometryCurrentSet Triggered"]
        C["🔥 Slot 0 Master Key Destroyed<br/>(Hardware Key Permanently Erased)"]
        D["👆 Touch ID Tap by Attacker"]
        E["❌ ACCESS DENIED<br/>(errSecItemNotFound — Vault Remains Sealed)"]
    end

    subgraph OfflineRecovery["🌱 Slot 1: Legitimate Owner Offline Seed Recovery"]
        F["📜 Recovery Only via Offline Seed<br/>(User Enters 24-Word Paper BIP39 Mnemonic)"]
        G["🔑 Argon2id KDF Unwraps Slot 1<br/>(m=64MB, t=3, p=4)"]
        H["✅ ACCESS RESTORED FOR OWNER<br/>(Re-Sealed to Owner's Touch ID)"]
    end

    A --> B
    B -->|"Enclave Auto-Purge"| C
    B -->|"Attacker Tries Sensor"| D
    C --> E
    D --> E
    E -.->|"Cannot Bypass Without Paper Seed"| F
    F --> G --> H

    classDef threatNode fill:#4a151b,stroke:#f85149,stroke-width:2px,color:#ffdcd7
    classDef trapNode fill:#1e293b,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    classDef denyNode fill:#581c1c,stroke:#ef4444,stroke-width:2px,color:#fecaca
    classDef recoverNode fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#d1fae5

    class A threatNode
    class B,C,D trapNode
    class E denyNode
    class F,G,H recoverNode
```

<details>
<summary>♿ <b>Accessible Text Walkthrough & Terminal ASCII Diagram (Screen Readers / Plain-Text View)</b></summary>

**Screen-Reader Linear Summary:**
1. **Threat Event**: An attacker or system administrator resets the macOS account password and enrolls a new fingerprint in System Settings.
2. **Enclave Hardware Trap (`kSecAccessControlBiometryCurrentSet`)**: The Secure Enclave hardware detects that the biometric fingerprint set was modified and permanently destroys the `Slot 0` master key.
3. **Access Denied**: When the attacker taps the Touch ID sensor, hardware decryption fails with `errSecItemNotFound`, blocking access.
4. **Offline Seed Recovery (`Slot 1`)**: Only the legitimate owner holding the physical 24-word BIP39 paper seed phrase can run `sec session recover` (using Argon2id KDF) to unwrap `Slot 1` and restore access.

```text
                                [ ATTACKER / SYSADMIN ]
                                           │
                        Resets macOS Password & Enrolls Fingerprint
                                           │
                                           ▼
                    [ SECURE ENCLAVE BIOMETRIC HARDWARE TRAP ]
                                           │
                      kSecAccessControlBiometryCurrentSet Triggered
                                           │
                         ┌─────────────────┴─────────────────┐
                         ▼                                   ▼
          [ Slot 0 Master Key Destroyed ]       [ Touch ID Tap by Attacker ]
                         │                                   │
                         ▼                                   ▼
             [ Hardware Key Erased ]                [ ACCESS DENIED ]
                         │                                   │
                         └─────────────────┬─────────────────┘
                                           │
                                           ▼
                          [ RECOVERY ONLY VIA OFFLINE SEED ]
                                           │
                       User enters 24-word paper BIP39 seed
                                           │
                                           ▼
                          [ ACCESS RESTORED FOR OWNER ]
```
</details>

* **v2.0 Dual-Slot Vault Envelope**: `sec-agent` utilizes a LUKS-style dual key-slot envelope (`VaultEnvelope`):
  * **Slot 0 (Daily Biometric Slot)**: Master key protected in macOS Keychain under `kSecAccessControlBiometryCurrentSet`. Unlocks instantly with a Touch ID tap (zero passwords typed).
  * **Slot 1 (Offline Recovery Slot)**: Master key encrypted with AES-256-GCM using an Argon2id key derived from an offline 24-word BIP39 seed phrase (CPU/memory-hard KDF: $m=64\text{MB}, t=3, p=4$).
* **Corporate Admin & Fingerprint Tamper Defense**: In enterprise environments where a system administrator (or root attacker) resets the macOS account password and enrolls a new fingerprint in System Settings:
  * The Secure Enclave hardware detects the biometric enrollment database modification.
  * The Secure Enclave **instantly and permanently purges `Slot 0`** from hardware storage.
  * When the attacker taps the sensor with their new fingerprint, the key no longer exists in hardware (`errSecItemNotFound`).
  * Commands like `sec migrate-v2 --force` fail and skip locked vaults because the attacker cannot decrypt the active vault payload without the original key or the physical 24-word paper seed.
* **Touch ID Physical Presence Gate**: Decrypting daily session keys requires hardware-backed physical user validation (Touch ID contact or Apple Watch click), instantly blocking remote attackers and headless background scripts.
* **Cryptographic Session Isolation**: Initializing `sec open` generates a temporary random session token in the active shell context (`SEC_SESSION_TOKEN`). The background socket daemon enforces this token on all queries, preventing separate terminal processes or browser processes from querying your secrets.
* **Multi-Layer Session Hijacking Intercepts**: On every query request, the daemon walks the caller's process tree to block `sshd` shell parents. In addition, it inspects the client process's active environment variables using BSD `ps e -ww -p <PID>` to detect remote shell variables (`SSH_CLIENT`, `SSH_TTY`, `SSH_CONNECTION`). It also checks for active VNC graphical sharing (`AppleVNCServer`) and native sharing (`screensharingd`). If detected, the daemon locks itself and wipes all memory cache keys instantly, and records the triggering signal to the audit log.
* **Disaster-Proof Write Transactions**: All filesystem mutations (database saves, dotenv migrations, KeePassXC exports) utilize atomic sibling renames. The payload is written to a temporary file, flushed to storage blocks via `fsync()`, and atomically replaced. Profile-isolated backups of the last 10 database snapshots are rotated automatically under `~/.config/sec-agent/backups/<profile>/`.
* **SMP & Parallel Concurrency Resilient**: Built with goroutine-per-connection Unix sockets and `sync.Mutex` in-memory guards. Fully resistant to race conditions under high-throughput parallel execution (e.g. `make -j8`, concurrent `terraform plan`, or multi-agent AI swarm workloads).
* **Hardened Runtime Isolation**: The daemon executes under macOS Hardened Runtime protections with no debugging entitlements. System Integrity Protection (SIP) blocks standard user-space debuggers and memory readers (including root UID 0) from inspecting its memory.
* **Input Boundary Hardening & Attack Vector Defense**: All user parameters, profile identifiers, and environment inputs are strictly validated at boundary entrypoints:
  * **Path Traversal Shield**: `ProfileName.Validate()` strictly enforces string invariants across `GetStorePath`, `GetSocketPath`, and `GetPIDFilePath`, explicitly rejecting directory traversal sequences (`..`), path separators (`/`, `\`), and control characters. Vault payloads cannot be written outside `~/.config/sec-agent/`.
  * **Subshell Environment Variable Sanitization**: Subshell execution (`sec run`) validates all secret key paths using `config.EnvVarKey.Validate()`. Key paths containing control characters, null bytes (`\x00`), or `=` signs are automatically filtered out to prevent shell environment pollution or subshell process corruption.
  * **Automated Security Auditing**: Releases undergo automated static security AST analysis via `gosec` (`make sec-check`) and pre-release privacy audits (`scripts/privacy_audit.sh`) to guarantee zero secret leakage and 100% vulnerability resilience.
* **Post-Quantum Cryptography (PQC) & Decoupled Architecture**: Database payloads (`secrets.enc`) are encrypted at rest with AES-256-GCM (offering 128-bit post-quantum security against Grover's algorithm). Exposing the encrypted file to local MDM scanners or IT backups yields zero usable data. Furthermore, the backend crypto engine (`internal/crypto/`) is strictly decoupled from the CLI/IPC layer, ensuring future NIST PQC algorithm upgrades (e.g. ML-KEM/Kyber) require zero changes to CLI flags, shell wrappers, or AI Agent Skills.
* **Offline First**: No cloud synchronization, no third-party APIs, and zero SaaS dependency.

---

## ⚙️ Installation

### Option 1: Install via Homebrew (RECOMMENDED for macOS)
```bash
# Add Homebrew tap and install sec-agent
brew tap iafilius/tap
brew install sec-agent
```

### Option 2: Pre-built Signed Binary Release
Download the latest pre-compiled, macOS Hardened Runtime signed binary tarball from [GitHub Releases](https://github.com/iafilius/sec-agent/releases/latest):
```bash
# Extract and install binary to /usr/local/bin
tar -xzf sec-agent_v2.14.4_darwin_arm64.tar.gz
sudo mv sec-agent /usr/local/bin/
```

### Option 3: Build from Source
```bash
# Clone repository and compile with macOS Hardened Runtime signature
make build codesign

# Run security static analysis checks (vet, vulncheck, gosec)
make sec-check

# Run tests
make test
```

> [!NOTE]
> **Zero Name Collision**: The CLI binary executable is named **`sec-agent`** to avoid conflicts with Homebrew's existing Perl `sec` (Simple Event Correlator) package. If you do not have the Perl `sec` tool installed and prefer 3-letter typing, you can optionally add `alias sec=sec-agent` in your `~/.zshrc`.

---

## 🖥️ Hardened Web UI & Desktop Application (`SecAgent.app`)

`sec-agent` features a local, zero-friction **Hardened Web UI** served directly from the local loopback (`http://127.0.0.1:9876`). It can be launched via the CLI (`sec-agent gui`) or directly from macOS Finder as a standalone native application bundle (**`/Applications/SecAgent.app`**).

```mermaid
flowchart TD
    accTitle: Hardened Web Browser GUI Architecture and Single-Tab Session Binding
    accDescr {
        Architecture diagram showing how the sec-agent gui local HTTP server on 127.0.0.1:9876 protects the browser session.
        The Primary Browser Tab maintains an active BroadcastChannel and session heartbeat, receiving authenticated access.
        Any Secondary or External Tab attempting to hijack or paste the URL is blocked with a 403 Forbidden Tab Lock response.
        The local HTTP server uses ephemeral RAM-only session tokens and communicates directly with the macOS Secure Enclave and Keychain for in-process Touch ID biometric unlock.
    }

    subgraph Browser["🌐 Browser Window Isolation (BroadcastChannel & Heartbeat)"]
        Tab1["🟢 Primary Browser Tab<br/>(Active Session Heartbeat)"]
        Tab2["🔴 Secondary / External Tab<br/>(Hijack or Pasted URL)"]
    end

    subgraph Server["🖥️ `sec-agent gui` Loopback Server (127.0.0.1:9876)"]
        GUI["🛡️ Hardened Local HTTP Engine<br/>• Single-Tab Binding via BroadcastChannel & Heartbeat<br/>• Ephemeral RAM-Only Session Tokens (Zero Disk Storage)<br/>• Direct In-Process Touch ID Biometric Unlock<br/>• Pre-Launch Listener Auto-Cleanup (Zero Stale Port Conflicts)"]
    end

    subgraph Silicon["🔒 Hardware Security Boundary"]
        Enclave["🍏 macOS Secure Enclave + Keychain"]
    end

    Tab1 -->|"✅ Authenticated Session"| GUI
    Tab2 -.->|"❌ 403 Forbidden: Tab Lock Active"| GUI
    GUI -->|"LocalAuthentication Touch ID"| Enclave

    classDef activeTab fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#d1fae5
    classDef blockedTab fill:#4a151b,stroke:#f85149,stroke-width:2px,color:#ffdcd7
    classDef serverBox fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe
    classDef enclaveBox fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#e0e7ff

    class Tab1 activeTab
    class Tab2 blockedTab
    class GUI serverBox
    class Enclave enclaveBox
```

<details>
<summary>♿ <b>Accessible Text Walkthrough & Terminal ASCII Diagram (Screen Readers / Plain-Text View)</b></summary>

**Screen-Reader Linear Summary:**
1. **Primary Browser Tab**: Establishes an active `BroadcastChannel` and heartbeat lock with the local loopback server (`127.0.0.1:9876`).
2. **Secondary / Hijack Tab Blocked**: Any secondary browser tab or external window attempting to open the GUI URL while the primary tab is active immediately receives `403 Forbidden: Tab Lock Active`.
3. **Ephemeral RAM Server & Enclave**: The `sec-agent gui` server keeps session tokens strictly in RAM and invokes macOS `LocalAuthentication` Touch ID directly against the Apple Silicon Secure Enclave and Keychain.

```text
┌───────────────────────────────────────────────────────────────────────────────┐
│                     HARDENED WEB BROWSER GUI ARCHITECTURE                     │
├───────────────────────────────────────────────────────────────────────────────┤
│                                                                               │
│   ┌────────────────────────────┐         ┌────────────────────────────────┐   │
│   │ Primary Browser Tab        │         │ Secondary / External Tab       │   │
│   │ (Active Session Heartbeat) │         │ (Hijack or Pasted URL)         │   │
│   └──────────────┬─────────────┘         └───────────────┬────────────────┘   │
│                  │                                       │                    │
│           Authenticated                               403 Block               │
│                  │                                       │                    │
│                  ▼                                       ▼                    │
│   ┌───────────────────────────────────────────────────────────────────────┐   │
│   │ `sec-agent gui` HTTP Server (127.0.0.1:9876)                          │   │
│   │  - Single-Tab Binding via BroadcastChannel & Heartbeat                │   │
│   │  - Ephemeral RAM-Only Session Tokens (Zero Disk Storage)              │   │
│   │  - Direct In-Process Touch ID Biometric Unlock                        │   │
│   │  - Pre-Launch Listener Auto-Cleanup (Zero Stale Port Conflicts)       │   │
│   └──────────────────────────────────┬────────────────────────────────────┘   │
│                                      │                                        │
│                                      ▼                                        │
│                    ┌───────────────────────────────────┐                      │
│                    │ macOS Secure Enclave + Keychain   │                      │
│                    └───────────────────────────────────┘                      │
└───────────────────────────────────────────────────────────────────────────────┘
```
</details>

### 🛡️ Web UI Security Architecture

1. **Single-Tab Session Binding (`BroadcastChannel` & Heartbeat)**:
   The Web UI uses real-time browser `BroadcastChannel` signaling and active heartbeat monitoring. The server locks itself strictly to your primary active browser tab. Opening or pasting the Web UI URL into a secondary tab or external browser immediately returns **`403 Forbidden: Tab Lock Active`**, preventing cross-window token hijacking.
2. **In-Browser Biometric Touch ID Unlock**:
   Clicking **`🔓 Touch ID Unlock`** in the Web UI triggers macOS `LocalAuthentication` hardware prompts directly inside the browser session via `ensureUnlocked()`—eliminating the need to drop back to terminal CLI commands to authorize database access.
3. **Zero Plaintext Tokens on Disk**:
   Session tokens are stored exclusively in an in-memory map in RAM (`guiTokens[profile]`). No tokens, session cookies, or authorization credentials sit on your filesystem.
4. **Logical Record Cards View vs. Flat List Switcher**:
   Sub-attributes (such as `username`, `password`, `url`, `notes`) belonging to a shared path namespace (e.g. `router-ax3600-prod/xiamo_ax3600_darkstat/`) are automatically grouped into a single **Logical Record Card**. Users can toggle seamlessly between **📦 Grouped Records** mode (default) and **📄 Flat List** mode using the Web UI view mode switcher.
5. **Pre-Launch Stale Process Termination**:
   Launching `sec-agent gui` automatically sends a graceful pre-launch HTTP `/api/shutdown` call to clear any legacy background processes on port 9876, guaranteeing that you are always interacting with the latest compiled binary.

### Launching the Web UI:
```bash
# Option 1: Launch via CLI (Opens browser automatically)
sec-agent gui

# Option 2: Open native macOS App Bundle
open /Applications/SecAgent.app
```

---

## 🚀 Quickstart Guide

### 1. Authorize / Start Daemon
Initialize the background daemon and unlock the Secure Enclave session.
```bash
eval $(sec open)
# Prompt: Touch ID request to authorize keychain access
```

### 2. Guided Profile Provisioning & Zero-Biometric Summaries (`sec profile`)
Create a completely isolated profile vault in a single step with Touch ID (Slot 0), offline 24-word recovery seed (Slot 1), and an optional unencrypted profile summary:
```bash
# Interactively choose between generating a new recovery seed or linking an existing master seed
sec profile new router-ax3600-prod

# Provision a new profile with an unencrypted human-readable summary
sec profile new router-ax3600-prod --summary "OpenWrt home router gateway & Wi-Fi keys"

# Directly link an existing 24-word master recovery seed phrase (skips menu and throwaway seed generation)
sec profile new router-ax3600-prod --reuse-seed   # alias: --existing-seed

# Non-interactive / pre-supplied recovery seed
sec profile new router-ax3600-prod --seed "<24-word mnemonic>" [--secrc | --no-secrc]

# Inspect unencrypted profile metadata and summary without Touch ID biometrics
sec profile describe router-ax3600-prod [--json]

# Update or clear unencrypted profile summary offline without Touch ID
sec profile describe router-ax3600-prod --summary "Updated description"
sec profile describe router-ax3600-prod --clear-summary

# Inspect status of all discovered profile stores on disk in an aligned columnar table
sec profile ls
```

### 3. Store and Retrieve Secrets
```bash
# 1. Interactive Hidden Prompt (RECOMMENDED - No Shell History / ps aux leakage)
sec set app-secrets/db-pass
# Enter secret value: [hidden]
# Re-enter secret value: [hidden]

# 2. Pipe from Stdin (trailing newlines trimmed automatically)
echo "secret-value" | sec set app-secrets/db-pass --stdin

# 3. Pipe Multiline Secrets (e.g. PEM private keys, TLS certs) preserving exact bytes
cat id_ed25519 | sec set ssh/key --stdin --no-trim

# 4. Direct Positional Value with Two-Tier Metadata (Description & Multiline Notes)
sec set app-secrets/db-pass "my-super-secret-password" --desc "Primary DB master password" --notes "Rotated monthly by DBA team"

# 5. Formatted Metadata Inspection (Timestamps, Versioning, Access Stats & Notes)
sec describe app-secrets/db-pass
sec describe app-secrets/db-pass --json

# 6. Interactive Notes Editing with $EDITOR (Zero Secret Modification)
sec edit-notes app-secrets/db-pass

# 7. Update Secret Metadata Without Modifying Value or Prompting Biometrics (`sec relabel`)
sec relabel app-secrets/db-pass --desc "Primary DB master password" --notes "Rotated monthly by DBA team"

# 8. List Secrets with Description Column
sec ls
```

> [!TIP]
> **Shell History & Process List Security**: Passing secret values directly as CLI command-line positional arguments can be recorded in shell history (`.zsh_history`, `.bash_history`) or inspected by non-root OS processes via `ps aux`. For sensitive production keys, **always use the interactive prompt (`sec set <path>`) or piped stdin (`--stdin`)**.

### 4. Run Applications with Dynamic Stream Redaction (`sec run --redact`)
Instead of sourcing `.env` files, execute commands directly in a wrapped environment. Secrets are dynamically replaced with `[REDACTED_BY_SEC]` in stdout/stderr using sliding-window buffer streaming to prevent log leaks:
```bash
# Execute test process with secrets injected & buffer-boundary-aware redaction
sec run --redact -- go test -v ./...

# Feed secret directly into child process stdin (appends '\n' for password prompts like keepassxc-cli or gpg)
sec run --stdin-key kdbx/master_key -- keepassxc-cli merge -s target.kdbx incoming.kdbx

# In-memory stdin injection without trailing newline (pure raw bytes)
sec run --stdin-key token/raw --stdin-raw -- ./service_consumer

# Dedicated raw binary stdout stream for shell composition (0: ok, 2: not found, 3: locked)
sec pipe kdbx/master_key | keepassxc-cli ls target.kdbx

# Restrict injection strictly to specified keys (Principle of Least Privilege for AI subagents)
sec run --allow-keys VCO_URL,VCO_ENTERPRISE_ID --redact -- make test-unit

# Inspect injection plan without executing command or prompting Touch ID
sec run --dry-run -- make testacc
```

### 5. Native Pure Go SSH Client & Target Wizard (`sec ssh`)
Connect to remote nodes or execute remote commands with vault authentication without requiring external `sshpass`:
```bash
# Interactively configure remote target into vault and workspace .secrc
sec ssh init router --host 192.168.31.1 --user root

# Connect to named target from .secrc ("ssh_targets")
sec ssh router

# Execute remote non-interactive command under vault password authentication
sec ssh router -- uci show wireless
```

### 6. Automated Token Rotation & Expiring Inventory
Register rotation hooks to rotate tokens in seconds and inspect expiring keys:
```bash
# Register token with custom rotation hook command
sec set velocloud-provider-dev/vco_token "..." --expires 30d \
  --rotate-cmd "sec run --profile velocloud-provider-dev -- curl -s -X POST \$VCO_URL/portal/rest/login/enterpriseLogin -d '{\"username\":\"admin\",\"password\":\"\$VCO_PASSWORD\"}' | jq -r .token" \
  --rotate-ttl 30d

# Trigger one-command token rotation
sec rotate velocloud-provider-dev/vco_token

# Inspect expiring keys across vault profiles
sec ls --expiring 14d
```

### 7. Native Cross-Profile Secret Copy & Workspace Auto-Open
Safely copy credentials across vault profile stores in memory without shell process leaks, and unlock workspace profiles in a single Touch ID prompt:
```bash
# Copy a secret from default profile to router-ax3600-prod profile
sec copy wifi/passphrase router/wifi_passphrase --from-profile default --to-profile router-ax3600-prod

# Workspace .secrc Auto-Open: Automatically unlocks both 'default' and workspace target profile in 1 Touch ID tap
eval $(sec open)
```

### 8. Global Workstation Status, Entropy Linter & Hybrid Security Scanner (`sec scan`)
Single-pane-of-glass status dump, side-channel safe entropy audit, and multi-engine plaintext credential scanner (`sec-native` + Homebrew `gitleaks` / `trufflehog`) with a 3-Tier Integration Feasibility Advisor:
```bash
# Global status matrix across all vault profiles & background daemons
sec status --all

# Side-channel safe password entropy & weakness scan
sec check --scan-weak

# Scan a workspace, directory, or home folder (~) for plaintext credentials
sec scan .
sec scan ~

# Export a machine-readable Security Improvement Action List for automated processing
sec scan . --output .sec-audit-actions.json
sec scan . --json

# Deep scan with Git commit history, live verification, and automatic Homebrew tool installation
sec scan . --git-history --deep --verify-live --install-tools
```

### 9. Lock Session
Wipe decrypted credentials from system memory and lock the daemon:
```bash
sec lock
# Session locked. Memory cache cleared.
```

### 10. Multi-Environment Workspace Contexts (`sec use` & `sec env ls`)
Switch active environment context in memory without touching disk or affecting other terminals:
```bash
# List discovered workspace environments with active marker (*) and tier badges
sec env ls

# Switch active subshell context to an environment alias
eval $(sec use staging)

# Clear environment override back to workspace default
eval $(sec use --clear)

# One-off command override without altering shell context
sec -E prod run -- npm test
```

### 11. Production Blast-Radius Mutation Guardrails (`--confirm-prod`)
Mutating commands targeting `tier: "prod"` require interactive confirmation or `--confirm-prod`:
```bash
# In CI/CD or non-interactive automation:
sec set app/db_password "val" --confirm-prod
sec rm app/old_key --confirm-prod
```

### 12. Cross-Profile Template Streaming (`sec stream`)
Evaluate configuration templates in-memory with local and cross-profile vault secrets without leaving unencrypted temporary files on disk:
```bash
# 1. Stream from a template file (positional argument or -f / --file)
sec stream config.yaml.tmpl > config.yaml
sec stream -f deploy.env.tmpl | docker compose --env-file - up

# 2. Stream inline template strings
sec stream --template "export LOCAL='{{db/password}}' GLOBAL_CA='{{@global-shared:pki/ca}}'" | sh

# 3. Stream from stdin
cat app.conf.tmpl | sec stream
```

> [!TIP]
> **Executable Disambiguation**: `sec stream` is strictly for template interpolation. If you inadvertently pass an executable name as a positional argument (e.g. `sec stream python3 ...`), `sec-agent` inspects `$PATH` and provides an immediate remediation hint directing you to `sec run -- <cmd>` (for process execution with secrets) or `sec pipe <key>` (for raw secret streaming).


### 13. Git Pre-Commit Privacy Guard & `.secignore` (`sec githook`)
Prevent accidental secret leaks before code ever touches Git history. Combines Shannon entropy scanning with exact-match detection against active vault credentials:
```bash
# Install pre-commit hook into local repository (.git/hooks/pre-commit)
sec githook install

# Or install globally for all git repositories on your workstation
sec githook install --global

# Manually trigger a privacy scan on staged changes
sec githook check
```

#### Suppressing Expected Template Files via `.secignore`
Place a `.secignore` file in your project root to suppress harmless template files across any subdirectory (e.g. `*.tmpl` or `terraform/.secrets.tmpl`):
```ini
# Suppress templates with mustache placeholders across all subdirectories
*.tmpl
**/*.secret.template
```

### 14. Zero-Trace Command Execution (`sec exec`) & Opaque CLI Invocation (`sec -` / `sec --cmd-fd`)
Store sensitive shell commands or multi-line operational scripts inside the encrypted vault (`exec/<name>`) and execute them over an in-memory stdin pipe into `/bin/sh -s` with `NoTrace: true`—leaving zero traces in `.zsh_history`, temporary files on disk, `ps aux` wrapper arguments, or `~/.config/sec-agent/audit.log`:
```bash
# Save a command or script into exec/<name> inside the encrypted vault
echo 'rsync -a ~/Documents backup@host:/vol/docs' | sec exec save daily-sync --stdin

# List, inspect, or remove stored executable scripts
sec exec list
sec exec show daily-sync
sec exec rm daily-sync

# Execute a stored script in memory (optionally forwarding positional arguments)
sec exec daily-sync
sec exec daily-sync -- --dry-run --verbose
```

#### Opaque CLI Invocation (`sec -` and `sec --cmd-fd <n>`)
To hide subcommands, profile names, key paths, and flags from `ps aux` / kernel `execve` snapshots completely, pass the command vector over `stdin` (`sec -`) or an inherited file descriptor (`sec --cmd-fd <n>`, `n >= 3`) instead of command-line `argv`:
```bash
# 1. Read JSON string array (primary lossless format) via `exec sec - <<<'...'`:
#    Using `exec` replaces the outer shell process in-place so `zsh -c` / `sh -c` disappears from `pstree`/`ps aux` immediately!
exec sec - <<<'["--profile", "prod", "backup", "run", "home-nas"]'

# 2. POSIX shell-quoted line fallback (when trimmed input does not start with `[`)
exec sec - <<<'--profile work get "app/my secret key"'

# 3. Inherited file descriptor (--cmd-fd 3) keeps stdin (FD 0) free for TTYs or `set --stdin`
printf 'super-secret-value' | sec --cmd-fd 3 3<<<'["--profile","prod","set","api/token","--stdin"]'
```
* **Hidden Background Daemon `argv` & `env`**: Both initial daemon startup (`sec open`) and `--hot-reload` spawn the background daemon via `--cmd-fd` over an anonymous pipe and omit `SEC_PROFILE` from the daemon's environment—so `ps aux` and `ps eww` never reveal which profile or session is unlocked. `sec daemon list` and `sec doctor` continue to discover active daemons via private `0600` PID lockfiles and sockets.
* **Memory & Safety Caps**: Opaque payloads are capped at `64 KiB`, zeroed in memory immediately after parsing, and checked against recursive `-` / `--cmd-fd` nesting (exiting with code `2` on invalid input).
* **Residual-Trace Note (Shell Pipelines vs. `exec`)**: Avoid `printf '...' | sec -` for long-running commands inside `sh -c`/`zsh -c`, because the outer shell stays alive in `pstree` waiting for the pipeline to finish. Prefer `exec sec - <<<'[...]'` (which replaces the shell process in-place in `<1ms`) or direct `execve` subprocess pipes (`subprocess.Popen(["sec", "-"], stdin=PIPE)`).

### 15. Stealth Multi-Folder `rsync` Backups (`sec backup`)
Configure and run multi-folder `rsync` backups over `sec-agent`'s pure-Go SSH transport without exposing folder names, remote volume paths, usernames, IP addresses, or SSH keepalive options on the local host:
```bash
# Initialize a stealth backup job stored in backup/<name> inside the vault
# (optional --timeout, --server-alive-interval, and --server-alive-count-max are stored in the vault, never hardcoded in code)
sec backup init home-nas \
  --target backup@10.0.0.50 \
  --local-base ~ \
  --remote-base /Volumes/MediaArchive/Backups \
  --timeout 120 \
  --server-alive-interval 30 \
  --server-alive-count-max 4

# Or import a declarative multi-folder JSON manifest directly from a file or stdin (also via `sec backup batch`)
sec backup init home-nas --file batch.json
sec backup batch define home-nas --file batch.json

# Add one or more relative folders (supporting spaces, --sparse, custom --backup-dir / --log-file templates, and per-folder timeout/keepalive)
sec backup add-folder home-nas "Photos - 2026" --sparse

# Or back up your entire home directory (~/) into a custom remote folder name with per-folder timeout & SSH keepalive in the vault
sec backup add-folder home-nas "~/" \
  --dest "home-archive" \
  --timeout 180 \
  --server-alive-interval 30 \
  --server-alive-count-max 4

# View backup job configuration or list all backup jobs
sec backup show home-nas
sec backup jobs

# Run all folders in the backup job (default: privacy-preserving summary, no filenames/paths)
sec backup run home-nas
sec backup run home-nas "Photos - 2026" --max-attempts 5 --tofu
sec backup batch run home-nas

# Opt-in per-file verbose output (prints privacy warning) or hardened local log file (0700 dir / 0600 file)
sec backup run home-nas --verbose
sec backup run home-nas --log-file /tmp/sec-logs/run.log

# Local direct rsync backup to an external disk (no SSH required, same dated -History & log layout)
sec backup init dev-disk \
  --local \
  --local-base ~ \
  --dest-base /Volumes/ExternalBackup/DevBackups \
  --folder personal \
  --folder work
sec backup add-folder dev-disk work --exclude "archived-client/"
sec backup run dev-disk --suggest-excludes

# Remote-to-local SSH pull backup from a remote Linux/macOS host into a local volume (zero ps aux leakage)
sec backup init remote-box \
  --pull \
  --target remote-linux \
  --source-base ~ \
  --dest-base /Volumes/ExternalBackup/RemoteBox \
  --folder work
exec sec - <<<'["backup","run","remote-box","--suggest-excludes"]'
```
* **Local Direct `rsync` Transport (`--local` / `--dest-base`) & Exclusion Monitor (`--suggest-excludes`)**:
  * Supports vault-encrypted multi-folder backups to locally attached drives (`/Volumes/<Disk>/<Base>`) without `--target` or SSH keys, preserving SSH parity (`<Prefix>-History/<YYYY-MM-DD>` via `--backup --backup-dir`, destination `rsync_<slug>_<datetime>.log`, `/dev/fd/3` excludes, overlap guard, privacy-preserving output, and optional `--no-progress-timeout` watchdog).
  * **Fail-Closed `/Volumes` Mount Safety**: Before creating directories or spawning `rsync`, verifies `/Volumes/<MountName>` has a distinct `statfs` `Fsid` from `/Volumes`, aborting immediately if the external disk is unmounted so backups never write to a local stub folder on the boot SSD.
  * **Additive Per-Folder Excludes**: Folder-specific `--exclude` patterns merge with job-level excludes (keeping `.DS_Store`, `.Trash*`, and `._*`); re-running `sec backup add-folder <job> <folder> --exclude <pattern>` appends the new pattern without overwriting existing folder settings.
  * **Exclusion-Candidate Error Monitor**: Both local and SSH runs classify and count permission/TCC/open errors on `rsync` stderr without leaking paths in default mode; passing `--suggest-excludes` (or `--verbose`) prints deduplicated relative paths and ready-to-run `sec backup add-folder <job> <folder> --exclude "..."` commands.
  * **Automatic Network-Mount (`smbfs`/`nfs`) Hardening**: When a source folder resides on a macOS network mount (`smbfs`, `cifs`, `nfs`, `afpfs`, `webdav`), `sec-agent` automatically runs a bounded `5s` pre-flight read probe (failing fast on frozen shares before spawning `rsync`), merges Windows SMB junk excludes (`$RECYCLE.BIN`, `System Volume Information`, `Thumbs.db`) on `smbfs`/`cifs`, applies safe default timeouts (`--timeout=180` and `15m` no-progress watchdog when GNU `rsync` is installed; override with `--no-progress-timeout 0`), and runs a `3s` post-stall mount health check if the watchdog aborts.
  * **Destination Status & Reconstruction Files (`backup_status_<slug>.json` + `.md`)**: Enabled by default across `ssh` push, `local`, and `ssh-pull` transports and written atomically at `dest_base` alongside `rsync_<slug>_*.log` and `<Prefix>-History/` (for `ssh` push, written over the existing in-memory Go SSH connection with zero local `ps aux` exposure). Records source/destination paths, `last_run`, `last_success` (preserved across failures), a 5-run rolling `recent_runs` history, effective `rsync` flags, `includes`, merged `excludes`, explicit overwrite/deletion/timestamp policy, and a clean copy-pasteable `reconstruct_command` containing zero credentials, vault keys, or profile names. Skipped on `--dry-run`, non-fatal on write failure, and opt-out via `--no-status-file` or `"disable_status_file": true`. *(Note: destination status files intentionally record source host, source path, and exclude patterns on the receiving backup disk; pass `--no-status-file` if you prefer zero source topology metadata on the destination.)*
  * **Zero Volume/Folder/Log Leakage in `ps aux` (Ephemeral `0700` Symlink Stage Dir)**: Direct local `rsync` executes inside an ephemeral mode-`0700` staging directory (`/tmp/s<rand>/`, deleted immediately on exit) with opaque single-letter symlinks (`s/` → source, `d/` → destination, `<stageDir>/h` → history dir, `l` → destination log file), so zero volume names, folder names, history dates, or log filenames ever appear in `ps aux` or `pstree` while preserving 100% native local disk speed. Combine with `exec sec - <<<'[...]'` so the outer shell process also disappears from `pstree` immediately.
* **6 Zero-Trace Guarantees**:
  1. **Zero `.zsh_history` Exposure**: Only `sec backup run <name>` is typed in the shell.
  2. **Zero Local `ps aux` Exposure**: Local `rsync` runs in working directory `.` with compact flags (`-rt --partial --stats` in normal mode; `-rtvP` / `-rtvPS` only when `--verbose` is passed), `--exclude-from=/dev/fd/3` (including default `.DS_Store`, `.Trash*`, and macOS AppleDouble `._*` exclusions), opaque target `. s:t`, and transport/partial-dir passed privately via `RSYNC_RSH` and `RSYNC_PARTIAL_DIR` in `cmd.Env`, while `sec-agent` rewrites the remote `rsync --server` command over the encrypted Go SSH channel. *(Note on unavoidable residual `ps` tokens: because external `rsync` has no environment variable for `--modify-window`, `--timeout`, `--partial`, `--stats`, or `--exclude-from=/dev/fd/3`, and because `rsync` itself invokes `$RSYNC_RSH` with `rsync --server ... . t` on the helper's `argv`, those generic non-sensitive flags remain visible in `ps aux`; zero folder names, volume paths, usernames, hostnames, or exclude patterns are ever exposed.)*
  3. **Zero Filename/Path Exposure in Default Output & Opt-In Hardened Logging (`--verbose` / `--log-file`)**:
     * **BREAKING**: By default, `sec backup run` and `sec backup batch run` pipe local `rsync` `stdout`/`stderr` and remote SSH `stderr` in Go memory, suppressing per-file output and `--progress`, counting skipped non-regular files, redacting paths/hosts on error lines (`<path>` / `<host>` while preserving error classes), and emitting only a concise per-folder summary (`alias`, `status`, `transferred`, `skipped_non_regular`, `exit`). Scripts that parse per-file lines must pass `--verbose`.
     * `--verbose` is the only way to stream per-file names and `--progress`, and prints an upfront runtime privacy warning to `stderr`.
     * No local log file is created by default. Passing `--log-file <path>` creates parent directories with `0700` permissions and the log file with `0600` permissions, and emits a runtime warning recommending a tmpfs/RAM-backed path and immediate deletion after inspection.
  4. **Automatic "One Level Higher" Naming Derivation & Template Overrides**: Inside `remote_base`, `sec-agent` automatically derives `<remote_base>/<folder>/`, `<remote_base>/<Prefix>-History/<YYYY-MM-DD>`, and `<remote_base>/rsync_<slug>_<YYYY-MM-DD_HHMM>.log` (or expands custom `--backup-dir` / `--log-file` `{date}` and `{datetime}` templates).
  5. **Diskless SSH Authentication & In-Memory SSH Keepalive**: Uses `golang.org/x/crypto/ssh` in Go memory with `ssh/<target>/password` or `ssh/<target>/private_key`, vault-pinned host fingerprints (zero `~/.ssh/known_hosts` or disk key files), and optional vault-driven `keepalive@openssh.com` probing (`server_alive_interval` / `server_alive_count_max` at the folder, job, `ssh/<target>/*` — supporting both named targets and `user@host` / `<host>` targets — or profile-wide `ssh/server_alive_*` vault level) and `rsync --timeout`—with zero hardcoded values in source code and zero `-o ServerAliveInterval` flags in `ps aux`.
  6. **Daemon `NoTrace` Audit Suppression**: `~/.config/sec-agent/audit.log` and `secrets.enc` `mtime` remain untouched during execution.
* **Built-In Multi-Folder Resilience & Long-Run Keepalive**:
  * **Exit-Code-Aware Retry with Exponential Backoff (`max_attempts`)**: Automatically retries transient network, SSH, and timeout failures up to `max_attempts` (default `5`), doubling wait times from `5s` up to a `30m` cap and re-establishing the in-memory SSH session on transient drops. Treats `rsync` exit code `24` (vanished source files) as non-fatal without retry, and fails fast without retrying on `rsync` exit code `23` (local permission/TCC error) or syntax/configuration errors so TCC-blocked folders do not waste multi-attempt tree re-walks before proceeding to remaining folders.
  * **Automatic 10m Background Session Keepalive**: Verifies the vault profile is unlocked upfront and runs a `10m` background keepalive ticker (`NoTrace: true`) that automatically extends the daemon session TTL (`8h`) whenever remaining time drops below `30m`.
  * **Sparse File Support, `openrsync` Detection & Declarative Batch Compatibility**: Pass `--sparse` for VM/container disk images, and use `--file <batch.json>` or `sec backup batch <define|list|show|run>` for declarative batch workflows (automatically normalizing legacy `"rsync_timeout"`, `"ssh_options"`, and `backup-batch/<name>` vault keys, and emitting an advisory note when macOS `/usr/bin/rsync` `openrsync` is detected instead of GNU `rsync`).
  * **Optional No-Progress Stall Watchdog & Atomic Per-Job Overlap Guard (`--no-progress-timeout`)**:
    * **Default OFF**: Existing and new backup jobs have the watchdog disabled by default (`no_progress_timeout` unset or `"0"`). Enable at job level (`no_progress_timeout: "30m"` in manifest or `sec backup init --no-progress-timeout 30m`) or override for a single run (`sec backup run <name> --no-progress-timeout 30m`, or `--no-progress-timeout 0` to disable). Conservative values such as `30m` are recommended for large SMB directories or multi-GB delta checksums.
    * **Distinct from `--timeout` and SSH keepalives**: `rsync --timeout` detects network socket I/O stalls and SSH keepalives detect dead TCP sessions; the no-progress watchdog detects local/SMB filesystem stalls (e.g. `rsync` stuck in `send_directory`/`__getdirentries64`) where SSH stays healthy. SSH keepalives, process liveness, and repeated `stderr` errors do **not** reset the watchdog.
    * **Progress signals & limitations**: Uses GNU `rsync` `--info=name0,flist2,progress2` (generic non-sensitive flag, zero filenames) plus `ssh-stdio` channel payload byte throughput to cover both scan and transfer phases. Fails closed at startup if enabled with macOS `openrsync` (protocol 29, which lacks scan-phase signals — install GNU `rsync` via `brew install rsync`) or on unsupported OSes. False positives can occur if a single massive directory or checksum pass produces no signal within the interval; timeouts are always reported honestly as a **suspected stall**.
    * **Bounded shutdown & macOS `U`-state honesty**: On timeout, `sec-agent` aborts the current folder and entire job (no retry, no next folder), closes the SSH bridge, sends `SIGTERM` (`15s` grace) followed by `SIGKILL` (`10s` confirmation window), and returns within bounded time. Because `SIGKILL` cannot immediately terminate a process blocked in uninterruptible macOS kernel I/O (`U` state), `sec-agent` explicitly distinguishes **termination confirmed** vs. **termination requested, NOT confirmed stopped**.
    * **Atomic per-`(profile, job)` overlap prevention**: Every backup run (even with the watchdog disabled) acquires a hashed privacy-safe guard in `~/.config/sec-agent/backup-guards/` (`0700` dir, `0600` files, zero paths/hosts/names) recording `(boot_time, pid, start_time, comm)` via `kern.boottime` and `kern.proc.pid`. Overlapping runs fail closed until exit, PID reuse, or reboot is confirmed; independent jobs run concurrently. For an unconfirmed `U`-state process, wait for kernel I/O to clear, unmount the stalled SMB share, or reboot before retrying.

---

## ⚙️ Workspace Configuration Files (`.secrc` / `.secenv` / `.sec.json`)

To bind a codebase repository or directory tree to `sec-agent` vault profiles, place a `.secrc` (or `.secenv` / `.sec.json`) configuration file in your project root directory.

### 📄 Schema v2: Multi-Environment Workspace Configuration
```json
{
  "environments": {
    "sandbox": {
      "profile": "router-ax3600-sandbox",
      "tier": "dev"
    },
    "staging": {
      "profile": "router-ax3600-staging",
      "tier": "staging"
    },
    "prod": {
      "profile": "router-ax3600-prod",
      "tier": "prod"
    }
  },
  "default": "sandbox"
}
```

### 📄 Schema v1: Legacy Single-Profile Binding (100% Backward Compatible)
```json
{
  "profile": "router-ax3600-prod",
  "prefix": ""
}
```

| Configuration Field | Type | Description | Default |
| :--- | :--- | :--- | :--- |
| **`environments`** | `object` | Map of named environment aliases to their target vault profile and safety tier. | `{}` |
| **`default`** | `string` | The default environment alias when no explicit `-E` flag or `SEC_ENV` is set. | First entry |
| **`profile`** | `string` | Target vault profile for single-profile workspaces. | `"default"` |
| **`prefix`** | `string` | Optional path prefix filter when injecting environment variables via `sec run`. | `""` |

---

### 🚀 Automatic Workspace Behavior

1. **Single Touch ID Multi-Profile Session Unlock (`eval $(sec open)`)**:
   Running `eval $(sec open)` inside your project directory automatically detects `.secrc` and unlocks **both** `default` and your workspace target profile (`router-ax3600-prod`) in a single Touch ID prompt:
   ```text
   ⚙️  Detected workspace config file (.secrc): profile = "router-ax3600-prod"
   ✨ Unlocked profile "default" and workspace profile "router-ax3600-prod" in 1 Touch ID prompt.
   ```

2. **Automatic Directory Traversal**:
   `sec-agent` automatically traverses upward from the current working directory to parent directories (up to workspace root) to discover `.secrc`.

3. **Subprocess Scoping (`sec run -- <cmd>`)**:
   `sec run` automatically reads `.secrc` to inject vault credentials from the resolved workspace environment profile into child processes without requiring explicit `--profile` CLI flags.

4. **Process-Isolated Context Switching (`sec use <alias>`)**:
   Running `eval $(sec use <alias>)` exports `SEC_ENV="<alias>"` and `SEC_PROFILE="<profile>"` into the calling shell, isolating context changes to the current terminal window. Zero shared disk state is written.

5. **Production Safety Interceptor**:
   Mutating commands (`set`, `rm`, `mv`, `rollback`, `restore-deleted`, `rotate`) against any environment or profile tagged `tier: "prod"` require typing `yes` in interactive terminals or passing `--confirm-prod` in automated scripts, aborting with exit code 2 (`PROD_MUTATION_CONFIRMATION_REQUIRED`) otherwise.

## 🧹 Local Dotenv Migration & Git Security Protocol

To clean up plaintext credentials in local folders, `sec migrate-local` automatically scans a dotenv file, securely stores all keys inside the enclave daemon, and replaces raw values with safe placeholders:

```bash
sec migrate-local .env --prefix app-secrets --profile my-project
```

#### Sanitized `.env` file output:
```ini
# Migrated to sec. Run your commands using: sec run --profile my-project -- <command>
DATABASE_PASSWORD="<migrated_to_sec>"
STRIPE_KEY="<migrated_to_sec>"
```
*Note: Since standard dotenv libraries do not override existing process variables, running your app via `sec run -- <app>` automatically overrides these placeholders in memory with the actual secrets, requiring **zero codebase modifications**.*

> [!CAUTION]
> **Git History Exposure Warning**:
> Running `sec migrate-local .env` sanitizes local disk files to `<migrated_to_sec>` placeholders. **However, if `.env` was previously committed to Git, those plaintext credentials STILL EXIST permanently in Git commit history!**
>
> **Remediation Protocol**:
> 1. **Rotate Credentials Immediately**: Assume any key ever committed to Git is compromised.
> 2. **Purge File from Git History**:
>    ```bash
>    pip install git-filter-repo
>    git filter-repo --path .env --invert-paths --force
>    git push origin --force --all --tags
>    ```
>    *Note: Force-pushing rewritten history requires **Repository Admin privileges** to bypass branch protection rules.*

---

## 🚀 Compatibility & Exporters (Zero Platform Lock-In)

Your database contents belong to you. `sec` supports multiple export formats matching target secret vaults:

*   **Doppler JSON Map**: Dumps flat key-value configurations ready to upload:
    ```bash
    sec export --format doppler | doppler secrets upload
    ```
*   **AWS Secrets Manager Payload**: Dumps batch secret payloads:
    ```bash
    sec export --format aws
    ```
*   **KeePassXC Backup**: Exports the active session database to a standard encrypted `.kdbx` file:
    ```bash
    sec backup my_backup.kdbx
    ```
    You can restore it later via:
    ```bash
    sec restore my_backup.kdbx
    ```

---

## 🔍 Diagnostics Version Checks
The `sec version` command allows you to inspect compiled VCS commit history, build timestamps, and Go modules dependencies, and queries the background daemon to warn you if a client-daemon version mismatch exists:
```bash
sec version
```

---

## 🔑 v2.0 Dual-Slot Recovery & Mnemonic Management

`sec-agent` v2.0+ uses a Dual-Slot encryption architecture:
- **Slot 0**: macOS Keychain protected by Touch ID biometric enrollment (`kSecAccessControlBiometryCurrentSet`).
- **Slot 1**: Argon2id BIP39 24-word recovery seed phrase wrapping the inner master key.

### Single 24-Word Recovery Seed Migration
Upgrade all active vault profile stores (`default`, `dev`, `prod`, `router-ax3600-prod`, etc.) to v2.0 bound to a single 24-word recovery seed:
```bash
# Interactive migration (displays 4-column grid + single-line raw mnemonic on physical screen)
sec migrate-v2
sec enroll-recovery

# Suppress the single-line raw mnemonic for strict paper-only transcription
sec migrate-v2 --no-single-line
sec profile new router-ax3600-prod --no-single-line

# Bind existing vaults to a pre-existing 24-word seed phrase across all profile stores
sec migrate-v2 --seed "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
```
* **Dual-Format Mnemonic Display & Security Guidance**: By default, `sec migrate-v2`, `sec enroll-recovery`, `sec profile new`, and `sec session rotate-seed` display both the **4-column numbered grid** (`1..24`) and a **single space-separated line** (`📋 Raw Mnemonic`) for direct copying into a password manager vault. Store the phrase directly in an encrypted password manager vault or on offline paper—avoid leaving it in general OS clipboard history tools or screenshots. Pass `--no-single-line` to suppress the single-line output for paper-only workflows.

### Rotating 24-Word Recovery Seed Phrase
Rotate the BIP39 recovery seed across all v2.0 vault envelopes without altering Keychain Touch ID bindings or secret data:
```bash
sec session rotate-seed [--no-single-line]
```

### Un-bricking / Recovering Session Vaults
If Touch ID biometric credentials are reset by macOS System Settings or hardware updates, recover vault access with your 24-word seed phrase:
```bash
sec session recover --profile router-ax3600-prod
```

### Keychain ACL Hygiene & Downgrade Attack Prevention (`sec keychain`)
On macOS, ad-hoc signed binaries (`codesign -s -`) accumulate authorizations in the Keychain Access Control List (ACL) whenever the user authorizes an update with their Mac login password. macOS never prunes previous version hashes from the ACL, which could theoretically allow an older, unpatched binary to be executed and request Touch ID without triggering a password alert.

`sec-agent` neutralizes this vector:
- **Automatic Re-Sealing & Version-Mismatch Daemon Restart**: Upon the first `sec open` after an upgrade, `ensureDaemonRunning` automatically detects any older-version background daemon, evicts and restarts it on the new binary (`[NOTICE] Mismatched background daemon detected. Evicting and restarting fresh daemon...`), and `checkAndAutoReseal` deletes and recreates the Keychain item in memory so only the active binary's `CDHash` is authorized.
- **Explicit Operator Pruning**:
```bash
# Re-seal Keychain item to active binary, purging stale historical version authorizations
sec keychain prune [--profile <name>] [--all]

# Inspect Keychain binding mode, presence, and version alignment (zero Touch ID prompt)
sec keychain status [--profile <name>] [--json]
```

---

## 🌍 Industry Context: How Developers Handle Secrets Today

In real-world software engineering, **developer credential hygiene is notoriously poor.** Security research from GitGuardian (*State of Secrets Sprawl*) reveals that **over 12 million plaintext secrets were leaked to GitHub in 2023 alone**, making exposed local credentials the **#1 vector for corporate security breaches**.

### The Developer Secret Hygiene Spectrum

| Level | Estimated Adoption | Typical Setup & Risk Profile |
| :--- | :--- | :--- |
| **❌ Tier 0: Plaintext `.env` / Shell Exports** | **~75 - 80%** *(Industry Norm)* | Plaintext `.env` files in root directories, `.zshrc`/`.bash_profile` exports, or hardcoded strings. Easily targeted by **InfoStealer malware** (RedLine, Raccoon, Vidar) searching local disks. |
| **⚠️ Tier 1: Cloud SaaS Secret Tools** | **~10 - 15%** | Doppler, Infisical. Centralized cloud sync, but introduces the **"Secret Zero" flaw** (storing unencrypted API token files on disk) and requires monthly SaaS subscriptions. |
| **🔑 Tier 2: Password Manager CLIs** | **~5 - 10%** | 1Password (`op run`), Bitwarden CLI. Improves local security via desktop vaults, but requires running heavy desktop GUI apps and lacks active session hijacking detection. |
| **🛡️ Tier 3: Hardware Enclave Agents** | **< 1 - 2%** *(sec-agent)* | **macOS Secure Enclave + Touch ID + Active Hijack Intercepts**. Zero plaintext files on disk, zero cloud dependencies, and zero SaaS lock-in. |

### Why `sec-agent` Fits Development & PoC Workflows
1. **Friction Always Defeats Security**: If a tool requires complex cloud setup or manual API integrations, developers bypass it and create a `.env` file. `sec-agent` provides a **30-second drop-in migration (`sec migrate-local .env`)** requiring zero codebase changes.
2. **Eliminating InfoStealer Risk**: Infostealers scan disk paths for `.env` files and shell history logs. By sanitizing `.env` files to `<migrated_to_sec>` placeholders and locking master keys inside Apple Silicon hardware, local secrets remain completely invisible to malware.

---

## 🔮 Future Roadmap Suggestions (Optional / Non-Binding)

The following feature ideas have been recorded as optional future architectural suggestions (no active commitment or fixed release target):

*   **Centralized Remote Vault Sync Adapter**: Optional background OIDC/SSO sync module to pull shared team credentials from corporate vaults (HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager, Doppler) directly into the local Touch ID-sealed enclave while preserving 100% offline Touch ID security.
*   **Cross-Profile Key Matrix Inspection**: UI/CLI tooling to audit key drift across staging and production profiles.

---

## 📊 Comprehensive Solution Comparison Matrix

| Feature | `sec-agent` | YubiKey / Hardware Keys (PKCS#11/PGP) | 1Password CLI / Bitwarden CLI | Delinea (Secret Server / DSV) | HashiCorp Vault | Doppler / Infisical | SOPS / Age (Mozilla) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Target** | **Local macOS Workstation & Session Agent** | Hardware Authentication & SSH/PGP Keys | Desktop Password Vault CLI Injection | Enterprise Privileged Access Management (PAM) | Enterprise / Infrastructure Production Vault | Cloud Team Secret Synchronization | GitOps Repository File Encryption |
| **Deployment Model** | **100% Offline** (Zero SaaS / Zero Server) | Local USB Hardware Dongle | Local App + Cloud SaaS Subscription | Enterprise Cloud SaaS or On-Prem IIS/SQL | Self-Hosted Cluster or Cloud SaaS | Cloud SaaS Platform | Local CLI (Key Server optional) |
| **Master Key Protection** | **macOS Secure Enclave (Silicon)** | USB Security Key Cryptographic Chip | Software Vault Key (Argon2 / Master Pass) | Enterprise Tenant / Cloud Vault | Server Master Key / AppRole | Cloud Account Token | Local GPG / Age Key File |
| **"Secret Zero" Disk Dependency** | **✅ Zero Plaintext Files (Hardware Sealed)** | ✅ Zero Key Files on Disk | ❌ Plaintext Session Token File | ❌ Plaintext Client ID / Token on Disk | ❌ Plaintext Vault Token / AppRole | ❌ Plaintext Service Token File | ❌ Plaintext GPG / Age Key File |
| **Hardware Biometric Gate** | **Built-in Touch ID / Apple Watch** | ⚠️ Physical Button Touch (External USB) | ⚠️ Desktop App Biometrics | ❌ Software Auth Only | ❌ Software Auth Only | ❌ Software Auth Only | ❌ Software Auth Only |
| **Remote Session Hijack Intercept** | **Active BSD Process Tree & SSH/VNC Scanner** | ❌ None (Triggers while plugged in) | ❌ None (CLI queryable during unlock) | ❌ None | ❌ None | ❌ None | ❌ None |
| **External Hardware Needed** | **❌ None (Uses Built-in Apple Silicon)** | ⚠️ Required (USB Dongle purchase/carrying) | ❌ None | ❌ None | ❌ None | ❌ None | ❌ None |
| **Zero-Codebase Dotenv Injection** | **Automatic `<migrated_to_sec>` Override** | ❌ Complex GPG / PKCS#11 Scripting | ⚠️ Manual `op run` Template Mapping | SDK / Custom API Scripts | Custom Agent / Template Injection | CLI Secret Ingestion | Manual Decrypt Scripting |
| **Dynamic Log Stream Redaction** | **✅ Built-in (`[REDACTED_BY_SEC]`)** | ❌ None | ❌ None | ❌ None | ❌ None | ❌ None | ❌ None |
| **In-Memory Template Streaming** | **✅ Built-in (`sec stream <file>`)** | ❌ None | ⚠️ Manual CLI Templating | ❌ None | ⚠️ Consul Template Daemon | ❌ None | ❌ None |
| **Git Pre-Commit Privacy Guard** | **✅ Built-in (`sec githook check`)** | ❌ None | ❌ None | ❌ None | ❌ None | ❌ None | ❌ None |
| **Autonomous AI Agent Skill Protocol** | **✅ Built-in (Zero-stall TTL + IDE Skills)** | ❌ None | ❌ None | ❌ None | ❌ None | ❌ None | ❌ None |

---

### 🔑 Hardware Security Breakdown: `sec-agent` vs. YubiKey & Security Dongles

Hardware security keys (such as YubiKeys using PGP or PKCS#11 modules) are often considered the gold standard for authentication, but face severe limitations when applied to developer local secret management:

1. **Zero External Hardware Friction**:
   * **YubiKey**: Requires purchasing, configuring, and carrying external USB-C dongles that can be lost, left at home, or broken in USB ports.
   * **`sec-agent`**: Leverages the **built-in macOS Secure Enclave** and **built-in Touch ID sensor** already present in Apple Silicon Macs—delivering enterprise-grade hardware cryptography out of the box with zero additional hardware cost.
2. **Active Hijacking Intercepts**:
   * **YubiKey**: A YubiKey has no process context or ancestry awareness. If a YubiKey remains plugged into a USB port with cached PIN entry, an attacker who gains remote SSH shell access or background process execution can issue `gpg` or `pkcs11-tool` commands to decrypt secrets without prompting for a physical touch button.
   * **`sec-agent`**: Actively scans the client's BSD process tree and environment variables (`SSH_CLIENT`, `SSH_TTY`, `AppleVNCServer`). If an SSH or remote sharing session is detected, the daemon immediately self-locks and purges decrypted keys from RAM, neutralizing remote session takeover attempts.
3. **Seamless Local Pipelines, Terraform & Script Integration**:
   * **YubiKey High-Friction Workflow**: YubiKeys cannot natively inject environment variables into child process trees. To pass secrets into local build scripts, `.env` loaders, or Infrastructure-as-Code tools (e.g., Terraform `TF_VAR_db_password`, AWS credentials, Docker Compose), developers are forced to write custom wrapper scripts around `gpg --decrypt` or `pkcs11-tool`. Every execution forces constant physical button taps or PIN prompts. If a developer enables PIN/touch caching to avoid tap fatigue, it opens a severe vulnerability where background scripts or remote SSH shells can steal credentials from the cached YubiKey session.
   * **`sec-agent` Frictionless Experience**:
     * **Single Session Authorization**: Unlock your session once (`eval $(sec-agent open)`) backed by a single Touch ID hardware check.
     * **In-Memory Hot-Reload (`sec restart --hot-reload`)**: Upgrade binary images in memory via kernel pipe state handoffs (`unix.Pipe()`) during CLI updates without clearing active session state or requiring Touch ID re-authentication.
     * **Transparent Process Wrapper**: Execute any local pipeline, shell script, or Terraform command directly without modifying scripts or codebase files:
       ```bash
       sec-agent run -- terraform plan
       sec-agent run -- make deploy-staging
       sec-agent run -- docker compose up
       ```
     * **Automatic Key-to-Env Mapping**: Secret paths (e.g. `tf-vars/db-password`) are automatically converted to uppercase environment variables (`TF_VARS_DB_PASSWORD` or `AWS_SECRET_ACCESS_KEY`) in child process memory.
     * **Zero-Codebase Dotenv Overrides**: Automatically overrides `<migrated_to_sec>` placeholders in `.env` files in memory—requiring **zero code changes** in your application or build pipelines.
     * **Uncompromised Security**: Even while the session is open, `sec-agent` continuously monitors the process tree and peer environment (`SSH_CLIENT`, `SSH_TTY`, `AppleVNCServer`). If a remote session attempts to query secrets, the daemon self-locks instantly.

---

## 🤖 AI Agent Integration (Bundled Agent Skill)

To make AI-assisted software development frictionless, `sec-agent` includes a pre-packaged **Agent Skill** (`docs/skills/sec-agent-integration/SKILL.md`). This enables AI coding assistants (such as Antigravity, Cursor, Claude Code, Windsurf, or custom agent frameworks) to use `sec-agent` automatically across your project workspaces.

### Quick Skill Setup for AI Assistants:
Simply copy or link the bundled skill into your agent's skills directory:

```bash
# Register the bundled skill globally for your AI coding assistant
mkdir -p ~/.gemini/config/skills/sec-agent-integration
cp docs/skills/sec-agent-integration/SKILL.md ~/.gemini/config/skills/sec-agent-integration/
```

Once installed, your AI assistant will automatically:
* Check daemon lock status (`sec-agent version`) and prompt for `eval $(sec-agent open)` when needed.
* Follow the [Vault Taxonomy Design & Workspace Migration Guide](docs/VAULT_DESIGN_AND_PROJECT_MIGRATION_GUIDE.md) to enforce per-workspace profile isolation (`.secrc`) and high-level secret schema design.
* Wrap local test/build/deploy commands with `sec-agent run -- <cmd>` to inject credentials in memory without creating plaintext `.env` files.
* Help migrate legacy `.env` files using `sec-agent migrate-local`.

---

## 🏢 Corporate MDM & Workstation Security

In enterprise environments, developer laptops are often enrolled in Mobile Device Management (MDM) platforms (e.g. Jamf, Kandji, Microsoft Intune) with corporate endpoint detection and automated file inventory collection. Plaintext `.env` files lying around in workspace subdirectories pose a high risk of being indexed, backed up to unencrypted IT stores, or exposed during IT support remote sessions.

`sec-agent` addresses this threat model specifically for corporate workstations:

1.  **Hardware-Enforced Privacy**: Secrets are encrypted at rest using keys sealed inside the macOS Secure Enclave (`SecAccessControl`). Even if an MDM script or local admin process reads the database file (`secrets.enc`), it cannot decrypt the contents without physical Touch ID contact on the console.
2.  **Remote Administration Intercepts**: Active corporate remote support sessions (such as `screensharingd` or `AppleVNCServer`) and remote SSH administration sessions (`SSH_CLIENT`, `SSH_TTY`) are automatically intercepted. The daemon instantly locks itself and purges decrypted keys from RAM, preventing remote support engineers or administrative monitoring software from viewing your secrets.

---

## 🧹 Storage Cleanup & Dry-Run Inspection (`sec cleanup`)

`sec-agent` includes an interactive and previewable storage cleanup tool to keep your configuration directory (`~/.config/sec-agent/`) and macOS Keychain free of stale files:

```bash
# Preview files and Keychain keys that would be removed without deleting anything
sec cleanup --dry-run

# Perform actual cleanup and purge legacy .bak files and orphaned sockets
sec cleanup
```

### Dry-Run Output Example:
```text
🧹 sec-agent Storage & Keychain CLEANUP (DRY-RUN PREVIEW)
───────────────────────────────────────────────────────────────────────

🛡️ Protected Active Vaults (Preserved — Never Deleted):
  • [✓ SAFE] ~/.config/sec-agent/secrets.enc (v2.0 Dual-Slot Vault)
  • [✓ SAFE] ~/.config/sec-agent/secrets_prod.enc (v2.0 Dual-Slot Vault)

📁 Legacy (v1.0) & Rolling Backup Snapshots Identified (54 items):
  • [DRY-RUN WOULD REMOVE] ~/.config/sec-agent/backups/dev/secrets.enc.1785922652106329000

🔒 Orphaned Sockets & Locks: None found (Clean).

───────────────────────────────────────────────────────────────────────
Summary: 54 item(s) would be deleted (approx. 1.1 MB freed).
Active vaults remain 100% untouched.
To perform actual deletion, run: 'sec cleanup'
```

---

## 🔄 Backward Compatibility & Legacy Vault Restoration

`sec-agent` maintains 100% backward compatibility with legacy v1.0 vaults and backups:

* **Automatic Unwrapping**: When opening or restoring a legacy v1.0 `.enc` file (raw AES-256-GCM ciphertext without a JSON envelope), `store.LoadStore` seamlessly decrypts the legacy payload.
* **Automatic v2.0 Upgrading**: As soon as `sec set` or `sec restore` saves the store, `sec-agent` automatically wraps it in a **v2.0 Dual-Slot `VaultEnvelope`** with `kSecAccessControlBiometryCurrentSet` Secure Enclave protection.
* **Recovery Seed Preparation**: Users are strongly encouraged to print or write down their **24-word recovery seed phrase** (generated during initialization or `sec session recover`) and store it in an offline paper vault or password manager. If macOS fingerprints are added or re-enrolled by an administrator, the 24-word seed phrase is required to re-bind Touch ID.

---

## 🗺️ Roadmap & TODO Suggestions

The following architectural enhancements are tracked for future evaluation:

* **Hardware Token Recovery Factor (YubiKey / FIDO2 / CTAP2)**: An optional hardware recovery slot (`Slot 2`) enabling YubiKey HMAC-SHA1 challenge-response or FIDO2 `hmac-secret` hardware token taps as an alternative or secondary recovery factor alongside the 24-word Argon2id paper seed phrase.

---

## 📄 License

This project is licensed under the **GNU General Public License v3.0 (GPLv3)** - see the [LICENSE](LICENSE) file for details.  
Copyright (c) 2026 Arjan Filius.

