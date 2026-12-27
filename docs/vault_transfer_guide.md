# Vault Transfer & Multi-Device Portability Guide (v2.24.0)

This guide explains how to transfer encrypted `sec-agent` (alias `sec`) profile vaults from one workstation to another using your **24-word BIP39 recovery mnemonic (Slot 1)**, how automatic Touch ID re-enrollment works on the destination Mac, and how to verify parity with `sec snapshot list`, `sec keychain status`, and `sec doctor`.

> **Related Documentation**: [Disaster Recovery & Backups](disaster_recovery_and_backups.md) · [Architecture Overview](architecture/ARCHITECTURE.md) · [Vault Envelope Schema](schemas/vault_envelope.schema.json)

---

## 1. Dual-Slot Vault Portability Architecture

Every v2.0+ vault envelope (`~/.config/sec-agent/secrets_<profile>.enc`, schema: [schemas/vault_envelope.schema.json](schemas/vault_envelope.schema.json)) separates hardware-bound daily convenience from portable offline recovery:

```mermaid
flowchart TB
  accTitle: Dual-Slot Encrypted Vault Envelope Architecture
  accDescr: Illustrates how Slot 0 binds the master key to Device A macOS Keychain via BiometryCurrentSet while Slot 1 wraps the same master key inside the portable .enc file using Argon2id derived from a 24-word BIP39 mnemonic.

  subgraph Envelope["~/.config/sec-agent/secrets_acme-prod.enc (v2.0 JSON Envelope)"]
    Slot0["Slot 0: macOS Keychain (Hardware-Bound)\nPolicy: BiometryCurrentSet | UserPresence\nLocal to Device A Secure Enclave only"]
    Slot1["Slot 1: BIP39 Mnemonic + Argon2id (Portable)\nAES-256-GCM(Argon2id(24 words, salt), MasterKey)\nTravels inside the .enc file across devices"]
    Payload["Encrypted Payload\nAES-256-GCM(MasterKey, EncryptedStore JSON)"]
    Slot0 -->|"Daily Touch ID unlock"| Payload
    Slot1 -->|"Transfer / Recovery unwrap"| Payload
  end

  classDef container fill:#0f172a,stroke:#64748b,color:#f8fafc,stroke-width:2px
  classDef hw fill:#4c1d95,stroke:#c084fc,color:#f8fafc,stroke-width:2px
  classDef portable fill:#065f46,stroke:#34d399,color:#f8fafc,stroke-width:2px
  classDef data fill:#1e3a5f,stroke:#60a5fa,color:#f8fafc,stroke-width:2px

  class Envelope container
  class Slot0 hw
  class Slot1 portable
  class Payload data
```

<details>
<summary>Accessible Walkthrough & Plain-ASCII Envelope Diagram</summary>

* **Slot 0** stores the 32-byte master key in Device A's macOS Keychain under `kSecAccessControlBiometryCurrentSet | kSecAccessControlUserPresence`. It never leaves Device A.
* **Slot 1** stores the same master key encrypted with AES-256-GCM using an Argon2id key derived from your 24-word BIP39 mnemonic and a per-profile random salt. It lives inside `secrets_<profile>.enc`, making the file self-contained and portable.
* **Payload** holds all secrets, two-tier metadata, version history, and tombstones encrypted with AES-256-GCM under the master key.

```text
+-------------------------------------------------------------------+
| ~/.config/sec-agent/secrets_acme-prod.enc (v2.0 JSON Envelope)    |
+-------------------------------------------------------------------+
| [Slot 0] macOS Keychain (Device A Hardware-Bound)                 |
|   Policy: BiometryCurrentSet | UserPresence                       |
|                                                                   |
| [Slot 1] 24-Word BIP39 + Argon2id (Portable Inside File)          |
|   AES-256-GCM(Argon2id(24_words, salt), MasterKey)                |
|                                                                   |
| [Payload] AES-256-GCM(MasterKey, EncryptedStore JSON)             |
+-------------------------------------------------------------------+
```

</details>

---

## 2. Device-to-Device Transfer Flow

```mermaid
flowchart LR
  accTitle: Laptop A to Laptop B Encrypted Vault Transfer Flow
  accDescr: Shows copying secrets_acme-prod.enc from Laptop A to Laptop B, running sec open or sec session recover to unwrap Slot 1 via the 24-word BIP39 mnemonic, and automatically enrolling the master key into Laptop B Touch ID Keychain.

  A["Laptop A (Source)\n~/.config/sec-agent/\nsecrets_acme-prod.enc"] -->|"1. Copy .enc file\n(AirDrop / SCP / USB)"| B["Laptop B (Destination)\n~/.config/sec-agent/\nsecrets_acme-prod.enc"]
  B -->|"2. sec --profile acme-prod open\n(or sec session recover)"| Detect["Slot 0 Keychain Missing\n-> Prompt 24-Word Mnemonic"]
  Detect -->|"3. Argon2id Unwrap (~5s)"| Enroll["Auto-Enroll MasterKey into\nLaptop B Touch ID Keychain"]
  Enroll -->|"4. Daily Use"| Ready["Laptop B Unlocked\n(Touch ID Only + Parity Verified)"]

  classDef src fill:#1e3a5f,stroke:#60a5fa,color:#f8fafc,stroke-width:2px
  classDef step fill:#4c1d95,stroke:#c084fc,color:#f8fafc,stroke-width:2px
  classDef ok fill:#065f46,stroke:#34d399,color:#f8fafc,stroke-width:2px

  class A,B src
  class Detect,Enroll step
  class Ready ok
```

<details>
<summary>Accessible Walkthrough & Plain-ASCII Transfer Sequence</summary>

1. Copy `~/.config/sec-agent/secrets_acme-prod.enc` from Laptop A to `~/.config/sec-agent/` on Laptop B via AirDrop, SCP, or an encrypted USB drive.
2. Run `sec --profile acme-prod open` (or `sec session recover --profile acme-prod`) in an interactive physical terminal on Laptop B.
3. Because Laptop B's Keychain does not yet have Slot 0 for `acme-prod`, `sec-agent` prompts for your 24-word BIP39 mnemonic, derives the Slot 1 key with Argon2id, decrypts and verifies the payload, and automatically enrolls the master key into Laptop B's macOS Keychain under `BiometryCurrentSet`.
4. Subsequent unlocks on Laptop B require only Touch ID.

```text
Laptop A (Source)                          Laptop B (Destination)
+---------------------------------+        +---------------------------------+
| ~/.config/sec-agent/            |  copy  | ~/.config/sec-agent/            |
| secrets_acme-prod.enc           | -----> | secrets_acme-prod.enc           |
+---------------------------------+        +----------------+----------------+
                                                            |
                                           sec --profile acme-prod open
                                                            v
                                           Enter 24-word BIP39 mnemonic (TTY)
                                                            v
                                           Argon2id unwraps Slot 1 MasterKey
                                                            v
                                           Auto-enrolls into Laptop B Touch ID
```

</details>

---

## 3. Step-by-Step Walkthrough

### Step 1: Verify Slot 1 Enrollment on Laptop A

Before copying any vault file, confirm that the source vault has an active Slot 1 recovery seed enrolled:

```bash
sec doctor
sec profile describe acme-prod
```

If `sec doctor` warns that Slot 1 is not enrolled, run `sec enroll-recovery --profile acme-prod` in a physical terminal first.

### Step 2: Initialize `~/.config/sec-agent/` on Laptop B

Install `sec-agent` on Laptop B (`brew install iafilius/tap/sec-agent`) and initialize its configuration directory:

```bash
sec-agent init --non-interactive
sec-agent init-shell zsh
```

### Step 3: Copy the Encrypted Vault File

Locate the source file on Laptop A (`~/.config/sec-agent/secrets.enc` for `default`, or `~/.config/sec-agent/secrets_<profile>.enc` for named profiles) and copy it into `~/.config/sec-agent/` on Laptop B:

```bash
scp ~/.config/sec-agent/secrets_acme-prod.enc user@laptop-b:~/.config/sec-agent/
chmod 600 ~/.config/sec-agent/secrets_acme-prod.enc
```

> [!NOTE]
> Even if intercepted in transit, `secrets_acme-prod.enc` is encrypted with AES-256-GCM and cannot be decrypted without the 24-word BIP39 recovery mnemonic.

### Step 4: Unwrap Slot 1 & Re-Enroll Touch ID on Laptop B

Open a physical terminal (interactive TTY) on Laptop B and unlock the transferred profile:

```bash
eval $(sec --profile acme-prod open)
# Or explicitly invoke Slot 1 recovery:
# sec session recover --profile acme-prod && eval $(sec --profile acme-prod open)
```

When prompted, enter your 24-word space-separated recovery mnemonic. `sec-agent` unwraps the master key via Argon2id (~5 seconds), verifies payload decryption, and enrolls the master key into Laptop B's Touch ID Keychain automatically.

### Step 5: Daily Touch ID Operation

All subsequent commands on Laptop B authenticate with Laptop B's Touch ID sensor only:

```bash
sec --profile acme-prod run --redact -- ./deploy.sh
```

---

## 4. Post-Transfer Verification Checklist

Run these three verification commands on Laptop B (and compare fingerprints with Laptop A) before retiring the source machine:

```bash
# 1. Verify master key SHA-256 fingerprint parity across both machines
sec --profile acme-prod snapshot list

# 2. Confirm Keychain Slot 0 is bound to the active binary CDHash under BiometryCurrentSet
sec keychain status --profile acme-prod

# 3. Run full workstation diagnostics (envelope depth, Slot 1 presence, permissions, Hardened Runtime)
sec doctor
```

Confirm that:
* **`KEY SHA-256`** reported by `sec snapshot list` matches between Laptop A and Laptop B.
* **`sec keychain status`** reports active binary alignment and `BiometryCurrentSet` binding.
* **`sec doctor`** passes with zero Slot 1 warnings or nested-envelope anomalies.

---

## 5. Multi-Device Security Best Practices

1. **Offline Seed Storage**: Keep your 24-word mnemonic offline (paper or encrypted password manager)—never copy it over chat, email, or plaintext files.
2. **Independent Hardware Isolation**: Deleting a vault or revoking Touch ID on Laptop A never affects Laptop B; each Mac maintains an independent Secure Enclave Slot 0 entry.
3. **Retiring an Old Mac**: Before decommissioning Laptop A, run `sec clear`, remove `~/.config/sec-agent/`, and delete the old Keychain items or erase the macOS volume.
