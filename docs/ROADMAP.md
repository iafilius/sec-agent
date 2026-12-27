# `sec-agent` Product & Architecture Roadmap

This roadmap tracks shipped `v2.x` capabilities through `v2.24.0` alongside upcoming strategic phases: Zero-ENV Direct-to-RAM SDKs, ephemeral cloud/container leases, P2P team sharing, Post-Quantum Cryptography (PQC) readiness, and enterprise telemetry hooks.

> **Related Documentation**: [Architecture Overview](architecture/ARCHITECTURE.md) · [User Guide](user_guide.md) · [Security & Comparisons](security_and_comparisons.md)

---

## 1. Shipped Milestones (`v2.0` – `v2.24.0`)

- [x] **Dual-Slot v2.0 Vault Envelope & BIP39 Recovery (`v2.0`–`v2.19`)**: Hardware-bound Touch ID Slot 0 (`kSecAccessControlBiometryCurrentSet | kSecAccessControlUserPresence`) + portable 24-word BIP39 / Argon2id Slot 1 (`sec profile new`, `sec enroll-recovery`, `sec session recover`, `sec session rotate-seed`, `sec doctor --repair`).
- [x] **Multi-Environment `.secrc` Schema v2 & Zero-Disk Context Switching (`v2.14`)**: `sec use`, `sec env ls`, `-E <alias>`, `sec which`, and `tier: "prod"` blast-radius mutation guardrails (`--confirm-prod`).
- [x] **Shell Ergonomics, Prompt Helpers & IDE Integration (`v2.4`–`v2.14`)**: `sec init-shell`, Zsh/Bash/Fish completions, `<5ms` `sec prompt` (Starship / P10k / Zsh / Fish), `sec init-direnv`, `sec init-ide`, and `sec ide-proxy`.
- [x] **Git Pre-Commit Guard & Multi-Engine Security Scanner (`v2.14`–`v2.19`)**: Built-in `sec githook install` privacy guard and hybrid `sec scan` (`sec-native` + `gitleaks` + `trufflehog`) with 3-tier remediation Action Lists.
- [x] **Keychain Downgrade Attack Prevention (`v2.15`)**: Automatic daemon eviction and Keychain ACL re-sealing on binary upgrades, plus `sec keychain status` and `sec keychain prune --all`.
- [x] **Pure-Go SSH Engine & Zero-Disk Key Lifecycle (`v2.17`–`v2.19`)**: Native `golang.org/x/crypto/ssh` (`sec ssh`), `import-key --shred [--keep-pub]`, shared fleet keys (`--shared` / `--key-secret`), vault-pinned TOFU host keys, and `sec ssh sanitize`.
- [x] **Zero-Leak Script Execution & Opaque CLI (`v2.19`–`v2.22`)**: `sec exec` memory-piped stdin execution with `NoTrace` metadata-leak suppression, `sec -` / `sec --cmd-fd <n>` opaque command vectors, and hidden daemon arguments.
- [x] **3-Mode Zero-Leak Encrypted `rsync` Backup Engine & Reconstruction Files (`v2.19`–`v2.24`)**: `ssh` push, mount-guarded `local`, and read-only `ssh-pull` transports; privacy-preserving output + `--suggest-excludes`; network-mount (`smbfs`/`nfs`) hardening; opt-in `--no-progress-timeout` stall watchdog; atomic overlap guards; and paired destination `backup_status_<slug>.{json,md}` reconstruction files.
- [x] **Automatic 25-Snapshot Retention & Pruning (`v2.22`)**: Per-profile `DefaultMaxSnapshots = 25` (`SEC_MAX_SNAPSHOTS`) and `sec snapshot prune [--keep <n>] [--all]`.

---

## 2. Upcoming Strategic Phases

### Phase A: Zero-ENV Direct-to-Memory SDK Ecosystem (Go, Node.js, Python, Rust)

While `sec run` eliminates plaintext `.env` files on disk, injecting credentials via process environment variables (`ENV`) still exposes secrets to `process.env` / `os.Environ` readers (third-party dependencies, crash reporters, and child inheritance). The **Zero-ENV Architecture** delivers secrets directly from the local `sec-agent` daemon into private application RAM buffers over a peer-authenticated Unix domain socket, with transparent fallback to cloud secret managers in production.

```mermaid
flowchart LR
  accTitle: Zero-ENV Direct-to-Memory SDK Architecture
  accDescr: Shows application code using a native sec-agent SDK to request scoped secrets over a LOCAL_PEERCRED Unix domain socket directly into zero-filled private RAM buffers without populating process environment variables, falling back to cloud secret managers in production.

  subgraph App["Application Process (Zero ENV Vars Populated)"]
    Code["App Code\nclient := sec.NewClient('payment-api')\nkey := client.Get('stripe/api_key')"]
    RAM["Private RAM SecretString\n(Auto-Zeroed on Close / GC)"]
    Code --> RAM
  end

  Code -->|"Local Dev:\n0600 Unix Socket\n(LOCAL_PEERCRED)"| Daemon["sec-agent Daemon\n(Profile Scope Isolation:\n'payment-api' only)"]
  Code -.->|"Production Cloud:\nTransparent Fallback"| Cloud["AWS / GCP / Vault\nCloud Secret Manager"]

  classDef box fill:#0f172a,stroke:#64748b,color:#f8fafc,stroke-width:2px
  classDef app fill:#1e3a5f,stroke:#60a5fa,color:#f8fafc,stroke-width:2px
  classDef ram fill:#4c1d95,stroke:#c084fc,color:#f8fafc,stroke-width:2px
  classDef daemon fill:#065f46,stroke:#34d399,color:#f8fafc,stroke-width:2px
  classDef cloud fill:#7c2d12,stroke:#fb923c,color:#f8fafc,stroke-width:2px

  class App box
  class Code app
  class RAM ram
  class Daemon daemon
  class Cloud cloud
```

<details>
<summary>Accessible Walkthrough & Plain-ASCII Zero-ENV Diagram</summary>

1. Application code initializes a profile-scoped SDK client (`sec.NewClient("payment-api")`).
2. In local development, the SDK connects over the `0600` Unix domain socket; the daemon validates `LOCAL_PEERCRED` (UID/PID) and restricts queries strictly to the bound profile.
3. Returned secrets live in a `SecretString` wrapper backed by a private byte slice that is zero-filled (`Zero()`) on close/GC—never touching `process.env` or `os.Environ`.
4. In production cloud environments, the same SDK transparently resolves secrets from AWS Secrets Manager, GCP Secret Manager, or HashiCorp Vault with zero code changes.

```text
+--------------------------------------+     0600 Socket      +----------------------------+
| Application Process (Zero ENV Vars)  |   (LOCAL_PEERCRED)   | sec-agent Daemon           |
|   client := sec.NewClient("pay-api") | -------------------> | Scoped to "pay-api" only   |
|   key    := client.Get("api/token")  |                      +----------------------------+
|   [Private RAM Buffer -> Zero()]     |
+------------------+-------------------+
                   | (Production Fallback)
                   v
      +-------------------------+
      | AWS / GCP / Vault Cloud |
      +-------------------------+
```

</details>

**Planned Deliverables**:
- [ ] Formalize versioned Zero-ENV Unix IPC wire contract and profile-scoped SDK lease tokens.
- [ ] Release `sec-sdk-go` (native Go library with `SecretString.Zero()` and cloud fallback).
- [ ] Release `sec-sdk-node` (TypeScript/Node.js) and `sec-sdk-python` (PyPI).
- [ ] Release `sec-sdk-rust` (Rust crate with `zeroize` memory protection).

Illustrative Go SDK usage:

```go
client, err := sec.NewClient(sec.Config{Profile: "payment-api"})
if err != nil {
    log.Fatalf("connect failed: %v", err)
}
apiKey, err := client.Get("payment-api/api_token")
if err != nil {
    log.Fatalf("fetch failed: %v", err)
}
defer apiKey.Zero() // Zero-fill private RAM buffer immediately
```

---

### Phase B: Ephemeral Cloud & Container Leases

- [ ] **Short-Lived Cloud IAM Sessions (`sec aws login`, `sec gcp auth`, `sec azure login`)**: Keep long-lived root/bootstrap keys sealed in Touch ID storage and vend short-lived (1h) STS/OIDC session tokens directly into child process memory.
- [ ] **Container & Local Kubernetes Socket Injection (`sec docker run`)**: Ephemerally mount scoped secret pipes or sockets into local Docker, `kind`, and `k3d` containers without baking secrets into image layers or `docker inspect` env dumps.

---

### Phase C: Zero-Trust P2P Team Sharing & GitOps Envelopes

- [ ] **Peer-to-Peer Asymmetric Sharing (`sec share export` / `sec share import`)**: Local developer identity keypairs (`sec keygen`) to wrap individual secrets directly to a teammate's public key—eliminating Slack/email credential handoffs.
- [ ] **Repository-Bound Multi-Slot GitOps Envelopes (`.sec/vault.enc`)**: Commit encrypted team development vaults in Git with per-developer hardware/key slots so teammates unlock repo dev secrets with a single Touch ID tap after `git clone`.

---

### Phase D: Post-Quantum Cryptography (PQC) Hybrid Slot Readiness

AES-256-GCM already provides 128 bits of post-quantum security against Grover's search algorithm, and `sec-agent`'s CLI, IPC, and `.secrc` layers are strictly decoupled from `internal/crypto/`.

- [ ] **NIST ML-KEM (Kyber) Hybrid Wrapping Slots**: Introduce an optional hybrid classical + ML-KEM key-encapsulation slot for P2P sharing and future v3.0 vault envelopes inside `internal/crypto/` without breaking existing CLI flags, workflows, or AI skills.

---

### Phase E: Enterprise Telemetry & Compliance Hooks

- [ ] **Structured Audit Forwarding (OpenTelemetry / SIEM)**: Opt-in local audit log forwarder for `audit.log` and `operations.log` schemas (`schemas/audit_log.schema.json`, `schemas/operations_log.schema.json`) with strict zero-secret redaction guarantees.
- [ ] **Policy-as-Code Workspace Rules**: Declarative `.secrc` policy checks enforcing mandatory expiration windows, minimum entropy, and Slot 1 enrollment before CI or production operations.
