# Vault Design, Workspace Onboarding & Lock-In-Free Migration Guide (v2.24.0)

This guide defines the 3-phase methodology for designing secret taxonomies, isolating per-workspace vaults with `.secrc` Schema v2, integrating `sec-agent` (alias `sec`) into real engineering workflows without tool lock-in, and migrating cleanly between local workstations, CI/CD pipelines, and cloud secret managers.

> **Related Documentation**: [User Guide](user_guide.md) · [Operations & Parameter Guide](operations_and_parameter_guide.md) · [Disaster Recovery & Backups](disaster_recovery_and_backups.md) · [Architecture Overview](architecture/ARCHITECTURE.md)

---

## 1. Phase 1: Canonical Secret Taxonomy Design

Always design a clean, domain-oriented secret schema **before** populating a vault profile. Avoid flat root keys or tool-prefixed duplication.

### Key Naming Convention

Use relative, domain-driven paths with `snake_case` attributes:

```text
<domain>/<subsystem>/<attribute>
```

Example taxonomy inside an isolated `payment-api-dev` vault:

```text
payment-api/
  ├── base_url
  ├── api_token
  └── webhook_signing_secret
database/
  ├── primary_url
  └── primary_password
cloud-infra/
  ├── deploy_role_arn
  └── state_bucket_key
ssh/
  ├── bastion/
  │   ├── private_key
  │   └── host_fingerprint
  └── shared/
      └── fleet_admin/
          └── private_key
```

### Anti-Patterns to Avoid

* **Tool-Prefixed Duplication**: Storing `terraform/api_token` alongside `payment-api/api_token`. Model the underlying system domain, not the consuming CLI.
* **Flat Root Keys**: Storing bare `token` or `password` without domain context.
* **Double-Scoping**: Repeating the profile name inside key paths (e.g., storing `acme-dev/payment-api/api_token` inside `secrets_acme-dev.enc`). Keep `"prefix": ""` in `.secrc` so keys stay clean and portable across environments (`acme-dev`, `acme-staging`, `acme-prod`).

---

## 2. Phase 2: Per-Workspace Vault Isolation (`.secrc` Schema v2)

Never store project credentials in the `default` profile. Provision dedicated Dual-Slot profile vaults per project and deployment tier:

```bash
# Provision dedicated Dual-Slot vaults (reusing your master 24-word BIP39 seed safely)
sec profile new acme-dev --reuse-seed --summary "Acme local development secrets"
sec profile new acme-staging --reuse-seed --summary "Acme staging secrets"
sec profile new acme-prod --reuse-seed --summary "Acme production secrets"

# Tag environment safety tiers
sec profile set-env dev --profile acme-dev
sec profile set-env staging --profile acme-staging
sec profile set-env prod --profile acme-prod
```

Commit a Schema v2 `.secrc` file (containing zero secrets) to the repository root:

```json
{
  "version": 2,
  "default": "dev",
  "prefix": "",
  "environments": {
    "dev": {
      "profile": "acme-dev",
      "tier": "dev",
      "ttl": "12h",
      "auto_extend": true
    },
    "staging": {
      "profile": "acme-staging",
      "tier": "staging"
    },
    "prod": {
      "profile": "acme-prod",
      "tier": "prod"
    }
  }
}
```

Verify resolution and switch environments strictly in shell memory (zero disk writes):

```bash
sec which
sec env ls
eval $(sec use staging)
eval $(sec use --clear)
```

---

## 3. Phase 3: Hygienic Onboarding & Cleanup Checklist

When migrating an existing project from `.env` files or legacy unisolated profiles:

1. **Scan for Plaintext Leaks First**:
   ```bash
   sec scan .
   ```
2. **Import `.env` Files & Sanitize Disk Placeholders**:
   ```bash
   sec migrate-local .env --prefix "" --profile acme-dev
   ```
   `sec migrate-local` imports every key into `acme-dev` and replaces disk values with `"<migrated_to_sec>"`.
3. **Move Legacy Keys Out of `default` Profile in Memory**:
   ```bash
   sec copy legacy/payment_token payment-api/api_token --from-profile default --to-profile acme-dev
   sec --profile default rm legacy/ --prefix --permanent
   ```
4. **Clean Up Legacy Snapshots & Orphaned Sockets**:
   ```bash
   sec cleanup --dry-run
   sec cleanup
   ```
5. **Install Pre-Commit Protection & Audit Git History**:
   ```bash
   sec githook install
   ```
   > [!CAUTION]
   > Sanitizing `.env` on disk does **not** remove credentials previously committed to Git history. Rotate any previously committed credentials immediately and scrub history with `git filter-repo --path .env --invert-paths --force` before force-pushing.
6. **Verify & Export a Portable Recovery Snapshot**:
   ```bash
   sec --profile acme-dev ls --incomplete
   sec --profile acme-dev status
   sec --profile acme-dev backup export ~/acme-dev_backup.kdbx
   ```

---

## 4. Workspace Integration Patterns

### 4.1. Kubernetes & Helm Deployments (`--temp-file`)

Instead of leaving plaintext kubeconfigs or secret YAML templates on disk, materialize ephemeral `0600` credential files that are zero-filled and shredded automatically on process exit or signal:

```bash
sec run --profile acme-staging \
  --temp-file KUBECONFIG=cloud-infra/staging_kubeconfig \
  --redact -- helm upgrade --install payment-api ./charts/payment-api
```

Application scripts read standard environment variables (`os.getenv("DATABASE_PRIMARY_PASSWORD")`), staying 100% decoupled from `sec-agent`.

### 4.2. Terraform & Go Acceptance Tests (`sec run --redact`)

Run integration and acceptance test suites with scoped keys and real-time output redaction:

```bash
TF_ACC=1 sec run --profile acme-dev \
  --allow-keys PAYMENT_API_BASE_URL,PAYMENT_API_API_TOKEN \
  --redact -- go test -v ./...
```

### 4.3. Network Devices & Remote Infrastructure (Pure-Go `sec ssh`)

Eliminate legacy `sshpass` wrappers and plaintext `~/.ssh/id_*` private keys completely by using `sec-agent`'s native pure-Go SSH client (`golang.org/x/crypto/ssh`):

```bash
# Ingest private key directly into the vault, shred the disk key + .pub, and sanitize known_hosts
sec ssh import-key edge-01 ~/.ssh/id_ed25519_edge --shred
sec ssh init edge-01 --host 10.10.0.1 --user admin --key-secret ssh/edge-01/private_key

# Run remote commands with zero disk keys and vault-pinned TOFU host keys
sec ssh edge-01 --tofu -- "uname -a"

# Or inject a vault-stored SSH key into an ephemeral in-memory agent for git/ansible
sec run --ssh-key-secret ssh/edge-01/private_key -- ansible-playbook site.yml
```

### 4.4. Dotenv Placeholder Override Pattern

Standard dotenv loaders (`dotenv` in Node.js, `python-dotenv`, `godotenv`, Ruby `dotenv`) do **not** overwrite environment variables that are already present in the process environment. Because `sec run` injects real values into RAM before the application starts, sanitized `.env` files containing `"<migrated_to_sec>"` work transparently with zero application code changes:

```bash
sec run --profile acme-dev --redact -- npm run dev
```

---

## 5. Lock-In-Free Compatibility Architecture

Your application code and CI/CD pipelines should never depend exclusively on macOS or `sec-agent`.

### 5.1. Abstract Secret Loader Wrapper (`get_secret.sh`)

Use a thin provider-agnostic loader when scripts must run identically on local macOS workstations, Linux CI runners, and cloud VMs:

```bash
#!/usr/bin/env bash
set -euo pipefail

get_secret() {
  local path="$1"
  local env_var_name
  env_var_name="$(printf '%s' "$path" | tr '/-' '__' | tr '[:lower:]' '[:upper:]')"

  # 1. Process Environment (CI/CD runners, Kubernetes pods, or `sec run`)
  if [ -n "${!env_var_name:-}" ]; then
    printf '%s\n' "${!env_var_name}"
    return 0
  fi

  # 2. Local sec-agent Daemon (macOS developer workstation)
  if command -v sec >/dev/null 2>&1 && sec status --quick >/dev/null 2>&1; then
    sec get "$path"
    return 0
  fi

  # 3. Cloud Secret Manager Fallback (AWS Secrets Manager example)
  if command -v aws >/dev/null 2>&1; then
    aws secretsmanager get-secret-value --secret-id "$path" --query SecretString --output text 2>/dev/null
    return $?
  fi

  printf 'Error: unable to resolve secret path "%s"\n' "$path" >&2
  return 1
}
```

### 5.2. Standard Open Exporters (Zero Vendor Lock-In)

Export your entire vault—or all profiles with envelope metadata—into standard open formats at any time:

```bash
# Portable KeePassXC (.kdbx) readable by KeePassXC, Bitwarden, and 1Password
sec backup export ~/my_backup.kdbx

# Structured JSON (single profile or all profiles with envelope metadata)
sec export --format json --envelope
sec export --all-profiles --format json

# Flat POSIX .env format
sec export --format env

# AWS Secrets Manager bulk-import JSON format
sec export --format aws

# Doppler bulk-upload JSON format
sec export --format doppler
```
