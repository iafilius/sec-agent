#!/usr/bin/env bash
set -euo pipefail

echo "========================================================================"
echo "🛡️  sec-agent Pre-Release Privacy & Secret Leakage Audit (Fail-Closed)"
echo "========================================================================"

TARGET_DIR="${1:-publish}"
PRIVATE_BLOCKLIST="${SEC_PRIVACY_BLOCKLIST:-.private/privacy_blocklist.regex}"

ERRORS=0

echo "🔍 1. Checking for hardcoded local user home paths (/Users/ or /home/)..."
# Allow only explicit generic documentation & synthetic unit-test placeholders
FOUND_PATHS=$(grep -rnEI "(/Users/|/home/)[a-zA-Z0-9._-]+" "$TARGET_DIR" \
    --exclude-dir=".git" --exclude-dir=".logs" --exclude-dir=".private" --exclude="privacy_audit.sh" --binary-files=without-match \
    | grep -Ev "(/Users/(username|user|alice|dev|you|example|backupuser|test|secretuser|exampleuser|<[a-zA-Z0-9_-]+>)|/home/(user|username|alice|dev|you|example|backupuser|test|secretuser|exampleuser|<[a-zA-Z0-9_-]+>))(/[^a-zA-Z0-9._-]|[^a-zA-Z0-9._-]|$)" || true)

if [ -n "$FOUND_PATHS" ]; then
    echo "❌ PRIVACY VIOLATION: Found hardcoded non-placeholder user home path in publish files:"
    echo "$FOUND_PATHS"
    ERRORS=$((ERRORS + 1))
else
    echo "✅ No hardcoded user home paths found."
fi

echo "🔍 2. Checking for local file:// filesystem URIs..."
FOUND_FILE_URI=$(grep -rnEI "file:///" "$TARGET_DIR" \
    --exclude-dir=".git" --exclude-dir=".logs" --exclude-dir=".private" --exclude="privacy_audit.sh" --binary-files=without-match || true)
if [ -n "$FOUND_FILE_URI" ]; then
    echo "❌ PRIVACY VIOLATION: Found local file:/// URI in publish files:"
    echo "$FOUND_FILE_URI"
    ERRORS=$((ERRORS + 1))
else
    echo "✅ No local file:/// URIs found."
fi

echo "🔍 3. Checking for unredacted RSA/Ed25519 private key blocks (outside unit tests)..."
FOUND_SSH_KEY=$(grep -rnE "BEGIN (OPENSSH|RSA|EC|DSA) PRIVATE KEY" "$TARGET_DIR" \
    --exclude-dir=".git" --exclude-dir=".private" --exclude="*_test.go" --exclude="privacy_audit.sh" --binary-files=without-match || true)
if [ -n "$FOUND_SSH_KEY" ]; then
    echo "❌ PRIVACY VIOLATION: Found unredacted private key block:"
    echo "$FOUND_SSH_KEY"
    ERRORS=$((ERRORS + 1))
else
    echo "✅ No private key blocks found."
fi

echo "🔍 4. Checking for GitHub Push Protection & cloud token prefixes (sk_live_, ghp_, AKIA...)..."
FOUND_GH_PP=$(grep -rnE "sk_live_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}" "$TARGET_DIR" \
    --exclude-dir=".git" --exclude-dir=".private" --exclude="privacy_audit.sh" --binary-files=without-match \
    | grep -v "AKIAIOSFODNN7EXAMPLE" || true)
if [ -n "$FOUND_GH_PP" ]; then
    echo "❌ PRIVACY VIOLATION: Found sensitive token prefix in publish files:"
    echo "$FOUND_GH_PP"
    ERRORS=$((ERRORS + 1))
else
    echo "✅ No sensitive token prefixes found."
fi

echo "🔍 5. Checking for prohibited internal files, private dirs, or stray compiled binaries..."
FOUND_INTERNAL=$(find "$TARGET_DIR" -maxdepth 4 \
    \( -path "*/docs/internal" -o -path "*/.private" -o -path "*/_CodeSignature" \
       -o -name "RFC_*.md" -o -name "medium_article_*" -o -name "publishing_and_development_workflows.md" -o -name "SEC_TOOL_FEEDBACK.md" \
       -o -path "$TARGET_DIR/gui" -o -path "$TARGET_DIR/main" \) \
    2>/dev/null || true)
if [ -n "$FOUND_INTERNAL" ]; then
    echo "❌ PRIVACY VIOLATION: Found prohibited internal file or compiled binary in target tree:"
    echo "$FOUND_INTERNAL"
    ERRORS=$((ERRORS + 1))
else
    echo "✅ No prohibited internal files or stray compiled binaries found."
fi

echo "🔍 6. Checking private workspace blocklist ($PRIVATE_BLOCKLIST)..."
if [ -f "$PRIVATE_BLOCKLIST" ]; then
    PATTERNS=$(grep -Ev '^\s*(#|$)' "$PRIVATE_BLOCKLIST" | paste -sd '|' - || true)
    if [ -n "$PATTERNS" ]; then
        FOUND_PRIVATE=$(grep -rniE "$PATTERNS" "$TARGET_DIR" \
            --exclude-dir=".git" --exclude-dir=".logs" --exclude-dir=".private" --exclude="privacy_audit.sh" --binary-files=without-match || true)
        if [ -n "$FOUND_PRIVATE" ]; then
            echo "❌ PRIVACY VIOLATION: Found private blocklist match in target files:"
            echo "$FOUND_PRIVATE"
            ERRORS=$((ERRORS + 1))
        else
            echo "✅ Zero matches against private workspace blocklist."
        fi
    else
        echo "✅ Private blocklist is empty."
    fi
elif [ "$TARGET_DIR" = "publish" ]; then
    echo "❌ PRIVACY VIOLATION: Required private blocklist '$PRIVATE_BLOCKLIST' is missing when auditing 'publish'!"
    ERRORS=$((ERRORS + 1))
else
    echo "ℹ️  No local private blocklist present (standalone public checkout mode)."
fi

echo "========================================================================"
if [ "$ERRORS" -gt 0 ]; then
    echo "❌ AUDIT FAILED: $ERRORS privacy violation(s) detected. Release blocked!"
    exit 1
else
    echo "✨ AUDIT PASSED: 100% Privacy & Secret Isolation Clean!"
    exit 0
fi
