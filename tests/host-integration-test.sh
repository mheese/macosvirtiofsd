#!/usr/bin/env bash
# host-integration-test.sh — Run from the macOS host after guest-integration-test.sh.
#
# Usage:
#   ./host-integration-test.sh /path/to/shared/dir [--trusted]
#
# Without --trusted: verifies default (xattr) mode expectations.
# With --trusted:    also verifies trusted mapping mode host-side state.
#
# Verifies that the host filesystem stores xattrs in the expected remapped
# format and that internal virtiofs xattrs are correct.

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BOLD='\033[1m'
RESET='\033[0m'

PASS=0
FAIL=0
SKIP=0

pass() { ((++PASS)); echo -e "  ${GREEN}PASS${RESET}: $1"; }
fail() { ((++FAIL)); echo -e "  ${RED}FAIL${RESET}: $1"; }
skip() { ((++SKIP)); echo -e "  ${YELLOW}SKIP${RESET}: $1"; }

cleanup() {
    rm -rf "$TEST_DIR" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Args & prerequisites
# ---------------------------------------------------------------------------

SHARED=""
TRUSTED=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --trusted)
            TRUSTED=true
            shift
            ;;
        *)
            SHARED="$1"
            shift
            ;;
    esac
done

if [[ -z "$SHARED" ]]; then
    echo "Usage: $0 <shared-dir-path> [--trusted]"
    exit 1
fi

if [[ ! -d "$SHARED" ]]; then
    echo "Error: $SHARED is not a directory"
    exit 1
fi

if [[ "$(uname)" != "Darwin" ]]; then
    echo "Error: this script must be run on macOS"
    exit 1
fi

# Find the test directory created by the guest script
GUEST_TEST_DIRS=("$SHARED"/.virtiofs-test-*)
if [[ ${#GUEST_TEST_DIRS[@]} -eq 0 || ! -d "${GUEST_TEST_DIRS[0]}" ]]; then
    echo "Warning: no guest test directory found (.virtiofs-test-*)."
    echo "Creating test files directly for host-only verification."
    TEST_DIR="$SHARED/.virtiofs-host-test-$$"
    mkdir -p "$TEST_DIR"
    HOST_ONLY=true
    trap cleanup EXIT
else
    TEST_DIR="${GUEST_TEST_DIRS[-1]}"
    HOST_ONLY=false
    echo "Using guest test directory: $TEST_DIR"
fi

echo -e "${BOLD}=== virtiofs integration tests (host) ===${RESET}"
echo "Test directory: $TEST_DIR"
if [[ "$TRUSTED" == "true" ]]; then
    echo "Trusted mapping mode"
else
    echo "Default (xattr) permission mode"
fi
echo

# Helper: check if a file has a specific xattr
has_xattr() {
    xattr -l "$1" 2>/dev/null | grep -q "$2"
}

# Helper: get xattr value
get_xattr() {
    xattr -p "$2" "$1" 2>/dev/null
}

# Helper: list all xattr names on a file
list_xattrs() {
    xattr "$1" 2>/dev/null
}

# ---------------------------------------------------------------------------
# 1. Verify remapped xattr storage (requires guest test files)
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Remapped xattr storage ---${RESET}"

if [[ "$HOST_ONLY" == "true" ]]; then
    skip "remapped xattr tests (no guest test files)"
    echo
else
    XATTR_FILE="$TEST_DIR/xattr-test"

    if [[ ! -f "$XATTR_FILE" ]]; then
        skip "xattr-test file not found"
    else
        attrs=$(list_xattrs "$XATTR_FILE")

        # Remapped xattrs should exist with prefix
        if echo "$attrs" | grep -q 'user.virtiofs.xattr.security.selinux'; then
            pass "security.selinux stored as user.virtiofs.xattr.security.selinux"
        else
            fail "security.selinux not found in remapped form"
        fi

        if echo "$attrs" | grep -q 'user.virtiofs.xattr.trusted.testattr'; then
            pass "trusted.testattr stored as user.virtiofs.xattr.trusted.testattr"
        else
            fail "trusted.testattr not found in remapped form"
        fi

        if echo "$attrs" | grep -q 'user.virtiofs.xattr.user.mytest'; then
            pass "user.mytest stored as user.virtiofs.xattr.user.mytest"
        else
            fail "user.mytest not found in remapped form"
        fi

        # Raw Linux namespace xattrs should NOT exist on host
        if echo "$attrs" | grep -qE '^security\.' ; then
            fail "raw security.* xattr found on host (should be remapped)"
        else
            pass "no raw security.* xattrs on host"
        fi

        if echo "$attrs" | grep -qE '^trusted\.' ; then
            fail "raw trusted.* xattr found on host (should be remapped)"
        else
            pass "no raw trusted.* xattrs on host"
        fi

        # Verify xattr value integrity
        val=$(get_xattr "$XATTR_FILE" "user.virtiofs.xattr.security.selinux" 2>/dev/null || true)
        if [[ "$val" == "unconfined_t" ]]; then
            pass "security.selinux value integrity preserved"
        else
            # security.selinux might have been removed by later tests, check if
            # the file still has it
            if echo "$attrs" | grep -q 'user.virtiofs.xattr.security.selinux'; then
                fail "security.selinux value mismatch: expected 'unconfined_t', got '$val'"
            else
                skip "security.selinux was removed by guest test (expected)"
            fi
        fi

        val=$(get_xattr "$XATTR_FILE" "user.virtiofs.xattr.trusted.testattr" 2>/dev/null || true)
        if [[ "$val" == "trusted_val" ]]; then
            pass "trusted.testattr value integrity preserved"
        else
            fail "trusted.testattr value mismatch: expected 'trusted_val', got '$val'"
        fi
    fi

    echo
fi

# ---------------------------------------------------------------------------
# 2. Verify stat override xattr (new key)
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Stat override xattr ---${RESET}"

if [[ "$HOST_ONLY" == "true" ]]; then
    skip "stat override tests (no guest test files)"
    echo
else
    PERM_FILE="$TEST_DIR/perm-test"

    if [[ ! -f "$PERM_FILE" ]]; then
        skip "perm-test file not found"
    else
        attrs=$(list_xattrs "$PERM_FILE")

        if echo "$attrs" | grep -q 'user.virtiofs.stat'; then
            pass "user.virtiofs.stat exists on permission-managed file"
        else
            fail "user.virtiofs.stat missing on permission-managed file"
        fi

        # Read the stat xattr value format: uid:gid:mode_octal
        val=$(get_xattr "$PERM_FILE" "user.virtiofs.stat" 2>/dev/null || true)
        if [[ -n "$val" ]]; then
            # Validate format: should match N:N:0NNN or x:x:x patterns
            if echo "$val" | grep -qE '^[0-9x]+:[0-9x]+:(0[0-7]+|x)$'; then
                pass "user.virtiofs.stat format valid: $val"
            else
                fail "user.virtiofs.stat format invalid: $val"
            fi
        else
            fail "user.virtiofs.stat value is empty"
        fi

        # Host file should have restrictive permissions (0600 for files)
        host_mode=$(stat -f '%Lp' "$PERM_FILE")
        if [[ "$host_mode" == "600" || "$host_mode" == "700" ]]; then
            pass "host file has restrictive permissions: $host_mode"
        else
            # Could be in trusted mapping mode where direct perms are used
            skip "host permissions are $host_mode (may be trusted mapping mode)"
        fi
    fi

    PERM_DIR="$TEST_DIR/perm-dir"
    if [[ ! -d "$PERM_DIR" ]]; then
        skip "perm-dir not found"
    else
        host_mode=$(stat -f '%Lp' "$PERM_DIR")
        if [[ "$host_mode" == "700" ]]; then
            pass "host directory has restrictive permissions: $host_mode"
        else
            skip "host directory permissions are $host_mode (may be trusted mapping mode)"
        fi
    fi

    echo
fi

# ---------------------------------------------------------------------------
# 3. Host-side permission verification
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Host-side permissions ---${RESET}"

if [[ "$HOST_ONLY" == "true" ]]; then
    skip "permission tests (no guest test files)"
    echo
else
    # In default (xattr) mode, host files should have restrictive permissions.
    # In trusted mode, files owned by the trusted identity have real permissions,
    # while non-trusted files still have restrictive permissions.

    OWN_XATTR="$TEST_DIR/own-xattr"
    if [[ -f "$OWN_XATTR" ]]; then
        host_mode=$(stat -f '%Lp' "$OWN_XATTR")
        if [[ "$TRUSTED" == "true" ]]; then
            # Non-trusted identity file — should have restrictive host perms
            if [[ "$host_mode" == "600" ]]; then
                pass "non-trusted file has restrictive host permissions: $host_mode"
            else
                fail "non-trusted file: expected host mode 600, got $host_mode"
            fi
        else
            # Default mode — all files have restrictive host perms
            if [[ "$host_mode" == "600" ]]; then
                pass "xattr mode file has restrictive host permissions: $host_mode"
            else
                fail "xattr mode file: expected host mode 600, got $host_mode"
            fi
        fi

        # Verify stat xattr exists
        if xattr "$OWN_XATTR" 2>/dev/null | grep -q 'user.virtiofs.stat'; then
            pass "non-trusted file has user.virtiofs.stat xattr"
        else
            fail "non-trusted file missing user.virtiofs.stat xattr"
        fi
    else
        skip "own-xattr file not found"
    fi

    OWN_XATTR_DIR="$TEST_DIR/own-xattr-dir"
    if [[ -d "$OWN_XATTR_DIR" ]]; then
        host_mode=$(stat -f '%Lp' "$OWN_XATTR_DIR")
        if [[ "$host_mode" == "700" ]]; then
            pass "xattr mode directory has restrictive host permissions: $host_mode"
        else
            fail "xattr mode directory: expected host mode 700, got $host_mode"
        fi
    else
        skip "own-xattr-dir not found"
    fi

    # Trusted mode: verify trusted-identity files
    if [[ "$TRUSTED" == "true" ]]; then
        OWN_TRUSTED="$TEST_DIR/own-trusted"
        if [[ -f "$OWN_TRUSTED" ]]; then
            host_mode=$(stat -f '%Lp' "$OWN_TRUSTED")
            # Trusted files get real host permissions, not restrictive
            if [[ "$host_mode" != "600" ]]; then
                pass "trusted file has real host permissions: $host_mode"
            else
                fail "trusted file still has restrictive permissions: $host_mode"
            fi

            # Trusted files should NOT have stat xattr (they use direct mode)
            if xattr "$OWN_TRUSTED" 2>/dev/null | grep -q 'user.virtiofs.stat'; then
                fail "trusted file has user.virtiofs.stat (should be in direct mode)"
            else
                pass "trusted file has no user.virtiofs.stat (direct mode)"
            fi
        else
            skip "own-trusted file not found"
        fi

        OWN_TRUSTED_DIR="$TEST_DIR/own-trusted-dir"
        if [[ -d "$OWN_TRUSTED_DIR" ]]; then
            host_mode=$(stat -f '%Lp' "$OWN_TRUSTED_DIR")
            if [[ "$host_mode" != "700" || "$host_mode" == "750" ]]; then
                pass "trusted directory has real host permissions: $host_mode"
            else
                # 700 could be either restrictive or real — ambiguous
                skip "trusted directory mode is $host_mode (ambiguous)"
            fi
        else
            skip "own-trusted-dir not found"
        fi

        # Transition file: after moving from trusted to non-trusted and back
        OWN_TRANSITION="$TEST_DIR/own-transition"
        if [[ -f "$OWN_TRANSITION" ]]; then
            # Should be back in direct mode (trusted identity)
            if xattr "$OWN_TRANSITION" 2>/dev/null | grep -q 'user.virtiofs.stat'; then
                fail "transition file has user.virtiofs.stat (should be in direct mode after chown back to trusted)"
            else
                pass "transition file in direct mode after returning to trusted identity"
            fi
        else
            skip "own-transition file not found"
        fi
    fi

    echo
fi

# ---------------------------------------------------------------------------
# 4. Backward compatibility (legacy xattr key)
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Backward compatibility ---${RESET}"

LEGACY_FILE="$TEST_DIR/legacy-compat-test"
touch "$LEGACY_FILE"

# Write legacy xattr directly on host
xattr -w user.containers.override_stat "1234:5678:0755" "$LEGACY_FILE" 2>/dev/null
if [[ $? -eq 0 ]]; then
    pass "legacy xattr user.containers.override_stat written on host"
    echo
    echo -e "  ${YELLOW}NOTE${RESET}: To complete this test, run from the guest:"
    echo "    stat -c '%u:%g %a' ${LEGACY_FILE#$SHARED}"
    echo "  Expected output: 1234:5678 755"
else
    fail "could not write legacy xattr on host"
fi

echo

# ---------------------------------------------------------------------------
# 5. Host-side write for guest read verification
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Host-side xattr for guest verification ---${RESET}"

HOSTWRITE_FILE="$TEST_DIR/host-written-xattr"
touch "$HOSTWRITE_FILE"

# Write a remapped xattr directly on host (simulating what the daemon does)
xattr -w user.virtiofs.xattr.user.host.written "host_value" "$HOSTWRITE_FILE" 2>/dev/null
if [[ $? -eq 0 ]]; then
    pass "host-side remapped xattr written"
    echo
    echo -e "  ${YELLOW}NOTE${RESET}: To verify from guest:"
    echo "    getfattr -n user.host.written --only-values ${HOSTWRITE_FILE#$SHARED}"
    echo "  Expected output: host_value"
else
    fail "could not write remapped xattr on host"
fi

echo

# ---------------------------------------------------------------------------
# 6. Verify no internal xattr leakage to files without overrides
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Clean file (no xattr leakage) ---${RESET}"

CLEAN_FILE="$TEST_DIR/clean-file"
touch "$CLEAN_FILE"

attrs=$(list_xattrs "$CLEAN_FILE" 2>/dev/null || true)
virtiofs_count=$(echo "$attrs" | grep -c 'user.virtiofs' || true)
if [[ "$virtiofs_count" -eq 0 ]]; then
    pass "newly created host file has no virtiofs xattrs"
else
    fail "newly created host file has unexpected virtiofs xattrs: $attrs"
fi

echo

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo -e "${BOLD}=== Results ===${RESET}"
echo -e "  ${GREEN}Passed${RESET}: $PASS"
echo -e "  ${RED}Failed${RESET}: $FAIL"
echo -e "  ${YELLOW}Skipped${RESET}: $SKIP"
echo

if [[ $FAIL -gt 0 ]]; then
    echo -e "${RED}SOME TESTS FAILED${RESET}"
    exit 1
else
    echo -e "${GREEN}ALL TESTS PASSED${RESET}"
    exit 0
fi
