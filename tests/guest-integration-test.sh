#!/usr/bin/env bash
# guest-integration-test.sh — Run from inside the Linux guest VM.
#
# Usage:
#   sudo ./guest-integration-test.sh /path/to/shared/mount [--trusted GUEST_UID:GUEST_GID]
#
# Without --trusted: tests default (xattr) permission mode.
# With --trusted:    also tests trusted UID/GID mapping mode.
#                    GUEST_UID:GUEST_GID must match what the daemon was started with.
#
# After running this script, run host-integration-test.sh on macOS to verify
# host-side storage, then clean up the test directory manually.
#
# Must be run as root (many xattr namespaces require CAP_SYS_ADMIN).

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

# ---------------------------------------------------------------------------
# Args & prerequisites
# ---------------------------------------------------------------------------

TRUSTED_UID=""
TRUSTED_GID=""
SHARED=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --trusted)
            if [[ $# -lt 2 ]]; then
                echo "Error: --trusted requires UID:GID argument"
                exit 1
            fi
            TRUSTED_UID="${2%%:*}"
            TRUSTED_GID="${2##*:}"
            shift 2
            ;;
        *)
            SHARED="$1"
            shift
            ;;
    esac
done

if [[ -z "$SHARED" ]]; then
    echo "Usage: sudo $0 <shared-mount-path> [--trusted GUEST_UID:GUEST_GID]"
    exit 1
fi

if [[ ! -d "$SHARED" ]]; then
    echo "Error: $SHARED is not a directory"
    exit 1
fi

if [[ $(id -u) -ne 0 ]]; then
    echo "Error: must be run as root (security.* and trusted.* require CAP_SYS_ADMIN)"
    exit 1
fi

for cmd in setfattr getfattr setcap getcap; do
    if ! command -v "$cmd" &>/dev/null; then
        echo "Error: $cmd not found. Install attr and libcap packages."
        exit 1
    fi
done

TEST_DIR="$SHARED/.virtiofs-test-$$"
mkdir -p "$TEST_DIR"

echo -e "${BOLD}=== virtiofs integration tests (guest) ===${RESET}"
echo "Test directory: $TEST_DIR"
if [[ -n "$TRUSTED_UID" ]]; then
    echo "Trusted mapping mode: $TRUSTED_UID:$TRUSTED_GID"
else
    echo "Default (xattr) permission mode"
fi
echo

# ---------------------------------------------------------------------------
# 1. Xattr namespace remapping
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Xattr namespace remapping ---${RESET}"

touch "$TEST_DIR/xattr-test"

# security.selinux
setfattr -n security.selinux -v "unconfined_t" "$TEST_DIR/xattr-test"
val=$(getfattr -n security.selinux --only-values "$TEST_DIR/xattr-test" 2>/dev/null)
if [[ "$val" == "unconfined_t" ]]; then
    pass "security.selinux set and read back"
else
    fail "security.selinux: expected 'unconfined_t', got '$val'"
fi

# security.capability via setcap
setcap cap_net_raw+ep "$TEST_DIR/xattr-test"
if getfattr -n security.capability "$TEST_DIR/xattr-test" &>/dev/null; then
    pass "security.capability set via setcap and readable"
else
    fail "security.capability not readable after setcap"
fi

# trusted.*
setfattr -n trusted.testattr -v "trusted_val" "$TEST_DIR/xattr-test"
val=$(getfattr -n trusted.testattr --only-values "$TEST_DIR/xattr-test" 2>/dev/null)
if [[ "$val" == "trusted_val" ]]; then
    pass "trusted.testattr set and read back"
else
    fail "trusted.testattr: expected 'trusted_val', got '$val'"
fi

# user.*
# Use a non-root user's file for user.* test (user.* works without root)
setfattr -n user.mytest -v "user_val" "$TEST_DIR/xattr-test"
val=$(getfattr -n user.mytest --only-values "$TEST_DIR/xattr-test" 2>/dev/null)
if [[ "$val" == "user_val" ]]; then
    pass "user.mytest set and read back"
else
    fail "user.mytest: expected 'user_val', got '$val'"
fi

echo

# ---------------------------------------------------------------------------
# 2. listxattr correctness
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- listxattr correctness ---${RESET}"

listed=$(getfattr -d -m '.*' "$TEST_DIR/xattr-test" 2>/dev/null)

# Should contain guest names
if echo "$listed" | grep -q 'security.selinux='; then
    pass "listxattr shows security.selinux"
else
    fail "listxattr missing security.selinux"
fi

if echo "$listed" | grep -q 'security.capability='; then
    pass "listxattr shows security.capability"
else
    fail "listxattr missing security.capability"
fi

if echo "$listed" | grep -q 'trusted.testattr='; then
    pass "listxattr shows trusted.testattr"
else
    fail "listxattr missing trusted.testattr"
fi

if echo "$listed" | grep -q 'user.mytest='; then
    pass "listxattr shows user.mytest"
else
    fail "listxattr missing user.mytest"
fi

# Should NOT contain internal/remapped names
if echo "$listed" | grep -q 'user\.virtiofs\.'; then
    fail "listxattr leaks user.virtiofs.* internal names"
else
    pass "listxattr does not leak user.virtiofs.* names"
fi

if echo "$listed" | grep -q 'user\.containers\.'; then
    fail "listxattr leaks user.containers.* legacy names"
else
    pass "listxattr does not leak user.containers.* names"
fi

if echo "$listed" | grep -q 'com\.apple\.'; then
    fail "listxattr leaks com.apple.* host-native names"
else
    pass "listxattr does not leak com.apple.* names"
fi

echo

# ---------------------------------------------------------------------------
# 3. removexattr
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- removexattr ---${RESET}"

touch "$TEST_DIR/remove-test"
setfattr -n security.selinux -v "to_remove" "$TEST_DIR/remove-test"
setfattr -x security.selinux "$TEST_DIR/remove-test"
if getfattr -n security.selinux "$TEST_DIR/remove-test" &>/dev/null; then
    fail "security.selinux still exists after removexattr"
else
    pass "security.selinux removed successfully"
fi

setfattr -n user.removeme -v "bye" "$TEST_DIR/remove-test"
setfattr -x user.removeme "$TEST_DIR/remove-test"
if getfattr -n user.removeme "$TEST_DIR/remove-test" &>/dev/null; then
    fail "user.removeme still exists after removexattr"
else
    pass "user.removeme removed successfully"
fi

echo

# ---------------------------------------------------------------------------
# 4. Defense-in-depth guards
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Defense-in-depth guards ---${RESET}"

touch "$TEST_DIR/guard-test"

# user.virtiofs.stat
if setfattr -n user.virtiofs.stat -v "evil" "$TEST_DIR/guard-test" 2>/dev/null; then
    fail "guest was able to set user.virtiofs.stat"
else
    pass "user.virtiofs.stat blocked (Permission denied)"
fi

# user.virtiofs.xattr.foo
if setfattr -n user.virtiofs.xattr.foo -v "evil" "$TEST_DIR/guard-test" 2>/dev/null; then
    fail "guest was able to set user.virtiofs.xattr.foo"
else
    pass "user.virtiofs.xattr.foo blocked (Permission denied)"
fi

# Legacy key
if setfattr -n user.containers.override_stat -v "evil" "$TEST_DIR/guard-test" 2>/dev/null; then
    fail "guest was able to set user.containers.override_stat"
else
    pass "user.containers.override_stat blocked (Permission denied)"
fi

echo

# ---------------------------------------------------------------------------
# 5. kill_priv — capability stripping on write
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- kill_priv (capability stripping on write) ---${RESET}"

touch "$TEST_DIR/killpriv-test"
setcap cap_net_raw+ep "$TEST_DIR/killpriv-test"

# Note: capability/suid/sgid stripping on write depends on the kernel sending
# FUSE_WRITE_KILL_SUIDGID, which varies by kernel version and write pattern.
# Truncate-based stripping is unconditional and always works.
if ! getfattr -n security.capability "$TEST_DIR/killpriv-test" &>/dev/null; then
    fail "setcap didn't set security.capability"
else
    echo "data" >> "$TEST_DIR/killpriv-test"
    if getfattr -n security.capability "$TEST_DIR/killpriv-test" &>/dev/null; then
        skip "security.capability not stripped after write (kernel may not send KILL_SUIDGID)"
    else
        pass "security.capability stripped after write (kill_priv)"
    fi
fi

# Capability stripping on truncate
setcap cap_net_raw+ep "$TEST_DIR/killpriv-test"
truncate -s 0 "$TEST_DIR/killpriv-test"
if getfattr -n security.capability "$TEST_DIR/killpriv-test" &>/dev/null; then
    fail "security.capability not stripped after truncate"
else
    pass "security.capability stripped after truncate"
fi

echo

# ---------------------------------------------------------------------------
# 6. Permission mapping — basics (both modes)
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Permission mapping (basics) ---${RESET}"

touch "$TEST_DIR/perm-test"

# chmod
chmod 755 "$TEST_DIR/perm-test"
mode=$(stat -c '%a' "$TEST_DIR/perm-test")
if [[ "$mode" == "755" ]]; then
    pass "chmod 755 reflected correctly"
else
    fail "chmod 755: expected 755, got $mode"
fi

chmod 644 "$TEST_DIR/perm-test"
mode=$(stat -c '%a' "$TEST_DIR/perm-test")
if [[ "$mode" == "644" ]]; then
    pass "chmod 644 reflected correctly"
else
    fail "chmod 644: expected 644, got $mode"
fi

chmod 600 "$TEST_DIR/perm-test"
mode=$(stat -c '%a' "$TEST_DIR/perm-test")
if [[ "$mode" == "600" ]]; then
    pass "chmod 600 reflected correctly"
else
    fail "chmod 600: expected 600, got $mode"
fi

# chown to various identities
chown 1000:1000 "$TEST_DIR/perm-test"
owner=$(stat -c '%u:%g' "$TEST_DIR/perm-test")
if [[ "$owner" == "1000:1000" ]]; then
    pass "chown 1000:1000 reflected correctly"
else
    fail "chown 1000:1000: expected 1000:1000, got $owner"
fi

chown 0:0 "$TEST_DIR/perm-test"
owner=$(stat -c '%u:%g' "$TEST_DIR/perm-test")
if [[ "$owner" == "0:0" ]]; then
    pass "chown 0:0 reflected correctly"
else
    fail "chown 0:0: expected 0:0, got $owner"
fi

chown 65534:65534 "$TEST_DIR/perm-test"
owner=$(stat -c '%u:%g' "$TEST_DIR/perm-test")
if [[ "$owner" == "65534:65534" ]]; then
    pass "chown nobody:nogroup reflected correctly"
else
    fail "chown 65534:65534: expected 65534:65534, got $owner"
fi

# mkdir permissions
mkdir -m 750 "$TEST_DIR/perm-dir"
mode=$(stat -c '%a' "$TEST_DIR/perm-dir")
if [[ "$mode" == "750" ]]; then
    pass "mkdir -m 750 reflected correctly"
else
    fail "mkdir -m 750: expected 750, got $mode"
fi

mkdir -m 700 "$TEST_DIR/perm-dir-700"
mode=$(stat -c '%a' "$TEST_DIR/perm-dir-700")
if [[ "$mode" == "700" ]]; then
    pass "mkdir -m 700 reflected correctly"
else
    fail "mkdir -m 700: expected 700, got $mode"
fi

echo

# ---------------------------------------------------------------------------
# 7. Ownership — default (xattr) mode
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Ownership: default (xattr) mode ---${RESET}"

# In default mode (or for non-trusted identities in trusted mode),
# ownership is virtual — stored in xattr, not on the host filesystem.

# Create file as root, chown to a non-trusted identity
touch "$TEST_DIR/own-xattr"
chown 2000:2000 "$TEST_DIR/own-xattr"
chmod 755 "$TEST_DIR/own-xattr"

owner=$(stat -c '%u:%g' "$TEST_DIR/own-xattr")
mode=$(stat -c '%a' "$TEST_DIR/own-xattr")
if [[ "$owner" == "2000:2000" && "$mode" == "755" ]]; then
    pass "non-trusted identity: virtual ownership 2000:2000 mode 755"
else
    fail "non-trusted identity: expected 2000:2000/755, got $owner/$mode"
fi

# Change ownership, verify mode is preserved
chown 3000:3000 "$TEST_DIR/own-xattr"
owner=$(stat -c '%u:%g' "$TEST_DIR/own-xattr")
mode=$(stat -c '%a' "$TEST_DIR/own-xattr")
if [[ "$owner" == "3000:3000" ]]; then
    pass "chown preserves virtual ownership"
else
    fail "chown: expected 3000:3000, got $owner"
fi

# chmod after chown, verify both preserved
chmod 700 "$TEST_DIR/own-xattr"
owner=$(stat -c '%u:%g' "$TEST_DIR/own-xattr")
mode=$(stat -c '%a' "$TEST_DIR/own-xattr")
if [[ "$owner" == "3000:3000" && "$mode" == "700" ]]; then
    pass "chmod after chown: both owner and mode preserved"
else
    fail "chmod after chown: expected 3000:3000/700, got $owner/$mode"
fi

# suid bit clearing on chown
chmod 4755 "$TEST_DIR/own-xattr"
mode=$(stat -c '%a' "$TEST_DIR/own-xattr")
if [[ "$mode" == "4755" ]]; then
    pass "suid bit set correctly"
else
    fail "suid set: expected 4755, got $mode"
fi
chown 2000:2000 "$TEST_DIR/own-xattr"
mode=$(stat -c '%a' "$TEST_DIR/own-xattr")
if [[ "$mode" == "755" ]]; then
    pass "suid bit cleared on chown"
else
    fail "suid clear on chown: expected 755, got $mode"
fi

# sgid bit clearing on chown
chmod 2755 "$TEST_DIR/own-xattr"
chown 3000:3000 "$TEST_DIR/own-xattr"
mode=$(stat -c '%a' "$TEST_DIR/own-xattr")
if [[ "$mode" == "755" ]]; then
    pass "sgid bit cleared on chown"
else
    fail "sgid clear on chown: expected 755, got $mode"
fi

# Directory ownership
mkdir "$TEST_DIR/own-xattr-dir"
chown 2000:2000 "$TEST_DIR/own-xattr-dir"
chmod 750 "$TEST_DIR/own-xattr-dir"
owner=$(stat -c '%u:%g' "$TEST_DIR/own-xattr-dir")
mode=$(stat -c '%a' "$TEST_DIR/own-xattr-dir")
if [[ "$owner" == "2000:2000" && "$mode" == "750" ]]; then
    pass "directory virtual ownership and mode"
else
    fail "directory ownership: expected 2000:2000/750, got $owner/$mode"
fi

echo

# ---------------------------------------------------------------------------
# 8. Ownership — trusted mapping mode
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Ownership: trusted mapping mode ---${RESET}"

if [[ -z "$TRUSTED_UID" ]]; then
    skip "trusted mapping tests (run with --trusted UID:GID to enable)"
    echo
else
    # Create file and assign to trusted identity
    touch "$TEST_DIR/own-trusted"
    chown "$TRUSTED_UID:$TRUSTED_GID" "$TEST_DIR/own-trusted"
    chmod 755 "$TEST_DIR/own-trusted"

    owner=$(stat -c '%u:%g' "$TEST_DIR/own-trusted")
    mode=$(stat -c '%a' "$TEST_DIR/own-trusted")
    if [[ "$owner" == "$TRUSTED_UID:$TRUSTED_GID" && "$mode" == "755" ]]; then
        pass "trusted identity: ownership $TRUSTED_UID:$TRUSTED_GID mode 755"
    else
        fail "trusted identity: expected $TRUSTED_UID:$TRUSTED_GID/755, got $owner/$mode"
    fi

    # chmod with trusted identity should be direct (real host chmod)
    chmod 644 "$TEST_DIR/own-trusted"
    mode=$(stat -c '%a' "$TEST_DIR/own-trusted")
    if [[ "$mode" == "644" ]]; then
        pass "trusted chmod 644 reflected correctly"
    else
        fail "trusted chmod: expected 644, got $mode"
    fi

    # Directory with trusted identity
    mkdir "$TEST_DIR/own-trusted-dir"
    chown "$TRUSTED_UID:$TRUSTED_GID" "$TEST_DIR/own-trusted-dir"
    chmod 750 "$TEST_DIR/own-trusted-dir"
    owner=$(stat -c '%u:%g' "$TEST_DIR/own-trusted-dir")
    mode=$(stat -c '%a' "$TEST_DIR/own-trusted-dir")
    if [[ "$owner" == "$TRUSTED_UID:$TRUSTED_GID" && "$mode" == "750" ]]; then
        pass "trusted directory ownership and mode"
    else
        fail "trusted directory: expected $TRUSTED_UID:$TRUSTED_GID/750, got $owner/$mode"
    fi

    # Transition: trusted -> non-trusted (should move to xattr mode)
    touch "$TEST_DIR/own-transition"
    chown "$TRUSTED_UID:$TRUSTED_GID" "$TEST_DIR/own-transition"
    chmod 755 "$TEST_DIR/own-transition"

    # Now chown to a non-trusted identity
    chown 5000:5000 "$TEST_DIR/own-transition"
    owner=$(stat -c '%u:%g' "$TEST_DIR/own-transition")
    if [[ "$owner" == "5000:5000" ]]; then
        pass "trusted->non-trusted transition: ownership changed to 5000:5000"
    else
        fail "trusted->non-trusted transition: expected 5000:5000, got $owner"
    fi

    # Mode should be preserved across transition
    mode=$(stat -c '%a' "$TEST_DIR/own-transition")
    if [[ "$mode" == "755" ]]; then
        pass "trusted->non-trusted transition: mode preserved as 755"
    else
        fail "trusted->non-trusted transition: expected mode 755, got $mode"
    fi

    # Transition: non-trusted -> trusted (should move to direct mode)
    chown "$TRUSTED_UID:$TRUSTED_GID" "$TEST_DIR/own-transition"
    owner=$(stat -c '%u:%g' "$TEST_DIR/own-transition")
    mode=$(stat -c '%a' "$TEST_DIR/own-transition")
    if [[ "$owner" == "$TRUSTED_UID:$TRUSTED_GID" ]]; then
        pass "non-trusted->trusted transition: ownership changed to $TRUSTED_UID:$TRUSTED_GID"
    else
        fail "non-trusted->trusted transition: expected $TRUSTED_UID:$TRUSTED_GID, got $owner"
    fi

    # File created by the trusted identity should have real host permissions
    # (no xattr override needed). Drop privileges to the trusted user to test.
    TRUSTED_USER=$(id -nu "$TRUSTED_UID" 2>/dev/null || true)
    if [[ -n "$TRUSTED_USER" ]]; then
        # Create a writable subdirectory for the trusted user
        mkdir -p "$TEST_DIR/trusted-create-test"
        chown "$TRUSTED_UID:$TRUSTED_GID" "$TEST_DIR/trusted-create-test"
        chmod 755 "$TEST_DIR/trusted-create-test"

        su -s /bin/sh "$TRUSTED_USER" -c "touch '$TEST_DIR/trusted-create-test/created-by-trusted'"
        if [[ -f "$TEST_DIR/trusted-create-test/created-by-trusted" ]]; then
            owner=$(stat -c '%u:%g' "$TEST_DIR/trusted-create-test/created-by-trusted")
            if [[ "$owner" == "$TRUSTED_UID:$TRUSTED_GID" ]]; then
                pass "file created by trusted user has correct ownership"
            else
                fail "file created by trusted user: expected $TRUSTED_UID:$TRUSTED_GID, got $owner"
            fi
        else
            fail "could not create file as trusted user $TRUSTED_USER"
        fi
    else
        skip "trusted UID $TRUSTED_UID does not map to a local user"
    fi

    # suid/sgid clearing on chown in trusted mode
    # Must chown to a different identity first so the subsequent chown
    # actually changes ownership (kernel may skip no-op chown).
    chown 9000:9000 "$TEST_DIR/own-trusted"
    chmod 4755 "$TEST_DIR/own-trusted"
    mode=$(stat -c '%a' "$TEST_DIR/own-trusted")
    if [[ "$mode" == "4755" ]]; then
        chown "$TRUSTED_UID:$TRUSTED_GID" "$TEST_DIR/own-trusted"
        mode=$(stat -c '%a' "$TEST_DIR/own-trusted")
        if [[ "$mode" == "755" ]]; then
            pass "suid cleared on chown in trusted mode"
        else
            fail "suid clear (trusted): expected 755, got $mode"
        fi
    else
        fail "suid set (trusted): expected 4755, got $mode"
    fi

    echo
fi

# ---------------------------------------------------------------------------
# 9. Symlink handling
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Symlink handling ---${RESET}"

touch "$TEST_DIR/symlink-target"
ln -s "$TEST_DIR/symlink-target" "$TEST_DIR/symlink-link"

chmod 755 "$TEST_DIR/symlink-target"
target_mode=$(stat -c '%a' "$TEST_DIR/symlink-target")
if [[ "$target_mode" == "755" ]]; then
    pass "symlink target permissions correct"
else
    fail "symlink target: expected 755, got $target_mode"
fi

chown 4000:4000 "$TEST_DIR/symlink-target"
owner=$(stat -c '%u:%g' "$TEST_DIR/symlink-target")
if [[ "$owner" == "4000:4000" ]]; then
    pass "symlink target ownership correct"
else
    fail "symlink target ownership: expected 4000:4000, got $owner"
fi

echo

# ---------------------------------------------------------------------------
# 10. Multiple xattrs on same file
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Multiple xattrs on same file ---${RESET}"

touch "$TEST_DIR/multi-xattr"
setfattr -n user.attr1 -v "val1" "$TEST_DIR/multi-xattr"
setfattr -n user.attr2 -v "val2" "$TEST_DIR/multi-xattr"
setfattr -n user.attr3 -v "val3" "$TEST_DIR/multi-xattr"
setfattr -n security.selinux -v "multi_ctx" "$TEST_DIR/multi-xattr"

v1=$(getfattr -n user.attr1 --only-values "$TEST_DIR/multi-xattr" 2>/dev/null)
v2=$(getfattr -n user.attr2 --only-values "$TEST_DIR/multi-xattr" 2>/dev/null)
v3=$(getfattr -n user.attr3 --only-values "$TEST_DIR/multi-xattr" 2>/dev/null)
vs=$(getfattr -n security.selinux --only-values "$TEST_DIR/multi-xattr" 2>/dev/null)

if [[ "$v1" == "val1" && "$v2" == "val2" && "$v3" == "val3" && "$vs" == "multi_ctx" ]]; then
    pass "multiple xattrs across namespaces on same file"
else
    fail "multiple xattrs: got attr1='$v1' attr2='$v2' attr3='$v3' selinux='$vs'"
fi

# Overwrite existing xattr
setfattr -n user.attr1 -v "updated" "$TEST_DIR/multi-xattr"
v1=$(getfattr -n user.attr1 --only-values "$TEST_DIR/multi-xattr" 2>/dev/null)
if [[ "$v1" == "updated" ]]; then
    pass "xattr overwrite works"
else
    fail "xattr overwrite: expected 'updated', got '$v1'"
fi

echo

# ---------------------------------------------------------------------------
# 11. Suid/sgid clearing on write and truncate
# ---------------------------------------------------------------------------

echo -e "${BOLD}--- Suid/sgid clearing on write and truncate ---${RESET}"

echo "initial" > "$TEST_DIR/suidsgid-test"

# Note: suid/sgid stripping on write depends on kernel FUSE_WRITE_KILL_SUIDGID support.
# suid cleared on write
chmod 4755 "$TEST_DIR/suidsgid-test"
mode=$(stat -c '%a' "$TEST_DIR/suidsgid-test")
if [[ "$mode" == "4755" ]]; then
    echo "append" >> "$TEST_DIR/suidsgid-test"
    mode=$(stat -c '%a' "$TEST_DIR/suidsgid-test")
    if [[ "$mode" == "755" ]]; then
        pass "suid cleared on write"
    else
        skip "suid not cleared on write: got $mode (kernel may not send KILL_SUIDGID)"
    fi
else
    fail "suid set: expected 4755, got $mode"
fi

# sgid cleared on write (only when group-exec is set)
chmod 2755 "$TEST_DIR/suidsgid-test"
mode=$(stat -c '%a' "$TEST_DIR/suidsgid-test")
if [[ "$mode" == "2755" ]]; then
    echo "append2" >> "$TEST_DIR/suidsgid-test"
    mode=$(stat -c '%a' "$TEST_DIR/suidsgid-test")
    if [[ "$mode" == "755" ]]; then
        pass "sgid cleared on write"
    else
        skip "sgid not cleared on write: got $mode (kernel may not send KILL_SUIDGID)"
    fi
else
    fail "sgid set: expected 2755, got $mode"
fi

# suid cleared on truncate
chmod 4755 "$TEST_DIR/suidsgid-test"
truncate -s 0 "$TEST_DIR/suidsgid-test"
mode=$(stat -c '%a' "$TEST_DIR/suidsgid-test")
if [[ "$mode" == "755" ]]; then
    pass "suid cleared on truncate"
else
    fail "suid on truncate: expected 755, got $mode"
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

echo -e "Test directory: ${BOLD}$TEST_DIR${RESET}"
echo "Run host-integration-test.sh on macOS, then clean up with: rm -rf $TEST_DIR"
echo

if [[ $FAIL -gt 0 ]]; then
    echo -e "${RED}SOME TESTS FAILED${RESET}"
    exit 1
else
    echo -e "${GREEN}ALL TESTS PASSED${RESET}"
    exit 0
fi
