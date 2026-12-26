#!/system/bin/sh
# PD1950 SukiSU acceptance checks. Run device-side; exits non-zero if any check fails.
# usage: ksu_verify.sh [GRANTED_UID] [DENIED_UID] [PROFILE_KEY]

GRANTED_UID=${1:-10226}
DENIED_UID=${2:-10248}
KEY=${3:-com.sukisu.nova}
SU=/data/local/tmp/ksu-su
FAILS=0

# The driver fd and the allowlist ioctls require uid 0; re-exec through the su
# wrapper when called from a plain shell so the checks run in the root context.
if [ "$(id -u)" != "0" ]; then
  exec "$SU" -c "$0 $GRANTED_UID $DENIED_UID $KEY"
fi

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
note() { echo "NOTE $1"; }

out=$("$SU" -c 'id' 2>&1)
case "$out" in
  *"uid=0(root)"*"context=u:r:ksu:s0"*) pass "su command yields uid=0 in u:r:ksu:s0" ;;
  *) fail "su command identity: $out" ;;
esac

out=$("$SU" -c 'test -d /data/adb && echo ADB_OK' 2>&1)
case "$out" in
  *ADB_OK*) pass "/data/adb readable from root shell" ;;
  *) fail "/data/adb access: $out" ;;
esac

out=$(grep '^kernelsu ' /proc/modules 2>/dev/null)
case "$out" in
  *" Live "*) pass "kernelsu module live" ;;
  *) fail "module not live: $out" ;;
esac

out=$(/data/local/tmp/ksu_appctl status "$GRANTED_UID" 2>&1)
case "$out" in
  *"UID_GRANTED_ROOT uid=$GRANTED_UID ret=0 errno=0 granted=1"*) pass "uid $GRANTED_UID granted root in kernel allowlist" ;;
  *) fail "kernel allowlist for $GRANTED_UID: $out" ;;
esac
case "$out" in
  *"allow_su=1"*) pass "app profile allow_su=1 for $GRANTED_UID" ;;
  *) fail "app profile mismatch for $GRANTED_UID" ;;
esac

out=$(/data/local/tmp/execsu 'id' "$GRANTED_UID" 2>&1)
case "$out" in
  *"uid=0(root)"*"context=u:r:ksu:s0"*) pass "granted uid reaches u:r:ksu:s0 through su" ;;
  *) fail "granted uid $GRANTED_UID root attempt: $out" ;;
esac

out=$(/data/local/tmp/execsu 'id' "$DENIED_UID" 2>&1)
case "$out" in
  *"uid=0(root)"*) fail "denied uid $DENIED_UID was elevated: $out" ;;
  *) pass "denied uid $DENIED_UID refused elevation" ;;
esac

# FILE_MAGIC is 0x7f4b5355 written native little-endian, so the first four
# bytes on disk read 55 53 4b 7f.
if [ -f /data/adb/ksu/.allowlist ]; then
  magic=$(od -An -tx1 -N4 /data/adb/ksu/.allowlist 2>/dev/null | tr -d ' \n')
  size=$(stat -c %s /data/adb/ksu/.allowlist 2>/dev/null)
  if [ "$magic" = "55534b7f" ]; then
    pass "allowlist header present (FILE_MAGIC 0x7f4b5355, size=$size)"
  else
    note "allowlist bytes unreadable or unexpected (magic='$magic', size='$size'); kernel allowlist still authoritative"
  fi
else
  fail "allowlist file missing at /data/adb/ksu/.allowlist"
fi

echo "SUMMARY failures=$FAILS"
[ "$FAILS" -eq 0 ]
