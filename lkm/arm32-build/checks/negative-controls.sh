#!/bin/bash
# Negative controls for every check in offline-checks.sh that can be fed a wrong input.
#
# A check that cannot fail is not a check. Each case below hands a script an input that is
# definitely wrong and requires it to report failure:
#
#   validate-module   arm64 GKI module instead of an armv7 Z12 one
#   compare-stock     same, against a real vendor module as ground truth
#   symnames-check    module with no .kp_symnames section (the bootstrap build)
#   transit-check     module with no hook trampolines at all (bootstrap)
#   log-strings-check module without the hook diagnostics (bootstrap)
#   repro-committed   delivery folder whose artefacts were altered by one byte
#
# Not covered here: the Z9 hash check inside offline-checks.sh, because it reads the real
# pre-release artefacts and a negative control would mean modifying them.
set -u
P="/mnt/e/Apatch For XTC/port"
D="$P/z12-deliver"
ARM64="/mnt/e/Apatch For XTC/APatch/app/src/main/assets/android14-6.1_kernelpatch.ko"
WORK=/tmp/negctl.$$
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT
fail=0
ok=0

verdict() { # <name> <status>
    if [ "$2" -ne 0 ]; then
        printf '  OK      %-30s correctly rejected\n' "$1"
        ok=$((ok + 1))
    else
        printf '  BROKEN  %-30s passed a wrong input\n' "$1"
        fail=$((fail + 1))
    fi
}

# --- 1/2: arm64 module where armv7 is expected --------------------------------
python3 "$P/validate-module.py" "$ARM64" >/dev/null 2>&1; verdict validate-module $?

mkdir -p "$WORK/arm64deliver"
for f in kernelpatch-bootstrap.ko kernelpatch-lkm.ko kernelpatch-lkm-supercall.ko kernelpatch-lkm-probe.ko; do
    cp "$ARM64" "$WORK/arm64deliver/$f"
done
sed "s|^D=\"/mnt/e/Apatch For XTC/port/z12-deliver\"|D=\"$WORK/arm64deliver\"|" \
    "$P/z12-lkm/compare-stock.sh" > "$WORK/cs.sh"
bash "$WORK/cs.sh" >/dev/null 2>&1; verdict compare-stock $?

# --- 3/4/5: bootstrap module lacks sections the other checks require ---------
mkdir -p "$WORK/nosections"
for f in kernelpatch-lkm.ko kernelpatch-lkm-supercall.ko kernelpatch-lkm-probe.ko; do
    cp "$D/kernelpatch-bootstrap.ko" "$WORK/nosections/$f"
done

sed "s|^D=\"/mnt/e/Apatch For XTC/port/z12-deliver\"|D=\"$WORK/nosections\"|" \
    "$P/z12-lkm/symnames-check.sh" > "$WORK/sym.sh"
bash "$WORK/sym.sh" >/dev/null 2>&1; verdict symnames-check $?

bash "$P/z12-lkm/transit-check.sh" "$D/kernelpatch-bootstrap.ko" >/dev/null 2>&1
verdict transit-check $?

sed "s|^D=\"/mnt/e/Apatch For XTC/port/z12-deliver\"|D=\"$WORK/nosections\"|" \
    "$P/z12-lkm/log-strings-check.sh" > "$WORK/log.sh"
bash "$WORK/log.sh" >/dev/null 2>&1; verdict log-strings-check $?

# --- 6: reproducibility check must notice a one-byte change ------------------
mkdir -p "$WORK/altered"
cp "$D"/kernelpatch-lkm*.ko "$WORK/altered/" 2>/dev/null
printf '\x00' >> "$WORK/altered/kernelpatch-lkm.ko"
sed "s|^D=\"/mnt/e/Apatch For XTC/port/z12-deliver\"|D=\"$WORK/altered\"|" \
    "$P/z12-lkm/repro-committed.sh" > "$WORK/repro.sh"
bash "$WORK/repro.sh" >/dev/null 2>&1; verdict repro-committed $?

echo
if [ "$fail" -eq 0 ]; then
    echo "all $ok negative controls behaved: every check can detect wrong input"
else
    echo "$fail check(s) passed a wrong input -- their green results mean nothing"
    exit 1
fi
