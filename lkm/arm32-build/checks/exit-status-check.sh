#!/bin/bash
# Verify the validator's exit status actually reflects its verdict.
set -u
F="/mnt/e/Apatch For XTC/port/validate-module.py"
ARM64="/mnt/e/Apatch For XTC/APatch/app/src/main/assets/android14-6.1_kernelpatch.ko"
OURS="/mnt/e/Apatch For XTC/port/z12-deliver/kernelpatch-lkm.ko"
OUT=/tmp/exitcheck.$$

echo "--- tail of validator ---"
tail -4 "$F"

python3 "$F" "$ARM64" > "$OUT" 2>&1
rc_bad=$?
python3 "$F" "$OURS" > "$OUT.2" 2>&1
rc_good=$?

echo "--- arm64 (must be non-zero) : exit=$rc_bad"
tail -2 "$OUT" | sed 's/^/    /'
echo "--- ours  (must be zero)     : exit=$rc_good"
tail -2 "$OUT.2" | sed 's/^/    /'

rm -f "$OUT" "$OUT.2"

if [ "$rc_bad" -ne 0 ] && [ "$rc_good" -eq 0 ]; then
    echo "PASS: exit status tracks the verdict"
    exit 0
fi
echo "FAIL: exit status does not distinguish accepted from rejected"
exit 1
