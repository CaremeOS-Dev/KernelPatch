#!/bin/bash
# Assert that every delivered variant carries the .kp_symnames section that apd's
# ksym-check reads, and that it starts with the expected entry. Fails loudly otherwise --
# a version that only prints would pass vacuously.
set -e
D="/mnt/e/Apatch For XTC/port/z12-deliver"
O=arm-linux-gnueabi-objdump
EXPECT_FIRST="523a7379"   # "R:sy" -- start of "R:sys_call_table"

fail=0
for f in kernelpatch-lkm.ko kernelpatch-lkm-supercall.ko kernelpatch-lkm-probe.ko; do
    ko="$D/$f"
    size=$($O -h "$ko" | awk '$2 == ".kp_symnames" {print $3}')
    if [ -z "$size" ]; then
        printf '  FAIL  %-32s no .kp_symnames section\n' "$f"
        fail=$((fail + 1))
        continue
    fi
    first=$($O -s -j .kp_symnames "$ko" | awk '/^ 0000 / {print $2; exit}')
    if [ "$first" != "$EXPECT_FIRST" ]; then
        printf '  FAIL  %-32s section starts with %s, expected %s\n' "$f" "$first" "$EXPECT_FIRST"
        fail=$((fail + 1))
        continue
    fi
    printf '  PASS  %-32s .kp_symnames %s bytes, starts with R:sys_call_table\n' "$f" "$((16#$size))"
done

[ "$fail" -eq 0 ] || exit 1
