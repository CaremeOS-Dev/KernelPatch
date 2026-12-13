#!/bin/bash
# hook.h documents a hard constraint:
#
#   hook.c rejects with -HOOK_TRANSIT_NO_MEM when transit_num + 6 > TRANSIT_INST_NUM
#   TRANSIT_INST_NUM = 0xC0 (192 words)
#
# The numbers in that comment were measured on the kpimg arm32 blob. This LKM is built
# by a different compiler, so its transit bodies can be a different size -- and if one
# of them outgrew the array, every hook with that arity would fail at install time with
# err -4091, which is exactly the kind of failure that looks like "hooking is broken on
# arm32" rather than an off-by-N in a constant.
#
# Verify the sizes of the built module against the limit.
set -e
KO="${1:-/mnt/e/Apatch For XTC/port/z12-deliver/kernelpatch-lkm.ko}"
O=arm-linux-gnueabi-objdump
LIMIT=192   # TRANSIT_INST_NUM, in words
MARGIN=6

echo "=== transit body sizes vs TRANSIT_INST_NUM ($LIMIT words) ==="
printf '  %-18s %8s %8s %8s   %s\n' section bytes words "words+$MARGIN" verdict
fail=0
for s in .transit0.text .transit4.text .transit8.text .transit12.text; do
    hex=$($O -h "$KO" | awk -v sec="$s" '$2 == sec {print $3}')
    if [ -z "$hex" ]; then
        printf '  %-18s %8s %8s %8s   MISSING\n' "$s" "-" "-" "-"
        fail=1
        continue
    fi
    bytes=$((16#$hex))
    words=$((bytes / 4))
    need=$((words + MARGIN))
    if [ "$need" -le "$LIMIT" ]; then
        verdict="ok (headroom $((LIMIT - need)) words)"
    else
        verdict="OVERFLOW -- hooks with this arity would fail with -HOOK_TRANSIT_NO_MEM"
        fail=1
    fi
    printf '  %-18s %8d %8d %8d   %s\n' "$s" "$bytes" "$words" "$need" "$verdict"
done

echo
if [ "$fail" -eq 0 ]; then
    echo "all transit bodies fit: hook_wrap0..12 can be installed on this build"
else
    echo "FAILED: a transit body does not fit"
    exit 1
fi
