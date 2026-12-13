#!/bin/bash
# Verify that the build chain committed inside the repo reproduces every delivered
# variant byte-for-byte. If this holds, the version-controlled chain is authoritative and
# the artefacts in the delivery folder can be regenerated from source alone.
set -e
B="/mnt/e/Apatch For XTC/port/kp-sync/lkm/arm32-build/link-lkm.sh"
D="/mnt/e/Apatch For XTC/port/z12-deliver"
KH=${KH:-/tmp/kH12}

fails=0
check() { # <label> <fresh> <delivered>
    a=$(md5sum "$2" | cut -d' ' -f1)
    b=$(md5sum "$3" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then
        printf '  %-34s reproducible  %s\n' "$1" "$a"
    else
        printf '  %-34s DRIFT  fresh=%s delivered=%s\n' "$1" "$a" "$b"
        fails=$((fails + 1))
    fi
}

rm -rf /tmp/v-full /tmp/v-sc /tmp/v-pb

KH=$KH OUT=/tmp/v-full bash "$B" >/dev/null 2>&1
EXTRA_DEFS="-DKP_LKM_NO_SUCOMPAT_HOOK=1" OUT=/tmp/v-sc OUTKO=/tmp/v-sc.ko KH=$KH bash "$B" >/dev/null 2>&1
EXTRA_DEFS="-DKP_LKM_PROBE_ONLY=1"       OUT=/tmp/v-pb OUTKO=/tmp/v-pb.ko KH=$KH bash "$B" >/dev/null 2>&1

check "kernelpatch-lkm.ko"           /tmp/v-full/kernelpatch-armv7.ko "$D/kernelpatch-lkm.ko"
check "kernelpatch-lkm-supercall.ko" /tmp/v-sc.ko                    "$D/kernelpatch-lkm-supercall.ko"
check "kernelpatch-lkm-probe.ko"     /tmp/v-pb.ko                    "$D/kernelpatch-lkm-probe.ko"

if [ "$fails" -eq 0 ]; then
    echo "all variants reproduce from the committed build chain"
else
    echo "$fails variant(s) do not reproduce"
    exit 1
fi
