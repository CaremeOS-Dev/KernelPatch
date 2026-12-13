#!/bin/bash
# Compare the hand-built armv7 modules against a Z12 stock vendor module, and FAIL when
# they differ. Earlier this script only printed the values, which made it useless as a
# check: it exited 0 no matter what.
#
# The vendor modules were built by the vendor with the real kernel tree, so they are
# ground truth for the three quantities a hand-built module has to get exactly right.
set -e
D="/mnt/e/Apatch For XTC/port/z12-deliver"
STOCK="/mnt/e/Apatch For XTC/Z12modules/spidev.ko"
R=arm-linux-gnueabi-readelf
O=arm-linux-gnueabi-objdump

stock_vermagic=$($R -p .modinfo "$STOCK" | grep -o 'vermagic=.*' | head -1)
stock_tm=$($O -h "$STOCK" | awk '$2 == ".gnu.linkonce.this_module" {print $3}')
stock_vs=$($O -s -j __versions "$STOCK" | awk '/^ 0000 / {print $2; exit}')

printf 'stock  vermagic=%s\n' "$stock_vermagic"
printf 'stock  this_module=%s  __versions[0].crc=%s\n' "$stock_tm" "$stock_vs"

fail=0
for f in kernelpatch-bootstrap.ko kernelpatch-lkm-probe.ko kernelpatch-lkm-supercall.ko kernelpatch-lkm.ko; do
    ko="$D/$f"
    v=$($R -p .modinfo "$ko" | grep -o 'vermagic=.*' | head -1)
    tm=$($O -h "$ko" | awk '$2 == ".gnu.linkonce.this_module" {print $3}')
    vs=$($O -s -j __versions "$ko" | awk '/^ 0000 / {print $2; exit}')

    ok=1
    [ "$v" = "$stock_vermagic" ] || { echo "  $f: vermagic differs"; ok=0; }
    [ "$tm" = "$stock_tm" ]      || { echo "  $f: this_module size $tm != $stock_tm"; ok=0; }
    [ "$vs" = "$stock_vs" ]      || { echo "  $f: __versions crc $vs != $stock_vs"; ok=0; }

    if [ "$ok" -eq 1 ]; then
        printf '  PASS  %-32s vermagic + this_module + crc all match vendor\n' "$f"
    else
        fail=$((fail + 1))
    fi
done

[ "$fail" -eq 0 ] || { echo "$fail module(s) deviate from the vendor ground truth"; exit 1; }
echo "all modules match the vendor ground truth"
