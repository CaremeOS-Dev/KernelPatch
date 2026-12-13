#!/bin/bash
# Does the documentation agree with the files it documents?
#
# README.txt tells the user which md5 to expect. If those values were recorded before a
# later rebuild, the user "verifies" against a stale number and concludes the file is
# wrong. This check exists because that had already happened: after several rebuilds the
# README still carried the previous module's hashes, and the supercall variant was not
# listed at all.
set -u
D="/mnt/e/Apatch For XTC/port/z12-deliver"
FILES=(apd-armv7 kernelpatch-bootstrap.ko kernelpatch-lkm-probe.ko
       kernelpatch-lkm-supercall.ko kernelpatch-lkm.ko z12-selfcheck.sh)
fail=0

echo "=== README.txt recorded hash vs actual ==="
for f in "${FILES[@]}"; do
    actual=$(md5sum "$D/$f" | cut -d' ' -f1)
    # take the 32-hex token from the line that mentions this file
    # Strip CR: the README may have CRLF endings (it did), and the trailing \r breaks
    # the ^...$ anchor, which made this check report "not recorded" for entries that were
    # in fact present and correct.
    recorded=$(tr -d '\r' < "$D/README.txt" | awk -v name="$f" 'index($0, name) { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9a-f]{32}$/) { print $i; exit } }')
    if [ -z "$recorded" ]; then
        printf '  STALE %-32s listed as "not recorded" (actual %s)\n' "$f" "$actual"
        fail=$((fail + 1))
    elif [ "$recorded" = "$actual" ]; then
        printf '  PASS  %-32s %s\n' "$f" "$actual"
    else
        printf '  STALE %-32s README=%s actual=%s\n' "$f" "$recorded" "$actual"
        fail=$((fail + 1))
    fi
done

echo
echo "=== sizes recorded in README (informational) ==="
awk '/B +md5 [0-9a-f]{32}/ {print "  " $0}' "$D/README.txt"

[ "$fail" -eq 0 ] || { echo; echo "$fail entry(ies) disagree with the files"; exit 1; }
echo "documentation matches the artefacts"
