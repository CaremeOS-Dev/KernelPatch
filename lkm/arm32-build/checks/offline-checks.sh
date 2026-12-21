#!/bin/bash
# Run every offline check this port has accumulated, in one pass.
#
# Motivation: two of these scripts had silently gone stale (one referenced build output
# from a scratch directory, another broke when the build chain moved into the repo). A
# check that no longer runs is worse than no check, because it reads as "verified".
#
# Exit code is non-zero if any check fails, so this can gate a release.
set -u
P="/mnt/e/Apatch For XTC/port"
D="$P/z12-deliver"
fail=0
pass=0

run() { # <name> <command...>
    local name="$1"; shift
    if out=$("$@" 2>&1); then
        pass=$((pass + 1))
        printf '  PASS  %s\n' "$name"
    else
        fail=$((fail + 1))
        printf '  FAIL  %s\n' "$name"
        printf '%s\n' "$out" | sed 's/^/          /' | head -8
    fi
}

echo "=== loader acceptance (-ENOEXEC checks, vendor modules as positive control) ==="
run "validate-module: stock + all four of ours" python3 "$P/validate-module.py" \
    "/mnt/e/Apatch For XTC/Z12modules/spidev.ko" \
    "/mnt/e/Apatch For XTC/Z12modules/rmnet_core.ko" \
    "$D/kernelpatch-bootstrap.ko" "$D/kernelpatch-lkm-probe.ko" \
    "$D/kernelpatch-lkm-supercall.ko" "$D/kernelpatch-lkm.ko"

echo
echo "=== reproducibility from the committed build chain ==="
run "repro-committed: all three variants byte-identical" bash "$P/z12-lkm/repro-committed.sh"

echo
echo "=== structural invariants vs vendor modules ==="
run "compare-stock: vermagic / this_module / __versions" bash "$P/z12-lkm/compare-stock.sh"
run "transit sizes within TRANSIT_INST_NUM" bash "$P/z12-lkm/transit-check.sh"
run ".kp_symnames present in every variant" bash "$P/z12-lkm/symnames-check.sh"
run "hook diagnostics compiled in" bash "$P/z12-lkm/log-strings-check.sh"

echo
echo "=== check-tooling contracts ==="
run "validator exit status tracks its verdict" bash "$P/z12-lkm/exit-status-check.sh"

echo
echo "=== documentation vs artefacts ==="
run "README hashes match the delivered files" bash "$P/z12-lkm/docs-consistency.sh"

echo
echo "=== device script sanity ==="
if sh -n "$D/z12-selfcheck.sh" 2>/dev/null; then
    pass=$((pass + 1)); echo "  PASS  z12-selfcheck.sh syntax"
else
    fail=$((fail + 1)); echo "  FAIL  z12-selfcheck.sh syntax"
fi

echo
echo "=== Z9 regression (must not regress) ==="
if python3 - "$D" <<'PY'
import hashlib, sys
expected = {
    "/mnt/e/Apatch For XTC/pre-release/APatch-11322-su-prompt-pre.apk": "3f8e204b497f3da34b8ff2848bbe7a70",
    "/mnt/e/Apatch For XTC/pre-release/Z9-su-prompt-pre.img": "7a25a3d4c9b55afaf9b6bfa85ddc9e0e",
    "/mnt/e/Apatch For XTC/pre-release/kpimg-arm-full-su-prompt": "d320b9f2c0f1e2de82343f3c7fdf16d4",
}
bad = 0
for path, want in expected.items():
    got = hashlib.md5(open(path, "rb").read()).hexdigest()
    if got != want:
        print("  mismatch", path, got, "!=", want)
        bad += 1
sys.exit(1 if bad else 0)
PY
then
    pass=$((pass + 1)); echo "  PASS  Z9 artefacts match recorded hashes"
else
    fail=$((fail + 1)); echo "  FAIL  Z9 artefacts changed"
fi

echo
echo "=== $pass passed, $fail failed ==="
[ "$fail" -eq 0 ] || exit 1
