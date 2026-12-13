#!/bin/bash
# Assert that the hook engine's diagnostic strings survived compilation in every variant.
#
# They are the difference between "the module did not work" and "the module did not work
# because instruction 0x????? at VA 0x????? is a class the A32 relocator does not port".
# An earlier revision mapped logkv to pr_debug, which compiled them all away; this check
# exists so that cannot happen again silently.
set -e
D="/mnt/e/Apatch For XTC/port/z12-deliver"

PATTERNS=(
    "A32 relocate FAILED"
    "Hook func:"
    "Wrap chain add"
    "sucompat: getname_flags hook"
    "supercall: uid"
)

fail=0
for f in kernelpatch-lkm.ko kernelpatch-lkm-supercall.ko kernelpatch-lkm-probe.ko; do
    ko="$D/$f"
    [ -f "$ko" ] || { echo "  FAIL  missing $f"; fail=$((fail + 1)); continue; }
    missing=""
    for p in "${PATTERNS[@]}"; do
        if ! strings -a "$ko" | grep -qF "$p"; then
            missing="$missing [$p]"
        fi
    done
    # The supercall-only and probe builds do not install the sucompat hooks, so that one
    # string is legitimately absent there; the hook engine strings must be present in all.
    case "$f" in
        kernelpatch-lkm-supercall.ko|kernelpatch-lkm-probe.ko)
            missing=${missing//\[sucompat: getname_flags hook\]/}
            missing=${missing//\[supercall: uid\]/}
            ;;
    esac
    if [ -n "$missing" ]; then
        printf '  FAIL  %-32s missing:%s\n' "$f" "$missing"
        fail=$((fail + 1))
    else
        printf '  PASS  %-32s hook diagnostics present\n' "$f"
    fi
done

[ "$fail" -eq 0 ] || exit 1
