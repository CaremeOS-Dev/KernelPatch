#!/bin/bash
# Link the armv7 KernelPatch LKM: compile every non-kpm source plus the entry object,
# then relocatable-link them into a single .ko and report what is still unresolved.
#
# kpm/ is excluded on purpose: it is the loader for external .kpm modules and its
# relocation tables are arm64-specific (R_AARCH64_*). The jailbreak path this round
# needs (supercall + su + sucompat hooks) does not go through it.
set -e
KH=${KH:-/tmp/kH12}
LKM="/mnt/e/Apatch For XTC/port/kp-sync/lkm"
KP="/mnt/e/Apatch For XTC/port/kp-sync"
SRC=/mnt/e/Apatch\ For\ XTC/port/z12-lkm
OUT=${OUT:-/tmp/lkm-link}
CC=arm-linux-gnueabi-gcc
LD=arm-linux-gnueabi-ld
READELF=arm-linux-gnueabi-readelf
OBJDUMP=arm-linux-gnueabi-objdump
CC_INC=$($CC -print-file-name=include)

mkdir -p "$OUT"
rm -f "$OUT"/*.o "$OUT"/*.err 2>/dev/null || true

CFLAGS=(
    -nostdinc -isystem "$CC_INC" -std=gnu11 -ffreestanding -fno-builtin
    -D__KERNEL__ -DMODULE -DANDROID
    -DCONFIG_KP_LKM=m -DKBUILD_MODNAME='"kernelpatch"'
    -D__LINUX_ARM_ARCH__=7
    ${EXTRA_DEFS:-}
    -include "$KH/include/linux/kconfig.h"
    -I"$KH/arch/arm/include" -I"$KH/arch/arm/include/generated"
    -I"$KH/arch/arm/include/uapi" -I"$KH/arch/arm/include/generated/uapi"
    -I"$KH/include" -I"$KH/include/generated"
    -I"$KH/include/uapi" -I"$KH/include/generated/uapi"
    -I"$LKM/include"
    -I"$KP/kernel/patch/include" -I"$KP/kernel/patch/include/uapi"
    -I"$KP/kernel/include"
    -marm -march=armv7-a -mabi=aapcs-linux -mfloat-abi=soft
    -fno-pic -fno-stack-protector -Os -w
)

objs=()
ok=0
fail=0
while IFS= read -r src; do
    case "$src" in
        */kpm/*) continue ;;
        # This directory holds the build chain itself (the entry object, the KPM stub
        # and the symbol-name table). They are compiled below as explicit extras, so
        # picking them up here as ordinary sources would define everything twice and
        # fail the link.
        */arm32-build/*) continue ;;
    esac
    base=$(basename "$src" .c)
    obj="$OUT/$base.o"
    if $CC "${CFLAGS[@]}" -c "$src" -o "$obj" 2>"$OUT/$base.err"; then
        objs+=("$obj")
        ok=$((ok + 1))
    else
        fail=$((fail + 1))
        echo "  COMPILE FAILED: $(echo "$src" | sed "s|$LKM/||")"
        grep -m2 "error:" "$OUT/$base.err" | sed 's/^/      /'
    fi
done < <(find "$LKM" -name '*.c' | sort)

# entry object
for extra in kp_lkm_mod.c kp_kpm_stub.c kp_symnames.c; do
    if $CC "${CFLAGS[@]}" -c "$SRC/$extra" -o "$OUT/${extra%.c}.o" 2>"$OUT/${extra%.c}.err"; then
        objs+=("$OUT/${extra%.c}.o")
        ok=$((ok + 1))
    else
        echo "  COMPILE FAILED: $extra"
        grep -m5 "error:" "$OUT/${extra%.c}.err" | sed 's/^/      /'
        fail=$((fail + 1))
    fi
done

echo "compiled: $ok  failed: $fail"

if [ ${#objs[@]} -eq 0 ]; then
    echo "nothing to link" >&2
    exit 1
fi

echo
echo "== link =="
# kbuild links libgcc into every module; without it 32-bit divisions reference
# __aeabi_uidivmod / __aeabi_idivmod, which are compiler-runtime helpers rather than
# kernel exports. Pulling them in here keeps the undefined list to real kernel
# symbols only.
LIBGCC=$($CC -print-libgcc-file-name)
echo "  libgcc: $LIBGCC"
OUTKO=${OUTKO:-$OUT/kernelpatch-armv7.ko}
if $LD -r -o "$OUTKO" "${objs[@]}" "$LIBGCC" 2>"$OUT/link.err"; then
    echo "  ok: $(stat -c %s "$OUTKO") bytes -> $OUTKO"
else
    echo "  LINK FAILED:"
    head -20 "$OUT/link.err" | sed 's/^/      /'
    exit 1
fi

echo
echo "== section sanity =="
for sec in ".gnu.linkonce.this_module" "__versions" ".modinfo"; do
    line=$($OBJDUMP -h "$OUTKO" | awk -v s="$sec" '$2 == s {print $3}')
    printf '  %-30s %s\n' "$sec" "${line:-MISSING}"
done

echo
echo "== undefined symbols (these must resolve through /proc/kallsyms) =="
$READELF -sW "$OUTKO" | awk '$7 == "UND" && $8 != "" {print $8}' | sort -u | sed 's/^/  /'
echo "  total: $($READELF -sW "$OUTKO" | awk '$7 == "UND" && $8 != "" {print $8}' | sort -u | wc -l)"
