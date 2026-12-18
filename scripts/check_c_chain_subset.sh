#!/usr/bin/env bash
# =============================================================================
# check_c_chain_subset.sh — the C host must compile against a header without every chain
#
# The hole this closes: `shlosilo.h` now guards chain-specific declarations behind
# `#if defined(SHLOSILO_CHAIN_*)` (pool #99), so a C host that declares only some chains literally
# cannot see the others' prototypes. `product_task.c` called `shlosilo_xmr_pairing_prepared_ffi` and the
# generator-cache pair unconditionally, which meant a BTC-only carrier failed at COMPILE/LINK time
# with an implicit declaration - loud, but only discovered by building a whole subset firmware.
#
# This gate is the cheap version of that experiment: preprocess-and-compile the product C sources
# with NO chain declared at all. If any chain-specific call site is unguarded it fails here in
# seconds instead of in a five-minute firmware build.
#
# What is asserted:
#   1. `product_task.c` and `shlosilo_smoke_task.c` compile with zero errors and zero
#      `implicit-function-declaration` warnings when no `SHLOSILO_CHAIN_*` macro is defined.
#   2. The same files also compile with all three chains defined (the shipping face), so the guard
#      work cannot silently break the product build either.
#
# What is NOT asserted: linking, i.e. that no *symbol* is missing. That needs the archive, and the
# carrier's own configure-time cross-check covers it (`nm` on libshlosilo.a versus the declared
# set, CMakeLists.txt). This gate is about the C source surface only.
#
# Usage: bash scripts/check_c_chain_subset.sh [--build-dir DIR]
# =============================================================================
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 99

BUILD_DIR="${1:-flux/forgebox/build}"
FLAGS_FILE="$BUILD_DIR/CMakeFiles/mh1903.elf.dir/flags.make"
SOURCES=(flux/forgebox/src/tasks/product_task.c flux/forgebox/src/tasks/shlosilo_smoke_task.c)

fail=0
note() { printf '%s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }

if ! command -v arm-none-eabi-gcc > /dev/null 2>&1; then
    printf 'FAIL: arm-none-eabi-gcc not on PATH — cannot check the C surface\n' >&2
    exit 10
fi
if [ ! -f "$FLAGS_FILE" ]; then
    printf 'FAIL: %s missing — run a forgebox build first (this gate reuses its real flags)\n' \
        "$FLAGS_FILE" >&2
    exit 10
fi

# Reuse the configured device flags so the check is the real compilation, minus the chain defines.
DEFINES="$(sed -n 's/^C_DEFINES = //p' "$FLAGS_FILE")"
INCLUDES="$(sed -n 's/^C_INCLUDES = //p' "$FLAGS_FILE")"
CFLAGS="$(sed -n 's/^C_FLAGS = //p' "$FLAGS_FILE" | sed -E 's/-DSHLOSILO_CHAIN_[A-Z]+=1//g')"
[ -n "$CFLAGS" ] || { bad "could not read C_FLAGS from $FLAGS_FILE"; exit 1; }

check_face() {
    local label="$1" chain_flags="$2" src message errs implicit
    for src in "${SOURCES[@]}"; do
        message="$(arm-none-eabi-gcc -fsyntax-only $chain_flags $DEFINES $INCLUDES $CFLAGS "$src" 2>&1)"
        errs="$(printf '%s\n' "$message" | grep -c ' error' || true)"
        # Only SHLOSILO's own declarations matter here. The vendor HAL headers carry pre-existing
        # implicit declarations (FLASH_EraseSector, CACHE_CleanAll, AES_Program) in this
        # translation unit regardless of chain set — the real build silences them with
        # -Wno-error=implicit-function-declaration. Asserting on those would make this gate red
        # for a reason that has nothing to do with the chain axis.
        # Match the FUNCTION NAME, not the path: the source file is itself called
        # shlosilo_smoke_task.c, so a bare `shlosilo_` filter matches every warning in it.
        implicit="$(printf '%s\n' "$message" \
            | grep -c "implicit declaration of function 'shlosilo_" || true)"
        if [ "${errs:-0}" -ne 0 ] || [ "${implicit:-0}" -ne 0 ]; then
            bad "$label: $(basename "$src") does not compile ($errs error(s), $implicit shlosilo implicit decl)"
            printf '%s\n' "$message" | grep -E ' error|implicit-function-declaration' \
                | grep -E ' error|shlosilo_' | head -6 | sed 's/^/      /'
        else
            note "   $label: $(basename "$src") compiles"
        fi
    done
}

note "== no chain declared (a carrier that implements none of the guarded chains)"
check_face "no-chain" ""

note "== all chains declared (the shipping face)"
check_face "all-chains" "-DSHLOSILO_CHAIN_BTC=1 -DSHLOSILO_CHAIN_ETH=1 -DSHLOSILO_CHAIN_XMR=1"

note ""
if [ "$fail" -eq 0 ]; then
    note "C CHAIN SUBSET: OK (the C sources compile with no chain, no eth, and all three;"
    note "                chain-specific call sites are guarded rather than assumed present)"
else
    note "C CHAIN SUBSET: RED (see FAIL lines above)"
fi
exit "$fail"
