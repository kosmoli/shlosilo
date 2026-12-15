#!/usr/bin/env bash
# Prove both LuckyFox QR profiles run the full behavior suite, carry distinct
# identities, wire non-shell defaults, and reject malformed schema input. Pass a
# directory to retain every command log there; without one, logs print to stdout.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$PWD"

if [ "$#" -gt 1 ]; then
    echo "usage: bash scripts/check_qr_profiles.sh [log-dir]" >&2
    exit 2
fi
LOG_DIR="${1:-}"
if [ -n "$LOG_DIR" ]; then
    mkdir -p "$LOG_DIR"
    LOG_DIR="$(cd "$LOG_DIR" && pwd)"
fi

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT
STEP_LOG="$TMP_ROOT/step.log"
NEGATIVE_CASES=0

run_step() {
    local name="$1"
    shift
    echo "== ${name} =="
    local rc=0
    "$@" >"$STEP_LOG" 2>&1 || rc=$?
    if [ -n "$LOG_DIR" ]; then
        cp "$STEP_LOG" "$LOG_DIR/${name}.log"
    else
        cat "$STEP_LOG"
    fi
    if [ "$rc" -ne 0 ]; then
        if [ -n "$LOG_DIR" ]; then
            cat "$STEP_LOG" >&2
        fi
        return "$rc"
    fi
    grep 'test result:' "$STEP_LOG" || true
}

expect_failure() {
    local name="$1"
    local expected="$2"
    shift 2
    echo "== ${name} (expected rejection) =="
    local rc=0
    "$@" >"$STEP_LOG" 2>&1 || rc=$?
    if [ -n "$LOG_DIR" ]; then
        cp "$STEP_LOG" "$LOG_DIR/${name}.log"
    else
        cat "$STEP_LOG"
    fi
    if [ "$rc" -eq 0 ]; then
        echo "ERROR: ${name} unexpectedly succeeded" >&2
        return 1
    fi
    if ! grep -Fq -- "$expected" "$STEP_LOG"; then
        echo "ERROR: ${name} failed without expected text: ${expected}" >&2
        return 1
    fi
    NEGATIVE_CASES=$((NEGATIVE_CASES + 1))
    echo "PASS: ${name} rejected with '${expected}'"
}

field() {
    sed -n "s/^$2=//p" "$1" | head -1
}

HOST_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
declare -A FINGERPRINTS=()
for profile in cake-d2d3 alphanumeric-d2d3; do
    run_step "${profile}-test" env \
        SHLOSILO_LIMITS=luckyfox SHLOSILO_QR_PROFILE="$profile" \
        cargo test --offline --locked -p shlosilo-flux-luckyfox
    passed="$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed;.*/\1/p' "$STEP_LOG" \
        | awk '{ total += $1 } END { print total + 0 }')"
    if [ "$passed" -eq 0 ]; then
        echo "ERROR: ${profile} did not execute a non-zero LuckyFox test set" >&2
        exit 1
    fi
    echo "PASS: ${profile} full LuckyFox suite (${passed} passed)"

    run_step "${profile}-check" env \
        SHLOSILO_LIMITS=luckyfox SHLOSILO_QR_PROFILE="$profile" \
        cargo check --offline --locked -p shlosilo-flux-luckyfox
    identity="build/build-identity/${HOST_TARGET}/debug/build_identity.txt"
    [ -f "$identity" ] || { echo "ERROR: missing ${identity}" >&2; exit 1; }
    built_profile="$(field "$identity" qr_profile)"
    built_sha="$(field "$identity" qr_profile_sha256)"
    expected_sha="$(sha256sum "qr/${profile}.toml" | awk '{print $1}')"
    [ "$built_profile" = "$profile" ] || {
        echo "ERROR: ${identity} names QR profile '${built_profile}', expected '${profile}'" >&2
        exit 1
    }
    [ "$built_sha" = "$expected_sha" ] || {
        echo "ERROR: ${identity} names QR SHA '${built_sha}', expected '${expected_sha}'" >&2
        exit 1
    }
    FINGERPRINTS["$profile"]="$(field "$identity" build_fingerprint_sha256)"
    echo "PASS: ${profile} identity ${built_sha}"
done

[ "${FINGERPRINTS[cake-d2d3]}" != "${FINGERPRINTS[alphanumeric-d2d3]}" ] || {
    echo "ERROR: the two QR profiles produced the same BUILD_FINGERPRINT" >&2
    exit 1
}
echo "PASS: cake and alphanumeric profiles have distinct BUILD_FINGERPRINT values"

# Mutation and negative fixtures run in a disposable source copy. The working
# tree, including uncommitted profile edits, is never modified.
TMP_REPO="$TMP_ROOT/repo"
mkdir -p "$TMP_REPO"
tar -C "$ROOT" --exclude='./target' --exclude='./.git' --exclude='./build' -cf - . \
    | tar -C "$TMP_REPO" -xf -

# The approved profiles both default to D3/S2, which cannot distinguish generated
# carrier defaults from the shell's historical Default. Derive a disposable profile
# that changes only those defaults and run the production-constructor wiring pin.
python3 - "$TMP_REPO/qr/cake-d2d3.toml" "$TMP_REPO/qr/test-d2s1.toml" <<'PY'
import sys
from pathlib import Path

source, target = map(Path, sys.argv[1:])
text = source.read_text()
for old, new in [
    ('default_density = "d3"', 'default_density = "d2"'),
    ('default_speed = "s2"', 'default_speed = "s1"'),
]:
    assert text.count(old) == 1, (old, text.count(old))
    text = text.replace(old, new, 1)
assert 'default_density = "d2"' in text
assert 'default_speed = "s1"' in text
target.write_text(text)
PY

temp_default_profile_test() {
    (
        cd "$TMP_REPO"
        touch build.rs flux/luckyfox/build.rs
        CARGO_TARGET_DIR="$TMP_ROOT/target" SHLOSILO_LIMITS=luckyfox \
            SHLOSILO_QR_PROFILE=test-d2s1 \
            cargo test --offline --locked -p shlosilo-flux-luckyfox \
            --bin shlosilo-flux-luckyfox -- --list \
            > "$TMP_ROOT/default-profile-test-list.log" 2>&1
        grep -F 'carrier::tests::production_carrier_constructors_use_generated_qr_defaults' \
            "$TMP_ROOT/default-profile-test-list.log"
        CARGO_TARGET_DIR="$TMP_ROOT/target" SHLOSILO_LIMITS=luckyfox \
            SHLOSILO_QR_PROFILE=test-d2s1 \
            cargo test --offline --locked -p shlosilo-flux-luckyfox \
            --bin shlosilo-flux-luckyfox \
            production_carrier_constructors_use_generated_qr_defaults
    )
}

run_step default-profile-wiring temp_default_profile_test
grep -Eq 'test result: ok\. 1 passed; 0 failed;' "$STEP_LOG" || {
    echo "ERROR: default-profile wiring test did not execute exactly one passing test" >&2
    exit 1
}
echo "PASS: production carriers use generated D2/S1 defaults"

temp_wrapper_check() {
    (
        cd "$TMP_REPO"
        CARGO_TARGET_DIR="$TMP_ROOT/target" \
            bash scripts/build_declared.sh "$1" --receipt-dry-run -- \
            check -p shlosilo-flux-luckyfox
    )
}

# Exercise the public declared-build path for both QR profiles on the host,
# inside the disposable copy and with its own target directory.
for profile in cake-d2d3 alphanumeric-d2d3; do
    manifest="$TMP_REPO/builds/${profile}-host.toml"
    printf '%s\n' \
        'limits = "luckyfox"' \
        'role = "test"' \
        "qr = \"${profile}\"" \
        '' \
        '[chains]' \
        'btc = true' \
        'eth = true' \
        'xmr = true' >"$manifest"
    run_step "${profile}-wrapper" temp_wrapper_check "$manifest"
    expected_sha="$(sha256sum "$TMP_REPO/qr/${profile}.toml" | awk '{print $1}')"
    grep -Eq "^qr_profile[[:space:]]+${profile}$" "$STEP_LOG" || {
        echo "ERROR: ${profile} wrapper receipt omitted the selected QR profile" >&2
        exit 1
    }
    grep -Eq "^qr_profile_sha256[[:space:]]+${expected_sha}$" "$STEP_LOG" || {
        echo "ERROR: ${profile} wrapper receipt omitted the selected QR SHA" >&2
        exit 1
    }
    grep -Eq '^chains_declared[[:space:]]+btc,eth,xmr$' "$STEP_LOG" || {
        echo "ERROR: ${profile} wrapper receipt omitted the declared chains" >&2
        exit 1
    }
    grep -Eq '^chains_built[[:space:]]+btc,eth,xmr$' "$STEP_LOG" || {
        echo "ERROR: ${profile} wrapper receipt omitted the built chains" >&2
        exit 1
    }
    echo "PASS: ${profile} wrapper receipt profile/SHA/chains"
done

temp_check() {
    (
        cd "$TMP_REPO"
        # Cargo's file fingerprint is mtime-based; force the disposable build
        # scripts to rerun after each rapid fixture rewrite. Keep a separate
        # target dir: build scripts bake CARGO_MANIFEST_DIR into their binary,
        # so sharing the real target would leave deleted temp paths behind.
        touch build.rs flux/luckyfox/build.rs
        CARGO_TARGET_DIR="$TMP_ROOT/target" SHLOSILO_LIMITS=luckyfox \
            SHLOSILO_QR_PROFILE=cake-d2d3 \
            cargo check --offline --locked -p shlosilo-flux-luckyfox
    )
}

temp_check_without_limits() {
    (
        cd "$TMP_REPO"
        touch build.rs flux/luckyfox/build.rs
        env -u SHLOSILO_LIMITS CARGO_TARGET_DIR="$TMP_ROOT/target" \
            SHLOSILO_QR_PROFILE=cake-d2d3 \
            cargo check --offline --locked -p shlosilo-flux-luckyfox
    )
}

temp_check_host_limits() {
    (
        cd "$TMP_REPO"
        touch build.rs flux/luckyfox/build.rs
        CARGO_TARGET_DIR="$TMP_ROOT/target" SHLOSILO_LIMITS=host \
            SHLOSILO_QR_PROFILE=cake-d2d3 \
            cargo check --offline --locked -p shlosilo-flux-luckyfox
    )
}

run_step identity-baseline temp_check
identity="build/build-identity/${HOST_TARGET}/debug/build_identity.txt"
baseline_sha="$(field "$TMP_REPO/$identity" qr_profile_sha256)"
baseline_fp="$(field "$TMP_REPO/$identity" build_fingerprint_sha256)"
printf '\n# identity mutation probe\n' >>"$TMP_REPO/qr/cake-d2d3.toml"
run_step identity-mutated temp_check
mutated_sha="$(field "$TMP_REPO/$identity" qr_profile_sha256)"
mutated_fp="$(field "$TMP_REPO/$identity" build_fingerprint_sha256)"
[ "$baseline_sha" != "$mutated_sha" ] || {
    echo "ERROR: editing the QR profile did not change qr_profile_sha256" >&2
    exit 1
}
[ "$baseline_fp" != "$mutated_fp" ] || {
    echo "ERROR: editing the QR profile did not change BUILD_FINGERPRINT" >&2
    exit 1
}
echo "PASS: profile content changes qr_profile_sha256 and BUILD_FINGERPRINT"

mutate_profile() {
    python3 - "$1" "$TMP_REPO/qr/cake-d2d3.toml" <<'PY'
import sys
from pathlib import Path

case, path = sys.argv[1], Path(sys.argv[2])
text = path.read_text()
if case == "unknown-key":
    text = text.replace("schema_version = 1", "schema_version = 1\nextra = 1", 1)
elif case == "missing-density":
    block = "[density.d3]\nfragment_len = 570\nversion = 25\nmodule_px = 1\n"
    if block not in text:
        raise SystemExit("fixture did not find the d3 block")
    text = text.replace(block, "", 1)
elif case == "invalid-default":
    text = text.replace('default_density = "d3"', 'default_density = "d1"', 1)
elif case == "zero-value":
    text = text.replace("fragment_len = 99", "fragment_len = 0", 1)
elif case == "fragment-over-cap":
    text = text.replace("fragment_len = 570", "fragment_len = 581", 1)
elif case == "leading-zero":
    text = text.replace("schema_version = 1", "schema_version = 01", 1)
elif case == "nbsp-key":
    text = text.replace("schema_version", "schema_version\u00a0", 1)
elif case == "nul-comment":
    text = text.replace("schema_version = 1", "schema_version = 1 # comment\x00", 1)
else:
    raise SystemExit(f"unknown mutation {case}")
if case == "unknown-key":
    assert "extra = 1" in text
elif case == "missing-density":
    assert "[density.d3]" not in text
elif case == "invalid-default":
    assert 'default_density = "d1"' in text
elif case == "zero-value":
    assert "fragment_len = 0" in text
elif case == "fragment-over-cap":
    assert "fragment_len = 581" in text
elif case == "leading-zero":
    assert "schema_version = 01" in text
elif case == "nbsp-key":
    assert "schema_version\u00a0" in text
elif case == "nul-comment":
    assert "schema_version = 1 # comment\x00" in text
path.write_text(text)
PY
}

for case in unknown-key missing-density invalid-default zero-value fragment-over-cap leading-zero nbsp-key nul-comment; do
    cp "$ROOT/qr/cake-d2d3.toml" "$TMP_REPO/qr/cake-d2d3.toml"
    mutate_profile "$case"
    case "$case" in
        unknown-key) expected='unknown key `extra`' ;;
        missing-density) expected='missing section `[density.d3]`' ;;
        invalid-default) expected='default_density' ;;
        zero-value) expected='density.d2.fragment_len' ;;
        fragment-over-cap) expected='QR_D3_FRAGMENT_LEN <= shlosilo::limits::UR_ENCODE_FRAGMENT_LEN' ;;
        leading-zero) expected='leading zero' ;;
        nbsp-key) expected='ASCII' ;;
        nul-comment) expected='control character' ;;
    esac
    expect_failure "reject-${case}" "$expected" temp_check
done

cp "$ROOT/qr/cake-d2d3.toml" "$TMP_REPO/qr/cake-d2d3.toml"
expect_failure reject-missing-limits \
    'SHLOSILO_LIMITS=luckyfox is required for LuckyFox builds' \
    temp_check_without_limits
expect_failure reject-host-limits \
    'SHLOSILO_LIMITS=luckyfox is required for LuckyFox builds' \
    temp_check_host_limits

# LuckyFox currently depends on a shell that enables all three chains. A
# declared subset must therefore fail closed in the carrier, not be forwarded.
# Run every selection form inside the disposable copy so the real build
# directory and identity files are never touched.
BTC_MANIFEST="$TMP_REPO/builds/luckyfox-btc-only.toml"
printf '%s\n' \
    'limits = "luckyfox"' \
    'role = "test"' \
    'qr = "cake-d2d3"' \
    '' \
    '[chains]' \
    'btc = true' \
    'eth = false' \
    'xmr = false' >"$BTC_MANIFEST"
temp_wrapper_btc() {
    (
        cd "$TMP_REPO"
        CARGO_TARGET_DIR="$TMP_ROOT/target" \
            bash scripts/build_declared.sh "$BTC_MANIFEST" -- "$@"
    )
}
expect_failure reject-luckyfox-btc-only \
    'LuckyFox currently requires all three chains; flux/shell is not chain-neutral yet' \
    temp_wrapper_btc check -p shlosilo-flux-luckyfox
expect_failure reject-luckyfox-btc-only-attached-p \
    'LuckyFox currently requires all three chains; flux/shell is not chain-neutral yet' \
    temp_wrapper_btc check -pshlosilo-flux-luckyfox
expect_failure reject-luckyfox-btc-only-manifest-path \
    'LuckyFox currently requires all three chains; flux/shell is not chain-neutral yet' \
    temp_wrapper_btc check --manifest-path flux/luckyfox/Cargo.toml
expect_failure reject-luckyfox-btc-only-manifest-path-eq \
    'LuckyFox currently requires all three chains; flux/shell is not chain-neutral yet' \
    temp_wrapper_btc check --manifest-path=flux/luckyfox/Cargo.toml
expect_failure reject-luckyfox-btc-only-workspace \
    'LuckyFox currently requires all three chains; flux/shell is not chain-neutral yet' \
    temp_wrapper_btc check --workspace

echo "QRPROFILES: PASS (2 profiles, default-profile wiring, identity mutation, ${NEGATIVE_CASES} negative cases)"
