#!/usr/bin/env bash
# Prove inbound and outbound UR fragment caps are independently sized and
# validated. All profile mutations and cargo builds run in a disposable copy.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$PWD"

if [ "$#" -gt 1 ]; then
    echo "usage: bash scripts/check_directional_caps.sh [log-dir]" >&2
    exit 2
fi
LOG_DIR="${1:-}"
if [ -n "$LOG_DIR" ]; then
    mkdir -p "$LOG_DIR"
    LOG_DIR="$(cd "$LOG_DIR" && pwd)"
fi

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT
TMP_REPO="$TMP_ROOT/repo"
mkdir -p "$TMP_REPO"
tar -C "$ROOT" --exclude='./target' --exclude='./target-*' --exclude='./.git' \
    --exclude='./build' -cf - . | tar -C "$TMP_REPO" -xf -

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

passed_count() {
    sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed;.*/\1/p' "$STEP_LOG" \
        | awk '{ total += $1 } END { print total + 0 }'
}

expect_failure() {
    local name="$1"
    shift
    local expected=()
    while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
        expected+=("$1")
        shift
    done
    if [ "$#" -eq 0 ]; then
        echo "ERROR: ${name} has no command after --" >&2
        return 1
    fi
    shift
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
    local text
    for text in "${expected[@]}"; do
        if ! grep -Fq -- "$text" "$STEP_LOG"; then
            echo "ERROR: ${name} failed without expected text: ${text}" >&2
            return 1
        fi
    done
    NEGATIVE_CASES=$((NEGATIVE_CASES + 1))
    echo "PASS: ${name} rejected with the directional reachability diagnostic"
}

# Derive a profile whose directions cannot be confused. The production tree is
# never modified; only this copy's PROFILES whitelist learns the temporary name.
python3 - "$ROOT/limits/host.toml" "$TMP_REPO/limits/directional-test.toml" \
    "$TMP_REPO/build.rs" <<'PY'
import sys
from pathlib import Path

host, target, build = map(Path, sys.argv[1:])
text = host.read_text()
assert text.count("ur_inbound_fragments_max = 1024") == 1
assert text.count("ur_outbound_fragments_max = 1024") == 1
assert "ur_source_fragments_max" not in text
text = text.replace("ur_inbound_fragments_max = 1024", "ur_inbound_fragments_max = 512", 1)
target.write_text(text)

build_text = build.read_text()
needle = '        "host",\n'
assert build_text.count(needle) == 1
build_text = build_text.replace(
    needle, needle + '        "directional-test",\n', 1
)
assert build_text.count('        "directional-test",\n') == 1
build.write_text(build_text)
PY

# A second disposable profile keeps the host 256 B arena but gives every real
# pool enough slots for the 200 B/308-frame and 65 B/946-frame success paths.
python3 - "$ROOT/limits/host.toml" "$TMP_REPO/limits/peer-width-test.toml" \
    "$TMP_REPO/build.rs" <<'PY'
import sys
from pathlib import Path

host, target, build = map(Path, sys.argv[1:])
lines = host.read_text().splitlines()
for key in [
    "ur_ws_decoded_slots",
    "ur_ws_buffer_slots",
    "ur_ws_queue_slots",
    "ur_ws_received_slots",
]:
    hits = 0
    for i, line in enumerate(lines):
        if line.strip().startswith(f"{key} ="):
            lines[i] = f"{key} = 1024  # peer-width gate pool capacity"
            hits += 1
    assert hits == 1, (key, hits)
text = "\n".join(lines) + "\n"
assert text.count("ur_inbound_fragments_max = 1024") == 1
assert text.count("ur_outbound_fragments_max = 1024") == 1
assert text.count("ur_inbound_fragment_max = 256") == 1
target.write_text(text)

build_text = build.read_text()
needle = '        "directional-test",\n'
assert build_text.count(needle) == 1
build_text = build_text.replace(
    needle, needle + '        "peer-width-test",\n', 1
)
assert build_text.count('        "peer-width-test",\n') == 1
build.write_text(build_text)
PY

temp_test() {
    (
        cd "$TMP_REPO"
        # Same-size rapid edits can otherwise reuse a stale build-script result.
        touch build.rs
        CARGO_TARGET_DIR="$TMP_ROOT/target" SHLOSILO_LIMITS=directional-test \
            cargo test --offline --locked -p shlosilo "$@"
    )
}

temp_check() {
    (
        cd "$TMP_REPO"
        touch build.rs
        CARGO_TARGET_DIR="$TMP_ROOT/target" SHLOSILO_LIMITS=directional-test \
            cargo check --offline --locked -p shlosilo --lib
    )
}

luckyfox_test() {
    (
        cd "$TMP_REPO"
        touch build.rs
        CARGO_TARGET_DIR="$TMP_ROOT/target" SHLOSILO_LIMITS=luckyfox \
            cargo test --offline --locked -p shlosilo "$@"
    )
}

peer_width_test() {
    (
        cd "$TMP_REPO"
        touch build.rs
        CARGO_TARGET_DIR="$TMP_ROOT/target" SHLOSILO_LIMITS=peer-width-test \
            cargo test --offline --locked -p shlosilo "$@"
    )
}

# Prove the filtered unit test is registered before requiring it to execute.
run_step encoder-workspace-list temp_test --lib -- --list
grep -Fq 'ur::ur_multipart::tests::encoder_workspace_uses_outbound_sized_inner' "$STEP_LOG" || {
    echo "ERROR: outbound workspace size test was not registered" >&2
    exit 1
}
grep -Fq 'encoding::fountain::tests::indexes_raw_uses_explicit_capacity_above_inbound' "$STEP_LOG" || {
    echo "ERROR: explicit indexes_raw capacity test was not registered" >&2
    exit 1
}
run_step encoder-workspace temp_test --lib encoder_workspace_uses_outbound_sized_inner
ENCODER_PASSED="$(passed_count)"
if [ "$ENCODER_PASSED" -ne 1 ]; then
    echo "ERROR: encoder workspace test executed ${ENCODER_PASSED} tests, expected 1" >&2
    exit 1
fi

run_step indexes-raw-capacity temp_test --lib indexes_raw_uses_explicit_capacity_above_inbound
INDEXES_PASSED="$(passed_count)"
if [ "$INDEXES_PASSED" -ne 1 ]; then
    echo "ERROR: indexes_raw capacity test executed ${INDEXES_PASSED} tests, expected 1" >&2
    exit 1
fi

# The temporary profiles above derive from host and cannot expose LuckyFox's
# 580 B inbound arena regression. Exercise the exhaustive width test against the
# real LuckyFox limits, and prove the filtered test is registered first.
run_step arena-luckyfox-list luckyfox_test --lib -- --list
grep -Fq 'encoding::fountain::tests::message_arena_covers_every_accepted_fragment_width' "$STEP_LOG" || {
    echo "ERROR: LuckyFox message-arena width test was not registered" >&2
    exit 1
}
run_step arena-luckyfox luckyfox_test --lib message_arena_covers_every_accepted_fragment_width
ARENA_PASSED="$(passed_count)"
if [ "$ARENA_PASSED" -ne 1 ]; then
    echo "ERROR: LuckyFox message-arena width test executed ${ARENA_PASSED} tests, expected 1" >&2
    exit 1
fi

run_step directional-behavior temp_test --test ur_directional_caps \
    --features alloc-fallback,chain-xmr
DIRECTIONAL_PASSED="$(passed_count)"
if [ "$DIRECTIONAL_PASSED" -ne 8 ]; then
    echo "ERROR: directional behavior target executed ${DIRECTIONAL_PASSED} tests, expected 8" >&2
    exit 1
fi

run_step peer-width-success peer_width_test --test ur_directional_caps \
    --features alloc-fallback,chain-xmr \
    systematic_reassembly_at_peer_widths_checks_real_pools -- --nocapture
PEER_WIDTH_PASSED="$(passed_count)"
if [ "$PEER_WIDTH_PASSED" -ne 1 ]; then
    echo "ERROR: peer-width success test executed ${PEER_WIDTH_PASSED} tests, expected 1" >&2
    exit 1
fi

run_step decoder-budget temp_test --test ur_decode_pool_budget \
    --features alloc-fallback,chain-xmr
DECODER_PASSED="$(passed_count)"
if [ "$DECODER_PASSED" -ne 5 ]; then
    echo "ERROR: decoder budget target executed ${DECODER_PASSED} tests, expected 5" >&2
    exit 1
fi

# Runtime direction-swap mutations: equal production caps would hide these,
# so both must fail under the disposable 512-inbound / 1024-outbound profile.
ENCODER_FILE="$TMP_REPO/forms/ur/ur_multipart.rs"
cp "$ENCODER_FILE" "$ENCODER_FILE.bak"
ENCODER_SHA_BEFORE="$(sha256sum "$ENCODER_FILE" | awk '{print $1}')"
python3 - "$ENCODER_FILE" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
text = path.read_text()
old = "const N: usize = UR_OUTBOUND_FRAGMENTS_MAX"
new = "const N: usize = { crate::limits::UR_INBOUND_FRAGMENTS_MAX }"
assert text.count(old) == 1
path.write_text(text.replace(old, new, 1))
PY
ENCODER_SHA_MUTATED="$(sha256sum "$ENCODER_FILE" | awk '{print $1}')"
[ "$ENCODER_SHA_BEFORE" != "$ENCODER_SHA_MUTATED" ]
expect_failure reject-encoder-direction-swap \
    'assertion' 'left:' 'right:' -- \
    temp_test --lib encoder_workspace_uses_outbound_sized_inner
cp "$ENCODER_FILE.bak" "$ENCODER_FILE"
[ "$(sha256sum "$ENCODER_FILE" | awk '{print $1}')" = "$ENCODER_SHA_BEFORE" ]
rm "$ENCODER_FILE.bak"
run_step encoder-workspace-restored temp_test --lib encoder_workspace_uses_outbound_sized_inner
ENCODER_RESTORED_PASSED="$(passed_count)"
if [ "$ENCODER_RESTORED_PASSED" -ne 1 ]; then
    echo "ERROR: restored encoder workspace test executed ${ENCODER_RESTORED_PASSED} tests, expected 1" >&2
    exit 1
fi
echo "PASS: encoder direction mutation restored (${ENCODER_SHA_BEFORE})"

DECODER_FILE="$TMP_REPO/forms/encoding/fountain.rs"
cp "$DECODER_FILE" "$DECODER_FILE.bak"
DECODER_SHA_BEFORE="$(sha256sum "$DECODER_FILE" | awk '{print $1}')"
python3 - "$DECODER_FILE" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
text = path.read_text()
old = "pub(crate) const MAX_INBOUND_SEQUENCE_COUNT: usize = crate::limits::UR_INBOUND_FRAGMENTS_MAX;"
new = "pub(crate) const MAX_INBOUND_SEQUENCE_COUNT: usize = crate::limits::UR_OUTBOUND_FRAGMENTS_MAX;"
assert text.count(old) == 1
path.write_text(text.replace(old, new, 1))
PY
DECODER_SHA_MUTATED="$(sha256sum "$DECODER_FILE" | awk '{print $1}')"
[ "$DECODER_SHA_BEFORE" != "$DECODER_SHA_MUTATED" ]
expect_failure reject-decoder-direction-swap \
    'dedup key grew' -- \
    temp_test --test ur_decode_pool_budget --features alloc-fallback,chain-xmr
cp "$DECODER_FILE.bak" "$DECODER_FILE"
[ "$(sha256sum "$DECODER_FILE" | awk '{print $1}')" = "$DECODER_SHA_BEFORE" ]
rm "$DECODER_FILE.bak"
run_step decoder-budget-restored temp_test --test ur_decode_pool_budget \
    --features alloc-fallback,chain-xmr
DECODER_RESTORED_PASSED="$(passed_count)"
if [ "$DECODER_RESTORED_PASSED" -ne 5 ]; then
    echo "ERROR: restored decoder budget target executed ${DECODER_RESTORED_PASSED} tests, expected 5" >&2
    exit 1
fi
echo "PASS: decoder direction mutation restored (${DECODER_SHA_BEFORE})"

reset_cap() {
    python3 - "$ROOT/limits/host.toml" "$TMP_REPO/limits/directional-test.toml" <<'PY'
import sys
from pathlib import Path

host, target = map(Path, sys.argv[1:])
text = host.read_text()
assert text.count("ur_inbound_fragments_max = 1024") == 1
assert text.count("ur_outbound_fragments_max = 1024") == 1
text = text.replace("ur_inbound_fragments_max = 1024", "ur_inbound_fragments_max = 512", 1)
target.write_text(text)
PY
}

mutate_cap() {
    reset_cap
    python3 - "$TMP_REPO/limits/directional-test.toml" "$1" <<'PY'
import sys
from pathlib import Path

profile, case = sys.argv[1:]
text = Path(profile).read_text()
if case == "outbound":
    old, new = "ur_outbound_fragments_max = 1024", "ur_outbound_fragments_max = 300"
elif case == "inbound":
    old, new = "ur_inbound_fragments_max = 512", "ur_inbound_fragments_max = 200"
else:
    raise SystemExit(f"unknown cap mutation {case}")
assert text.count(old) == 1
text = text.replace(old, new, 1)
assert new in text
Path(profile).write_text(text)
PY
}

mutate_pool() {
    reset_cap
    python3 - "$TMP_REPO/limits/directional-test.toml" "$1" <<'PY'
import sys
from pathlib import Path

profile, case = sys.argv[1:]
path = Path(profile)
lines = path.read_text().splitlines()
if case in {"decoded", "buffer", "queue"}:
    key = f"ur_ws_{case}_slots"
    new = 200
elif case == "received":
    key = "ur_ws_received_slots"
    new = 400
else:
    raise SystemExit(f"unknown pool mutation {case}")
hits = 0
for i, line in enumerate(lines):
    if line.strip().startswith(f"{key} ="):
        lines[i] = f"{key} = {new}  # directional gate pool mutation"
        hits += 1
assert hits == 1, (key, hits)
path.write_text("\n".join(lines) + "\n")
PY
}

# Restore the valid 512/1024 fixture before each independent negative case.
reset_cap
run_step outbound-baseline temp_check
reset_cap
run_step inbound-baseline temp_check

mutate_cap outbound
expect_failure reject-outbound-reachability \
    'sign_output_bytes (' \
    'needs 390 source fragments' \
    'but ur_outbound_fragments_max is 300' -- temp_check

mutate_cap inbound
expect_failure reject-inbound-reachability \
    'ur_payload_max (' \
    'needs 241 source fragments' \
    'but ur_inbound_fragments_max is 200' -- temp_check

for pool in decoded buffer queue; do
    mutate_pool "$pool"
    expect_failure "reject-${pool}-pool" \
        'inbound wire message needs 241 source fragments' \
        "ur_ws_${pool}_slots provides 200 slots" -- temp_check
done

mutate_pool received
expect_failure reject-received-pool \
    'ur_inbound_fragments_max (512) exceeds ur_ws_received_slots (400)' -- temp_check

# The public cbindgen-facing constant keeps a literal +9, while the generated
# Rust constant is the single source. Mutating the generator must trip the
# internal const assertion instead of silently changing the accepted contract.
reset_cap
BUILD_FILE="$TMP_REPO/build.rs"
cp "$BUILD_FILE" "$BUILD_FILE.bak"
SHELL_SHA_BEFORE="$(sha256sum "$BUILD_FILE" | awk '{print $1}')"
python3 - "$BUILD_FILE" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
text = path.read_text()
old = "const UR_MESSAGE_SHELL_BYTES: u64 = 9;"
new = "const UR_MESSAGE_SHELL_BYTES: u64 = 1;"
assert text.count(old) == 1
path.write_text(text.replace(old, new, 1))
PY
SHELL_SHA_MUTATED="$(sha256sum "$BUILD_FILE" | awk '{print $1}')"
[ "$SHELL_SHA_BEFORE" != "$SHELL_SHA_MUTATED" ]
expect_failure reject-shell-constant-drift \
    'evaluation panicked: assertion failed: MULTIPART_MESSAGE_MAX_LEN ==' \
    'crate::limits::MESSAGE_SHELL_MAX_LEN' -- temp_check
cp "$BUILD_FILE.bak" "$BUILD_FILE"
[ "$(sha256sum "$BUILD_FILE" | awk '{print $1}')" = "$SHELL_SHA_BEFORE" ]
rm "$BUILD_FILE.bak"
run_step shell-restored-baseline temp_check
echo "PASS: shell generator restored (${SHELL_SHA_BEFORE})"

echo "DIRECTIONALCAPS: PASS (encoder=${ENCODER_PASSED}, indexes=${INDEXES_PASSED}, arena=${ARENA_PASSED}, behavior=${DIRECTIONAL_PASSED}, peer-width=${PEER_WIDTH_PASSED}, decoder=${DECODER_PASSED}, negative=${NEGATIVE_CASES})"
