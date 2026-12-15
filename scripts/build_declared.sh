#!/usr/bin/env bash
# =============================================================================
# build_declared.sh — build through a DECLARED build manifest (chain axis §9.3-ter)
#
#   scripts/build_declared.sh <manifest> [--receipt <path> | --receipt-dry-run] \
#                            [-- <cargo subcommand and its arguments>]
#
# Examples:
#   bash scripts/build_declared.sh builds/host-all.toml -- check -p shlosilo
#   bash scripts/build_declared.sh builds/pico2-btc.toml \
#        -- check -p shlosilo --target thumbv8m.main-none-eabihf
#   bash scripts/build_declared.sh builds/pico2-btc.toml --receipt out/receipt.txt \
#        -- build -p shlosilo --release --target thumbv8m.main-none-eabihf
#
# WHAT IT DOES
#   1. reads the manifest (`builds/<name>.toml`: limits / target / role / [chains] / qr) and
#      exports the declaration into the build environment:
#        SHLOSILO_LIMITS=<limits>            (a NAME — limits files are referenced, never copied)
#        SHLOSILO_QR_PROFILE=<name|none>     (named qr/<name>.toml policy, or no QR policy)
#        SHLOSILO_CHAINS=<btc,eth,xmr subset> (canonical order)
#        SHLOSILO_BUILD_ROLE=<role>
#        SHLOSILO_BUILD_MANIFEST{,_SHA256}    (receipt breadcrumbs; not fingerprint inputs)
#   2. projects the chain set onto cargo features: ALWAYS `--no-default-features`
#      (defaults must never silently re-add a chain or capability the manifest
#      switched off) plus an explicit bare `--features` list. Workspace carriers
#      expose matching forwarding features. The base half of the list follows the
#      target, not the manifest: `std,alloc-fallback` on a host target, nothing on
#      `*-none-eabi*` (std cannot be enabled there).
#      (additive; any `--features` the caller passed is UNIONED in, never replaced, so a
#      caller cannot accidentally drop a declared chain — and cannot sneak an undeclared
#      one past the check either, see 3).
#   3. runs cargo. `build.rs` then compares the DECLARED set with the feature set cargo
#      actually resolved and refuses a mismatch in either direction.
#
# WHY THE CHECK IS NOT HERE
#   This script cannot see feature unification: if a transitive dependency turns a chain
#   on, the wrapper's command line still looks exactly as written. `build.rs` reads
#   `CARGO_FEATURE_CHAIN_*` — the post-unification truth for the core crate — so the
#   refusal lives there. This script only declares.
#   (`--all-features` is therefore not accepted in the cargo arguments: it would enable
#   every chain, which a manifest declaring a subset can never match, and cargo rejects it
#   alongside `--features` anyway.)
#
# ROLE (L3): purpose and receipt rights, never strictness.
#   delivery     may produce a receipt; REQUIRES a clean working tree (L4: `HEAD ≠ source`,
#                so a delivery build from uncommitted sources is refused, not footnoted).
#   development  the everyday dev build — no receipt.
#   test         gate/matrix faces — no receipt.
#   benchmark    measurement faces — no receipt.
#   A build with no manifest at all (bare `cargo build`) is the only unchecked face, and
#   it produces no receipt either: "BTC-only firmware" must never be a claim nobody
#   declared.
#
# THE RECEIPT (L6) records: manifest name + content digest, limits profile, the ACTUAL
#   chain set (read back from `build.rs`, never re-derived here), BUILD_FINGERPRINT
#   (full SHA-256 + the 64-bit projection), the FNV limits tripwire, the version string
#   the device shows, HEAD, tree state, the cargo command line, and the sha256 of every
#   artifact the build produced.
#   It is an ENGINEERING CONSISTENCY record: it says "this receipt, that manifest, these
#   chains and this binary were one build". It is NOT an attestation — it carries no
#   signature and proves nothing about provenance to a third party. Do not present it as
#   one.
#
# `--receipt-dry-run` prints the receipt body with a loud banner and writes NO file: it
#   exists so the rendering path is testable before a clean tree (and therefore a real
#   delivery receipt) is available.
# =============================================================================
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 99

usage() {
    sed -n '3,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit "${1:-2}"
}

[ $# -ge 1 ] || usage 2
MANIFEST="$1"
shift

RECEIPT=""
DRY_RUN=0
while [ $# -gt 0 ]; do
    case "$1" in
        --receipt)
            [ $# -ge 2 ] || { echo "ERROR: --receipt needs a path" >&2; exit 2; }
            RECEIPT="$2"; shift 2 ;;
        --receipt-dry-run)
            DRY_RUN=1; shift ;;
        --)
            shift; break ;;
        -h|--help)
            usage 0 ;;
        *)
            echo "ERROR: unexpected argument before '--': $1" >&2
            usage 2 ;;
    esac
done
CARGO_ARGV=("$@")
[ "${#CARGO_ARGV[@]}" -gt 0 ] || {
    echo "ERROR: no cargo command line given (usage: ... -- <cargo subcommand> [args])" >&2
    usage 2
}
[ -f "$MANIFEST" ] || { echo "ERROR: manifest not found: $MANIFEST" >&2; exit 2; }

# ── 1. parse the manifest ────────────────────────────────────────────────────
# python3/tomllib rather than a bash parser: a manifest is a declaration, and a
# declaration that is silently mis-parsed is worse than no declaration (same reason
# scripts/check_ffi_decls.py parses instead of greps).
MANIFEST_FIELDS="$(python3 - "$MANIFEST" <<'PY'
import re
import sys
import tomllib
from pathlib import Path

path = sys.argv[1]
with open(path, "rb") as fh:
    doc = tomllib.load(fh)

KNOWN = {"limits", "target", "role", "chains", "qr"}
unknown = sorted(set(doc) - KNOWN)
if unknown:
    sys.exit(f"{path}: unknown manifest keys {unknown} (schema: {sorted(KNOWN)})")

limits = doc.get("limits")
if not isinstance(limits, str) or not limits:
    sys.exit(f"{path}: `limits` is required and must name a profile in limits/<name>.toml")
role = doc.get("role")
if not isinstance(role, str) or not role:
    sys.exit(f"{path}: `role` is required (delivery | development | test | benchmark)")
target = doc.get("target", "")
if not isinstance(target, str):
    sys.exit(f"{path}: `target` must be a string (omit it for the host triple)")

qr = doc.get("qr", "none")
if not isinstance(qr, str) or not qr:
    sys.exit(f"{path}: `qr` must be a non-empty profile name or 'none'")
if qr != "none":
    if re.fullmatch(r"[a-z0-9-]+", qr) is None:
        sys.exit(f"{path}: illegal QR profile name {qr!r}")
    if not Path(f"qr/{qr}.toml").is_file():
        sys.exit(f"{path}: no such QR profile: qr/{qr}.toml")

chains = doc.get("chains")
if not isinstance(chains, dict):
    sys.exit(f"{path}: a [chains] table is required (btc/eth/xmr = true/false)")
unknown = sorted(set(chains) - {"btc", "eth", "xmr"})
if unknown:
    sys.exit(f"{path}: unknown [chains] keys {unknown} (schema: ['btc', 'eth', 'xmr'])")
on = []
for name in ("btc", "eth", "xmr"):
    value = chains.get(name)
    if not isinstance(value, bool):
        sys.exit(f"{path}: [chains] {name} must be true or false (got {value!r})")
    if value:
        on.append(name)
if not on:
    sys.exit(f"{path}: [chains] enables nothing — a manifest declares at least one chain")

print(f"LIMITS={limits}")
print(f"ROLE={role}")
print(f"TARGET={target}")
print(f"QR={qr}")
print(f"CHAINS={','.join(on)}")
PY
)" || { echo "ERROR: cannot parse $MANIFEST" >&2; exit 2; }

LIMITS="$(printf '%s\n' "$MANIFEST_FIELDS" | sed -n 's/^LIMITS=//p')"
ROLE="$(printf '%s\n' "$MANIFEST_FIELDS" | sed -n 's/^ROLE=//p')"
MF_TARGET="$(printf '%s\n' "$MANIFEST_FIELDS" | sed -n 's/^TARGET=//p')"
QR_PROFILE="$(printf '%s\n' "$MANIFEST_FIELDS" | sed -n 's/^QR=//p')"
CHAINS="$(printf '%s\n' "$MANIFEST_FIELDS" | sed -n 's/^CHAINS=//p')"

case "$ROLE" in
    delivery|development|test|benchmark) ;;
    *) echo "ERROR: $MANIFEST: unknown role '$ROLE' (delivery | development | test | benchmark)" >&2; exit 2 ;;
esac
# A profile NAME is interpolated into a path by build.rs; keep it to a shape that
# cannot leave limits/ (build.rs whitelists the names as well — belt and braces).
case "$LIMITS" in
    *[!a-z0-9-]*|"") echo "ERROR: $MANIFEST: illegal limits profile name '$LIMITS'" >&2; exit 2 ;;
esac
[ -f "limits/$LIMITS.toml" ] || { echo "ERROR: $MANIFEST: no such limits profile: limits/$LIMITS.toml" >&2; exit 2; }
if [ "$QR_PROFILE" != "none" ]; then
    case "$QR_PROFILE" in
        *[!a-z0-9-]*|"") echo "ERROR: $MANIFEST: illegal QR profile name '$QR_PROFILE'" >&2; exit 2 ;;
    esac
    [ -f "qr/$QR_PROFILE.toml" ] || { echo "ERROR: $MANIFEST: no such QR profile: qr/$QR_PROFILE.toml" >&2; exit 2; }
fi

# LuckyFox's shell dependency still enables all three chains. Reject a subset
# before cargo starts, both to fail closed and to avoid the root dependency's
# generic chain-mismatch check preempting LuckyFox's carrier-specific message.
# flux/luckyfox/build.rs enforces the same invariant for direct build-script use.
LUCKYFOX_SELECTED=0
for i in "${!CARGO_ARGV[@]}"; do
    case "${CARGO_ARGV[$i]}" in
        -p|--package)
            [ "${CARGO_ARGV[$((i + 1))]:-}" = "shlosilo-flux-luckyfox" ] && LUCKYFOX_SELECTED=1 ;;
        -p*)
            [ "${CARGO_ARGV[$i]#-p}" = "shlosilo-flux-luckyfox" ] && LUCKYFOX_SELECTED=1 ;;
        --package=*)
            [ "${CARGO_ARGV[$i]#--package=}" = "shlosilo-flux-luckyfox" ] && LUCKYFOX_SELECTED=1 ;;
        --manifest-path)
            case "${CARGO_ARGV[$((i + 1))]:-}" in
                flux/luckyfox/Cargo.toml|*/flux/luckyfox/Cargo.toml) LUCKYFOX_SELECTED=1 ;;
            esac ;;
        --manifest-path=*)
            case "${CARGO_ARGV[$i]#--manifest-path=}" in
                flux/luckyfox/Cargo.toml|*/flux/luckyfox/Cargo.toml) LUCKYFOX_SELECTED=1 ;;
            esac ;;
        --workspace) LUCKYFOX_SELECTED=1 ;;
    esac
done
if [ "$LUCKYFOX_SELECTED" -eq 1 ] && [ "$CHAINS" != "btc,eth,xmr" ]; then
    echo "ERROR: LuckyFox currently requires all three chains; flux/shell is not chain-neutral yet" >&2
    exit 2
fi

MANIFEST_NAME="$(basename "$MANIFEST" .toml)"

# ── 2. locate the cargo subcommand (token order is the caller's business) ────
# `... -- -p shlosilo --target X check` is the shape people write, and cargo itself
# wants the subcommand first. Pull the first recognised subcommand to the front
# instead of rejecting the line: a wrapper that refuses a correct intent teaches
# people to bypass it.
SUBCOMMANDS="check build clippy test run doc rustc bench fix"
SUB_INDEX=-1
for i in "${!CARGO_ARGV[@]}"; do
    for sub in $SUBCOMMANDS; do
        if [ "${CARGO_ARGV[$i]}" = "$sub" ]; then SUB_INDEX=$i; break 2; fi
    done
done
if [ "$SUB_INDEX" -lt 0 ]; then
    echo "ERROR: no cargo subcommand found in: ${CARGO_ARGV[*]}" >&2
    echo "       (expected one of: $SUBCOMMANDS)" >&2
    exit 2
fi
SUBCOMMAND="${CARGO_ARGV[$SUB_INDEX]}"
PASSTHRU=()
for i in "${!CARGO_ARGV[@]}"; do
    [ "$i" -eq "$SUB_INDEX" ] && continue
    PASSTHRU+=("${CARGO_ARGV[$i]}")
done

# ── 3. caller-supplied target must agree with the declaration ────────────────
CALLER_TARGET=""
for i in "${!PASSTHRU[@]}"; do
    case "${PASSTHRU[$i]}" in
        --target) CALLER_TARGET="${PASSTHRU[$((i + 1))]:-}" ;;
        --target=*) CALLER_TARGET="${PASSTHRU[$i]#--target=}" ;;
    esac
done
if [ -n "$CALLER_TARGET" ] && [ -n "$MF_TARGET" ] && [ "$CALLER_TARGET" != "$MF_TARGET" ]; then
    echo "ERROR: $MANIFEST declares target '$MF_TARGET' but the build asks for '$CALLER_TARGET'." >&2
    echo "       The manifest is the declaration a receipt would name; fix one of them." >&2
    exit 2
fi
EFFECTIVE_TARGET="${CALLER_TARGET:-$MF_TARGET}"
TARGET_ARGS=()
if [ -n "$MF_TARGET" ] && [ -z "$CALLER_TARGET" ]; then
    TARGET_ARGS=(--target "$MF_TARGET")
fi

# ── 4. feature projection: base + declared chains + whatever the caller added ─
# The wrapper always disables the selected package's defaults and names the full
# feature set explicitly. Carriers forward their own `chain-*` features to forms,
# so the same bare feature spelling works for the root package and workspace
# members without a root/member fork.

# Caller features are UNIONED (never replaced) and removed from the passthrough so
# exactly one --features flag reaches cargo. `--features=...` and `--features ...`
# are the same flag; both are absorbed here.
CALLER_FEATURES=""
NEW_PASSTHRU=()
i=0
while [ "$i" -lt "${#PASSTHRU[@]}" ]; do
    arg="${PASSTHRU[$i]}"
    case "$arg" in
        --features)
            CALLER_FEATURES="${CALLER_FEATURES:+$CALLER_FEATURES,}${PASSTHRU[$((i + 1))]:-}"
            i=$((i + 2)); continue ;;
        --features=*)
            CALLER_FEATURES="${CALLER_FEATURES:+$CALLER_FEATURES,}${arg#--features=}"
            i=$((i + 1)); continue ;;
        -F)
            CALLER_FEATURES="${CALLER_FEATURES:+$CALLER_FEATURES,}${PASSTHRU[$((i + 1))]:-}"
            i=$((i + 2)); continue ;;
        -F*)
            CALLER_FEATURES="${CALLER_FEATURES:+$CALLER_FEATURES,}${arg#-F}"
            i=$((i + 1)); continue ;;
    esac
    NEW_PASSTHRU+=("$arg")
    i=$((i + 1))
done
PASSTHRU=("${NEW_PASSTHRU[@]}")

CHAIN_FEATURES=""
for c in ${CHAINS//,/ }; do CHAIN_FEATURES="${CHAIN_FEATURES:+$CHAIN_FEATURES,}chain-$c"; done
# The base feature set follows the TARGET, not the manifest: `std` cannot be enabled on a
# bare-metal target (it pulls `rand_core/std`, i.e. the std crate itself), while a host
# build wants std + the alloc-fallback generator path. This mirrors what the carriers and
# the embedded gate steps already do by hand (`--no-default-features --features chain-*`
# for thumb*, `std,alloc-fallback` for host), so a manifest never has to spell it out.
# `--no-default-features` is ALWAYS passed: defaults must never silently re-add a chain or
# capability that the manifest switched off. Workspace carriers expose matching forwarding
# features, so the wrapper keeps one bare-feature projection for every package.
BASE_FLAGS=(--no-default-features)
case "${EFFECTIVE_TARGET:-host}" in
    *none-eabi*)
        BASE_FEATURES=""
        BASE_NOTE="bare-metal target: no std (== --no-default-features)" ;;
    *)
        BASE_FEATURES="std,alloc-fallback"
        BASE_NOTE="std,alloc-fallback (== --no-default-features)" ;;
esac
FEATURES="${BASE_FEATURES:+$BASE_FEATURES,}$CHAIN_FEATURES"
if [ -n "$CALLER_FEATURES" ]; then
    FEATURES="$FEATURES,$CALLER_FEATURES"
fi
# Normalise: split on commas AND whitespace (cargo accepts both as separators), drop
# empties and duplicates, keep first-appearance order. A malformed list reaching cargo
# would be a usage error at best and a silently different feature set at worst.
FEATURES="$(printf '%s' "$FEATURES" | tr ',[:space:]' '\n\n' | awk 'NF && !seen[$0]++' | paste -sd, -)"
[ -n "$FEATURES" ] || { echo "ERROR: projected an empty feature list" >&2; exit 2; }

# ── 5. delivery: a clean tree, or nothing ────────────────────────────────────
if [ "$ROLE" = "delivery" ]; then
    DIRTY="$(git status --porcelain 2>/dev/null)"
    if [ -n "$DIRTY" ]; then
        echo "ERROR: role=delivery refuses a dirty working tree (L4)." >&2
        echo "       HEAD would not be the source that was built, so any receipt would name" >&2
        echo "       a commit that does not describe this binary. git sees:" >&2
        printf '%s\n' "$DIRTY" | sed 's/^/         /' >&2
        echo "       Commit or stash, or build a manifest whose role is test/development" >&2
        echo "       (those never produce a receipt)." >&2
        exit 3
    fi
fi
if [ -n "$RECEIPT" ] && [ "$ROLE" != "delivery" ]; then
    echo "ERROR: --receipt needs role=delivery in $MANIFEST (L3/L6: only a delivery build" >&2
    echo "       may produce a receipt; a test/development receipt would be a claim nobody" >&2
    echo "       stands behind). Use --receipt-dry-run to render it without writing." >&2
    exit 2
fi

# ── 6. declare, then build ───────────────────────────────────────────────────
MANIFEST_SHA="$(sha256sum "$MANIFEST" | awk '{print $1}')"
# ── the primitive half of the declaration (chain-axis design §3.3, S9 段 C) ──────────────
# `SHLOSILO_PRIMS`      = the ROOT primitives the declared chains' capabilities name.
# `SHLOSILO_PRIM_CLOSURE` = those roots closed over cargo's own feature graph, i.e. the exact
#                          set `CARGO_FEATURE_PRIM_*` must equal. build.rs compares the closure
#                          (it can see the compiled features but cannot see the feature graph),
#                          and the `⊆` direction against the roots so a diagnostic can say which
#                          root went missing rather than just "the sets differ".
#
# The closure is computed HERE, from `cargo metadata`, not in build.rs: build.rs runs inside a
# cargo build, so asking cargo for metadata from it would recurse. And the expected set must not
# be read back from the resolved features — that would be the declaration checking itself (the
# review's circular-argument objection).
PRIMS_DECL="$(python3 - "$CHAINS" <<'PY'
import json, subprocess, sys, tomllib
from pathlib import Path

chains = [c.strip() for c in sys.argv[1].split(",") if c.strip()]

# root primitives: the `feature = "prim-…"` of every capability the declared chains declare.
roots = set()
for chain in chains:
    path = Path("capabilities") / f"{chain}.toml"
    try:
        with open(path, "rb") as fh:
            doc = tomllib.load(fh)
    except Exception as exc:
        sys.exit(f"cannot read {path}: {exc}")
    vocab = tomllib.load(open("capabilities/_primitives.toml", "rb"))
    declared = set()
    for section, table in doc.items():
        if section in ("schema_version", "chain"):
            continue
        if isinstance(table, dict):
            declared |= set(table)
    for name in declared:
        for section_table in vocab.values():
            if isinstance(section_table, dict) and name in section_table:
                feat = section_table[name].get("feature")
                if feat:
                    roots.add(feat)
                break

# close over cargo's feature graph — the SAME graph cargo will use, read through cargo itself.
meta = json.loads(subprocess.run(
    ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
    capture_output=True, text=True, check=True).stdout)
features = {}
for pkg in meta.get("packages", []):
    if pkg.get("name") == "shlosilo":
        features = pkg.get("features", {})
        break
else:
    sys.exit("cargo metadata does not know the shlosilo package")

closure, todo = set(), list(roots)
while todo:
    feat = todo.pop()
    if feat in closure:
        continue
    closure.add(feat)
    for implied in features.get(feat, []):
        # `dep:name` entries are dependency activations, not features.
        if implied.startswith("dep:") or implied.startswith("dep="):
            continue
        todo.append(implied)

print(",".join(sorted(roots)))
print(",".join(sorted(closure)))
PY
)" || { echo "ERROR: cannot derive the declared primitive set ($MANIFEST)" >&2; exit 2; }
SHLOSILO_PRIMS="$(printf '%s\n' "$PRIMS_DECL" | sed -n '1p')"
SHLOSILO_PRIM_CLOSURE="$(printf '%s\n' "$PRIMS_DECL" | sed -n '2p')"
[ -n "$SHLOSILO_PRIMS" ] || { echo "ERROR: the declared chains map to no primitive feature" >&2; exit 2; }

export SHLOSILO_LIMITS="$LIMITS"
export SHLOSILO_QR_PROFILE="$QR_PROFILE"
export SHLOSILO_CHAINS="$CHAINS"
export SHLOSILO_PRIMS
export SHLOSILO_PRIM_CLOSURE
export SHLOSILO_BUILD_ROLE="$ROLE"
export SHLOSILO_BUILD_MANIFEST="$MANIFEST"
export SHLOSILO_BUILD_MANIFEST_SHA256="$MANIFEST_SHA"

CMD=(cargo "$SUBCOMMAND" ${PASSTHRU[@]+"${PASSTHRU[@]}"} ${TARGET_ARGS[@]+"${TARGET_ARGS[@]}"} \
    ${BASE_FLAGS[@]+"${BASE_FLAGS[@]}"} --features "$FEATURES")

echo "== declared build: $MANIFEST"
echo "   limits=$LIMITS  qr=$QR_PROFILE  chains=$CHAINS  role=$ROLE  target=${EFFECTIVE_TARGET:-<host>}"
echo "   prims (declared roots): $SHLOSILO_PRIMS"
echo "   base features: $BASE_NOTE"
echo "   ${CMD[*]}"

WANT_RECEIPT=0
[ -n "$RECEIPT" ] && WANT_RECEIPT=1
JSON_LOG=""
if [ "$WANT_RECEIPT" -eq 1 ] || [ "$DRY_RUN" -eq 1 ]; then
    # Only the receipt path needs cargo's JSON stream (build-script OUT_DIR + artifact
    # paths). Normal builds stay human-readable.
    JSON_LOG="$(mktemp /tmp/build_declared.XXXXXX.json)"
    trap 'rm -f "$JSON_LOG"' EXIT
    CMD+=(--message-format=json-render-diagnostics)
fi

if [ -n "$JSON_LOG" ]; then
    # stdout is cargo's JSON stream (kept for OUT_DIR/artifacts); stderr stays the
    # caller's terminal, where cargo renders the diagnostics *and* a build script's
    # failure text - which is what a chain-set mismatch must be readable in.
    "${CMD[@]}" | tee "$JSON_LOG"
    RC=${PIPESTATUS[0]}
else
    "${CMD[@]}"
    RC=$?
fi

if [ "$RC" -ne 0 ]; then
    echo "== declared build FAILED (cargo exit $RC)" >&2
    exit "$RC"
fi
if [ "$WANT_RECEIPT" -eq 0 ] && [ "$DRY_RUN" -eq 0 ]; then
    echo "== declared build OK (declared == compiled chains verified by build.rs)"
    exit 0
fi

# ── 7. receipt (identity values are READ BACK from build.rs, not re-derived) ──
# The identity is read from the STABLE path build.rs also writes (repo/build/build-identity/
# <target>/<cargo profile>). It is deliberately not taken from cargo's `build-script-executed`
# message: cargo replays a fresh build script's output but never re-emits that message, so a
# message-derived path is cache-dependent and disappears on a clean checkout (measured in CI).
# Key the path exactly like build.rs does: TARGET (the effective one) and cargo's PROFILE.
ID_TARGET="${EFFECTIVE_TARGET}"
if [ -z "$ID_TARGET" ]; then
    ID_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
fi
ID_PROFILE=debug
for a in ${PASSTHRU[@]+"${PASSTHRU[@]}"}; do
    case "$a" in --release) ID_PROFILE=release ;; esac
done
ID_DIR="build/build-identity/$ID_TARGET/$ID_PROFILE"
IDENTITY=""
if [ -f "$ID_DIR/build_identity.txt" ]; then
    IDENTITY="$ID_DIR/build_identity.txt"
else
    echo "ERROR: cannot find the build identity (build_identity.txt) for this build." >&2
    echo "       The receipt must quote what the library carries, not a second derivation." >&2
    exit 4
fi
field() { sed -n "s/^$1=//p" "$IDENTITY" | head -1; }

BUILT_CHAINS="$(field chains)"
if [ "$BUILT_CHAINS" != "$CHAINS" ]; then
    # build.rs already refuses this; re-checking here is what makes the receipt's own
    # "chains_declared / chains_built" pair impossible to fake.
    echo "ERROR: declared chains '$CHAINS' != chains in the built library '$BUILT_CHAINS'" >&2
    exit 5
fi

BUILT_QR_PROFILE="$(field qr_profile)"
BUILT_QR_PROFILE_SHA256="$(field qr_profile_sha256)"
if [ "$BUILT_QR_PROFILE" != "$QR_PROFILE" ]; then
    echo "ERROR: declared QR profile '$QR_PROFILE' != built QR profile '$BUILT_QR_PROFILE'" >&2
    exit 5
fi
if [ "$QR_PROFILE" = "none" ]; then
    if [ "$BUILT_QR_PROFILE_SHA256" != "absent" ]; then
        echo "ERROR: QR profile 'none' must carry qr_profile_sha256=absent (got '$BUILT_QR_PROFILE_SHA256')" >&2
        exit 5
    fi
elif [[ ! "$BUILT_QR_PROFILE_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: QR profile '$QR_PROFILE' must carry a 64-digit SHA-256 (got '$BUILT_QR_PROFILE_SHA256')" >&2
    exit 5
fi

RECEIPT_BODY="$(mktemp /tmp/build_declared.XXXXXX.receipt)"
trap 'rm -f "$RECEIPT_BODY"; [ -n "${JSON_LOG:-}" ] && rm -f "$JSON_LOG"' EXIT
{
    echo "shlosilo build receipt"
    echo "======================"
    echo "WHAT THIS IS   Engineering consistency record: this manifest, this declared chain"
    echo "               set, this BUILD_FINGERPRINT and these binaries were one build."
    echo "               It is NOT an attestation - no signature, no third-party provenance"
    echo "               claim (chain axis note, L6)."
    echo "manifest       $MANIFEST"
    echo "manifest_sha256 $MANIFEST_SHA"
    echo "limits_profile $LIMITS"
    echo "qr_profile     $QR_PROFILE"
    echo "qr_profile_sha256 $BUILT_QR_PROFILE_SHA256"
    echo "role           $ROLE"
    echo "target         ${EFFECTIVE_TARGET:-<host>}"
    echo "chains_declared $CHAINS"
    echo "chains_built   $BUILT_CHAINS"
    echo "prims_declared $SHLOSILO_PRIMS"
    echo "prims_expected $SHLOSILO_PRIM_CLOSURE"
    echo "prims_built    $(field prims)"
    echo "build_fingerprint_sha256 $(field build_fingerprint_sha256)"
    echo "build_fingerprint_u64    $(field build_fingerprint_u64)"
    echo "limits_fingerprint       $(field limits_fingerprint)  (FNV tripwire, not an identity)"
    echo "capabilities_fingerprint $(field capabilities_fingerprint)"
    echo "chain_rules              $(python3 - "$CHAINS" <<'PY'
import sys, tomllib
from pathlib import Path
out = []
for chain in [c.strip() for c in sys.argv[1].split(",") if c.strip()]:
    path = Path("capabilities") / f"{chain}.toml"
    try:
        with open(path, "rb") as fh:
            doc = tomllib.load(fh)
        out.append(f"{chain}:{doc['chain']['rules_version']}")
    except Exception as exc:                      # a receipt must not silently omit this
        sys.exit(f"cannot read {path}: {exc}")
print(",".join(out))
PY
)"
    echo "version_string $(field version_string)"
    echo "git_head       $(field git_head)"
    echo "tree_state     $(field tree_state)"
    echo "cargo          ${CMD[*]}"
    echo "artifacts"
    ARTS="$(python3 scripts/cargo_msg.py artifacts "$JSON_LOG" 2>/dev/null)"
    if [ -n "$ARTS" ]; then
        while IFS= read -r art; do
            [ -n "$art" ] || continue
            printf '  %s  %s\n' "$(sha256sum "$art" | awk '{print $1}')" "$art"
        done <<< "$ARTS"
    else
        echo "  (none: 'cargo $SUBCOMMAND' produced no artifact file — a receipt for a"
        echo "   type-check surface records the identity, not a binary)"
    fi
} > "$RECEIPT_BODY"

if [ "$DRY_RUN" -eq 1 ]; then
    echo ""
    echo "########## RECEIPT DRY RUN — NOT A DELIVERY RECEIPT, NOTHING WRITTEN ##########"
    cat "$RECEIPT_BODY"
    echo "##############################################################################"
    exit 0
fi

mkdir -p "$(dirname "$RECEIPT")"
cp "$RECEIPT_BODY" "$RECEIPT"
echo "== declared build OK; receipt -> $RECEIPT"
