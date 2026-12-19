#!/usr/bin/env bash
# shlosilo gate batch — bare exit codes, no trimming by change surface.
# NOTE: the MUST-RED pin suite is GREEN (2026-10-31): the expected-red
# manifest (= the tests/ pin_red_* set) is EMPTY again — the I12 pin landed
# red the same day and the WP2 first-batch fix turned it green, and it is
# renamed to its invariant name (tests/tx_key_images_wallet2_view.rs). Any
# failing test on any face is a real failure.
cd ~/works/shlosilo-poc4 || exit 99
bash scripts/check_fixtures.sh > /tmp/g_fixt.log 2>&1; echo "FIXTURES=$?"
# Dependency versions: every resolvable Cargo.lock must be current (`--locked`); CI
# passes the same flag to its cargo commands and re-checks the locks after the build.
bash scripts/check_locks.sh > /tmp/g_locks.log 2>&1; echo "LOCKS=$?"
# Fixed/scripted RNG helpers are dev-only: reject production, build, target,
# flux, and firmware references, then prove the normal/build graph is clean.
( python3 scripts/check_rng_test_support.py --self-test \
  && python3 scripts/check_rng_test_support.py ) > /tmp/g_rngtestsupport.log 2>&1; echo "RNGTESTSUPPORT=$?"
# forms/ must answer every input with a Result: panic-class macros are budget 0
# (recoverable failures like an oversized request are BufferTooSmall, never abort).
python3 scripts/check_no_panic.py > /tmp/g_nopanic.log 2>&1; echo "NOPANIC=$?"
# Explicit panic! only; assertions/unwrap/expect remain guarded by the Python scanner.
cargo clippy --offline -p shlosilo --lib --no-deps -- -D clippy::panic > /tmp/g_nopanic_clippy.log 2>&1; echo "NOPANIC_CLIPPY=$?"
cargo clippy --offline -p shlosilo --lib --all-features --no-deps -- -D clippy::panic > /tmp/g_nopanic_clippy_all.log 2>&1; echo "NOPANIC_CLIPPY_ALL=$?"
# FFI graded audit F-1 (2026-11-19): no FFI entry may build a slice straight from an
# unbounded caller length — a `c_uint` claim exceeds isize::MAX on 32-bit targets.
bash scripts/check_ffi_raw_len.sh > /tmp/g_ffilen.log 2>&1; echo "FFILEN=$?"
# Resource budget report for the host profile: proves the report is producible from the
# production layout functions and fits the declared heap (exit 2 = over budget).
bash scripts/limits_report.sh host > /tmp/g_limitsreport.log 2>&1; echo "LIMITSREPORT=$?"
# The XMR review itemization cap is profile-derived; exercise the capacity and style tests on every profile.
bash scripts/check_xmr_review_profiles.sh > /tmp/g_xmrreviewprofiles.log 2>&1; echo "XMRREVIEWPROFILES=$?"
# Named QR policy profiles are a build axis: both must compile, carry distinct
# identities, and reject malformed schema input.
bash scripts/check_qr_profiles.sh > /tmp/g_qrprofiles.log 2>&1; echo "QRPROFILES=$?"
# Inbound/outbound UR fragment caps must stay independently sized and reachable.
bash scripts/check_directional_caps.sh > /tmp/g_directionalcaps.log 2>&1; echo "DIRECTIONALCAPS=$?"
# Pool #58: fp-chain coverage manifest (fingerprint binding + visible-failure
# word chain pins) must stay intact — a renamed/removed/ignored pin is red.
bash scripts/check_fp_chain.sh > /tmp/g_fpchain.log 2>&1; echo "FPCOV=$?"
# WP1 I1 (C4): dependency direction — the core must never reference the
# profile layer (profile → canonical ← core only).
bash scripts/check_profile_boundary.sh > /tmp/g_profile.log 2>&1; echo "PROFILE=$?"
# WP1 I8 delete drill (C5 double build): the `profile-keystone` dialect
# feature is NON-default — TEST/TESTNOALLOC/KEYSRC are the "dialect OFF"
# variant (Cake only, green = downstream zero-awareness proof) and TESTALL
# (--all-features) is the "dialect ON" variant. Both variants must stay green.
# TEST/TESTALL run through the zero-on-alloc wrapper (jemalloc zero:true) so
# uninitialized reads surface deterministically - same path as CI test steps.
bash scripts/test_zero_on_alloc.sh --offline --all-targets --no-fail-fast > /tmp/g_test.log 2>&1; echo "TEST=$?"
# T-04: mirror CI "Tests (all features)" — the feature-gated contract pins
# (inv2/inv3 fptr round-trips) only compile under their features.
bash scripts/test_zero_on_alloc.sh --offline --all-targets --all-features --no-fail-fast > /tmp/g_testall.log 2>&1; echo "TESTALL=$?"
# Pool §46 (2026-10-21): no-default-features test face (was ~796 compile
# errors before the cfg-widening sweep). Expected-red manifest: EMPTY (the
# three pins on this face were fixed in the same batch).
# Chain axis (batch 1): `default` now carries chain-btc/eth/xmr, so a bare
# --no-default-features build would also drop all three chains and stop testing
# the chain code this face covers today. The three are named explicitly to keep
# the face measuring what it measured before (the chain SUBSETS are the
# CHAINAXES step's job, not this one's).
bash scripts/test_zero_on_alloc.sh --offline --no-default-features --features chain-btc,chain-eth,chain-xmr --all-targets --no-fail-fast > /tmp/g_testnoalloc.log 2>&1; echo "TESTNOALLOC=$?"
# A4 pico2 leak pin (2026-11-21): the generator-table one-shot fallback only exists on the
# alloc-fallback face that the pico2 firmware builds with (`default-features = false`). The
# default-feature batch below cannot see it, so this face gets its own step: three XMR signs
# must not grow the live heap (it used to grow 2 x 163,840 B per sign).
cargo test --offline --release --no-default-features --features alloc-fallback,chain-btc,chain-eth,chain-xmr --test xmr_device_peak_fixture xmr_sign_does_not_leak_generator_tables > /tmp/g_pico2leak.log 2>&1; echo "PICO2LEAK=$?"
# CI "flux keysource" parity: the keysource package has its own test face
# (qr_ffi FFI arity contracts etc.) that the root batch never compiles. Both key-supply
# flavors are covered: the plate-only default (which an ungated `SeKeySource` re-export had
# left uncompilable) and `--features se` (the SE face; its se_ffi tests carry required-features).
( cargo test --offline -p shlosilo-flux-keysource \
  && cargo test --offline -p shlosilo-flux-keysource --features se ) > /tmp/g_keysrc.log 2>&1; echo "KEYSRC=$?"
# M3b (2026-11-30): the host-side flux crates had **no** step covering them.
# `scripts/clippy.sh` names only pico2/forgebox/host-sim, ARM7LINT lints the root package
# (`cargo clippy` at the workspace root builds the current package, not its siblings), and the
# root test batch never reaches a workspace member. Both faces of the miss were measured while
# wiring the camera: a dead `use crate::keys::CANCEL_HOLD_MS` sat in `flux/luckyfox/src/main.rs`
# for two commits while all 45 steps read zero, and luckyfox's 129 tests were not in the batch at
# all. `shlosilo-flux-shell` and `shlosilo-flux-desktop` are here for the same reason: they are
# what the next carrier compiles against. Host profile for the host crates, `luckyfox` for the
# carrier whose UR caps are that profile's — the two cannot share one cargo invocation.
( SHLOSILO_LIMITS=host cargo test --offline -p shlosilo-flux-shell -p shlosilo-flux-desktop \
  && SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox \
  && SHLOSILO_LIMITS=host cargo clippy --offline --all-targets -p shlosilo-flux-shell -p shlosilo-flux-desktop -- -D warnings \
  && SHLOSILO_LIMITS=luckyfox cargo clippy --offline --all-targets -p shlosilo-flux-luckyfox -- -D warnings
) > /tmp/g_fluxhost.log 2>&1; echo "FLUXHOST=$?"
# The shell's device face (2026-12-08): FLUXHOST above compiles shell on the HOST face only,
# because both real carriers (luckyfox, desktop) depend on it with default features. So the
# `no_std` / allocation-free form `flux/shell/Cargo.toml` calls the evidence for a bare-metal
# carrier had no step at all — a host-only `eprintln!` reached main (201869a) and every gate
# stayed zero while `cargo check -p shlosilo-flux-shell --no-default-features --target
# thumbv7em-none-eabihf` failed to resolve the macro. Same shape as the keysource embedded
# check in CI; the smallest real bare-metal profile is named for the same reason as EMBED1.
SHLOSILO_LIMITS=pico2 cargo check --offline -p shlosilo-flux-shell --no-default-features --target thumbv7em-none-eabihf > /tmp/g_shelldevice.log 2>&1; echo "SHELLDEVICE=$?"
bash scripts/clippy.sh > /tmp/g_clippy.log 2>&1; echo "CLIPPY=$?"
cargo check --offline --target armv7-unknown-linux-gnueabihf > /tmp/g_arm.log 2>&1; echo "ARM=$?"
# The embedded faces are compile-surface checks, not carrier builds: name the smallest
# real bare-metal profile so build.rs does not have to guess (it refuses to default
# to host for a bare-metal target).
# Chain axis (batch 1): the profiles declare all three chains, and the firmware these
# checks describe carries them, so the chain features are named explicitly here — a
# bare --no-default-features build would now also drop the chain layers and stop being
# the face this step exists to measure.
SHLOSILO_LIMITS=pico2 cargo check --lib --no-default-features --features chain-btc,chain-eth,chain-xmr --target thumbv7em-none-eabihf > /tmp/g_embed1.log 2>&1; echo "EMBED1=$?"
SHLOSILO_LIMITS=pico2 cargo check --lib --no-default-features --features chain-btc,chain-eth,chain-xmr,device-timing,generator-cache-ffi,prove-timing-ffi,cn-timing-ffi,tx-phase-timing-ffi,perf-bench-ffi > /tmp/g_embed2.log 2>&1; echo "EMBED2=$?"
SHLOSILO_LIMITS=pico2 cargo clippy --offline --target thumbv8m.main-none-eabihf --manifest-path flux/pico2/Cargo.toml --all-features -- -D warnings > /tmp/g_pico2.log 2>&1; echo "PICO2=$?"
# pico2 build-flavor face (audit #17 P1-01, extended 2026-11-19 with the A4-01/A4-02 canaries):
# builds production + bench + perf flavors and asserts the bench-only surface is absent from
# production, present in bench, AND that the production no-session refusal really exists.
bash scripts/check_pico2_flavors.sh > /tmp/g_pico2flavors.log 2>&1; echo "PICO2FLAVORS=$?"
# #73 / A4-04 (2026-11-22): the pico2 sign stretch must not go through the allocator. Measured on
# the production image from one non-inlined entry, with the console dispatcher as the sensitivity
# control; allocation in our own code is red, the frozen third-party sites are named in the gate.
bash scripts/pico2_sign_noalloc_check.sh > /tmp/g_pico2signalloc.log 2>&1; echo "PICO2SIGNAlloc=$?"
# #74 / A4-05 (2026-11-22): the allocator is a carrier capability, not a given. Builds the flavor
# without the console shell and asserts the image carries the sign path and ZERO allocator symbols;
# the console flavor is the sensitivity control (and is left on disk for the gates above).
bash scripts/pico2_heapless_check.sh > /tmp/g_pico2heapless.log 2>&1; echo "PICO2HEAPLESS=$?"
bash flux/host-sim/build.sh > /tmp/g_hostsim.log 2>&1; echo "HOSTSIM_BUILD=$?"
# The run assertion (expected device output) lives in scripts/check_hostsim.sh,
# shared with CI — it used to be a `grep -c` here that only printed counts, so a
# changed exit shape passed locally while CI failed on its own copy of the grep.
bash scripts/check_hostsim.sh > /tmp/g_sim.log 2>&1; echo "HOSTSIM_RUN=$?"
# ForgeBox C-host regressions: keep the no-session sign guard, pairing flow,
# carousel FFI, QR renderer, and wrap parity live in the batch.
PYTHON="${PYTHON:-python3}" bash scripts/check_forgebox_host_scripts.sh > /tmp/g_forgeboxscripts.log 2>&1; echo "FORGEBOXSCRIPTS=$?"
bash flux/forgebox/build.sh > /tmp/g_forgebox.log 2>&1; echo "FORGEBOX=$?"
# Phase 2 RNG surface: the safe-Rust production surface must not expose raw or
# unreviewed signing/pairing helpers, legacy C exports must stay absent from
# source/header/keep/linked artifacts, and the handle-backed surface must stay
# present. The host-sim archive is a test harness, so only its legacy absence
# is asserted here; its required subset is pinned by HOSTSIM_BUILD/RUN. The
# external cargo compile probe is opt-in for final local verification, not this
# fast source/ABI step.
( python3 scripts/check_rng_surface.py --self-test \
  && python3 scripts/check_rng_surface.py \
       --archive flux/forgebox/shlosilo/libshlosilo.a \
       --archive-legacy-free target/release/libshlosilo.a ) > /tmp/g_rngsurface.log 2>&1; echo "RNGSURFACE=$?"
# The reference build must not be a field-diagnosis build. `SIGN_FAIL_HEX` is a CMake `option()`,
# so it is CACHED: a one-off `SHLOSILO_SIGN_FAIL_HEX=1` build leaves it ON and every later plain
# `build.sh` silently ships raw error codes on the device's failure pages. build.sh now pins it per
# configure; this is the independent check that the pin works (it caught the leak in a build dir
# that had carried the flag since an earlier diagnosis session).
if grep -q 'SHLOSILO_SIGN_FAIL_HEX' flux/forgebox/build/CMakeFiles/mh1903.elf.dir/flags.make 2>/dev/null; then
    echo "FAIL: the reference forgebox build carries -DSHLOSILO_SIGN_FAIL_HEX (field-diagnosis" >&2
    echo "      flavor leaked from a cached CMake option; build.sh must pin SIGN_FAIL_HEX=OFF)" >&2
    echo "FORGEBOXFLAVOR=1"
else
    echo "FORGEBOXFLAVOR=0"
fi
# The C host has to compile against a header that hides chain-specific declarations (pool #99):
# a carrier that declares fewer chains must not reach for the others' entry points. This is the
# cheap half of building a subset firmware - the sources are compiled with no chain macro at all,
# in seconds, instead of only finding out during a five-minute BTC-only build (pool #100).
bash scripts/check_c_chain_subset.sh > /tmp/g_cchainsubset.log 2>&1; echo "CCHAINSUBSET=$?"
# A4-15 (2026-11-21): the forgebox device image must not be able to reach the allocator from any
# product face, and the instrument must be able to see allocations at all (it re-measures the pico2
# image, which allocates, as a sensitivity control). Runs after FORGEBOX (builds the ELF) and PICO2.
bash scripts/forgebox_noalloc_check.sh > /tmp/g_forgeboxnoalloc.log 2>&1; echo "FORGEBOXNOALLOC=$?"
# 密钥供给 §11 (2026-11-21): the device image must expose only the entropy face of the SE
# keystore. The keystone3-parity full-record read (which returns a seed) is compiled out; this
# measures the ELF instead of trusting the #if.
bash scripts/forgebox_keystore_surface_check.sh > /tmp/g_keystoresurface.log 2>&1; echo "KEYSTORESURFACE=$?"
# 密钥供给 §11, the module boundary half: the SE key-supply module is a replaceable piece, so a
# plate-only carrier must be buildable WITHOUT it. This builds the SHLOSILO_WITH_SE=0 flavor into
# its own dirs and asserts the SE face is absent from that image AND present in the canonical one
# (an instrument that cannot see the symbols would make the absence vacuous). Runs after FORGEBOX
# (needs the canonical ELF) and after KEYSTORESURFACE (needs it intact).
bash scripts/forgebox_se_isolation_check.sh > /tmp/g_forgeboxseiso.log 2>&1; echo "FORGEBOXSEISO=$?"
# The C keystore data plane's own host test (keystone3-format golden vectors, OTP three-factor,
# wear/auth paths, and the narrow-vs-full entropy equality). It builds the parity full-record path
# ON so that code is exercised somewhere.
bash flux/forgebox/tests/host_keystore/run.sh > /tmp/g_keystore.log 2>&1; echo "KEYSTORE=$?"
cargo check --offline --manifest-path fuzz/Cargo.toml > /tmp/g_fuzz.log 2>&1; echo "FUZZ=$?"
bash scripts/check_header.sh > /tmp/g_hdr.log 2>&1; echo "HDRKEEP=$?"
cargo fmt --all -- --check > /tmp/g_fmt.log 2>&1; echo "FMT=$?"
bash scripts/vendor_baseline_check.sh > /dev/null 2>&1; echo "BASELINE=$?"
# B-8 (G17): decode our artifacts with the keystone SDK - the parser real wallets
# use. `npm ci` is offline-friendly (lockfile) but the first run needs the
# registry; the gate itself is what must be green.
( cd tools/sdk-gate && npm ci --silent > /tmp/g_sdkgate_npm.log 2>&1 \
    && cd ../.. && cargo run --offline --quiet --example dump_sdk_artifacts -- /tmp/sdk_artifacts > /tmp/g_sdkgate_dump.log 2>&1 \
    && ( cd tools/sdk-gate && node run.mjs /tmp/sdk_artifacts ) ) > /tmp/g_sdkgate.log 2>&1; echo "SDKGATE=$?"
bash probes/noalloc/build.sh > /tmp/g_probe.log 2>&1; echo "PROBE=$?"
# Vendor reference-oracle tests (2026-10-21, Z5.3 test-infra): the vendored
# bulletproofs' own suite is the non-pow2 proof-correctness oracle (m=1..16
# prove+verify); cryptonight mirrors the CI "Vendor crate tests" step (local
# batch must cover the CI surface). Release mode: the OsRng loops take
# minutes in debug.
( cd vendor/cryptonight && cargo test --offline --features cn-timing --lib ) > /tmp/g_vendor_cn.log 2>&1; echo "VENDOR_CN=$?"
( cd vendor/monero-bulletproofs && cargo test --offline --release ) > /tmp/g_vendor_bp.log 2>&1; echo "VENDOR_BP=$?" 
# CI-parity #1 (2026-11-24): the production carrier target is armv7 (LuckyFox) and
# CI lints it cross-target — c_char is u8 on ARM, so pointer-cast lints surface only
# there. The local batch did not run it, so a change could pass locally and fail CI.
cargo clippy --offline --all-targets --target armv7-unknown-linux-gnueabihf -- -D warnings > /tmp/g_arm7.log 2>&1; echo "ARM7LINT=$?"
# CI-parity #2 (2026-11-24): CI checks every feature-gated FFI/timing surface on its
# own. A cfg typo on one feature shows up nowhere else — the default and all-features
# batches can both stay green.
FEATMATRIX=0
for f in device-timing generator-cache-ffi perf-bench-ffi prove-timing-ffi cn-timing-ffi tx-phase-timing-ffi; do
    cargo check --offline --features "$f" > "/tmp/g_feat_$f.log" 2>&1 || FEATMATRIX=1
done
echo "FEATMATRIX=$FEATMATRIX"
# Chain axis (design note §9.3-quater L2 ★): the strict declared-vs-compiled check lives
# in forms/build.rs, which can only see the CORE crate's feature set. That single check
# covers the whole product only while the chain axis exists in exactly one crate — so the
# precondition is a gate: `cfg(feature = "chain-…")` must appear only under forms/.
# The day a second crate grows a chain axis this goes red, and the person who sees it must
# bring that crate into the consistency check instead of widening the allowlist (see the
# script header).
bash scripts/check_chainaxis_scope.sh > /tmp/g_chainaxisscope.log 2>&1; echo "CHAINAXIS_SCOPE=$?"
# Chain-axis design §3.3 (S1): a chain may only reference the capabilities it DECLARES, and the
# frozen-debt list must stay separate from the declarations. Scope is source-level attribution
# ONLY — primitives are not cargo features yet, so the dependency-closure half of the check
# arrives with C3. The self-test runs in the same step because a gate that cannot go red is
# decoration: it proves six negative fixtures (unknown name, false entry, library-only
# declaration, missing declaration, missing chain file, debt/declaration overlap) all fail.
python3 scripts/check_capabilities.py --self-test > /tmp/g_capscope_selftest.log 2>&1 \
    && python3 scripts/check_capabilities.py > /tmp/g_capscope.log 2>&1; echo "CAPSCOPE=$?"
# Purity acceptance (chain-axis design §3 / S3): forms must LINK for a 32-bit POSIX target.
# The thumb steps prove bare-metal compiles; this one proves the same source becomes a
# runnable 32-bit Linux binary, using musl's self-contained libc + rust-lld (no cross gcc).
# The run-time half (artifact byte equality across 64-bit host / 32-bit board / M33) cannot
# run here - it needs the board - and lives in the S2/S3 receipt.
bash scripts/check_purity32.sh > /tmp/g_purity32.log 2>&1; echo "PURITY32=$?"
# Header + keep table per combination (design §4/§9.3-3, batch S6). The all-on surfaces must
# reproduce byte-identically from the generator (otherwise it is a second opinion, not the same
# surface), a chain subset must shrink the keep table, and the XMR-only entry point must follow
# the declared set in both directions.
bash scripts/check_header_per_combo.sh > /tmp/g_hdrcombo.log 2>&1; echo "HDRCOMBO=$?"
# Chain axis (design note §9.4, batch 2): the 7 combinations (3 single + 3 double +
# 1 all-on) compile on the host face, and the symbol criterion is DOUBLE-EDGED — a
# disabled chain must own zero symbols in the rlib AND an enabled chain's sampled
# symbols must be present in the same rlib (only verifying absence cannot tell
# "compiled out" from "instrument blind"; same lesson as FORGEBOXSEISO). Sizes are
# printed per combination. Every combination is built through
# `scripts/build_declared.sh` with a manifest generated in a TEMP DIR (no limits file is
# created any more - limits profiles carry no chain set), and the run ends with the
# negative test: a btc-only declaration built with chain-eth must fail naming the set
# difference.
bash scripts/check_chain_axes.sh > /tmp/g_chainaxes.log 2>&1; echo "CHAINAXES=$?"
# The synthetic-request injector and its verifier (tools/ur-inject). The verifier is
# what decides whether a device signature is valid, so a broken tool would hand out
# false assurance — its own self-test signs known payloads and drives the real CLI.
( cd tools/ur-inject && npm ci --silent > /tmp/g_urinject_npm.log 2>&1 \
    && cd ../.. && node tools/ur-inject/selftest.mjs ) > /tmp/g_urinject.log 2>&1; echo "URINJECT=$?"
