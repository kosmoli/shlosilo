# Retained exact subaddress indices implementation plan

**Spec:** `docs/superpowers/specs/2026-12-20-xmr-retained-subaddress-indices-design.md`
**Base:** `7c1d167039bc0900bdb06bed4a69fb6305218f0e`
**Execution:** task-by-task TDD; parent owns cryptographic/security decisions and final verification; mechanical implementation may be delegated. No commit, push, gates or hardware actions by children.

### Task 1: Retention ABI and propagation

Add `subaddress_major/subaddress_minor` to `WalletKiRecord`; populate them from `ExportedTransferDetail` in `forms/business/xmr_pairing.rs`; update every Rust/C/constructor fixture explicitly. Add a multi-record pairing test with distinct non-zero indices, unchanged response bytes/order, and a `repr(C)` offset/size mirror. Bump C ABI to `0.10.0`, regenerate `shlosilo.h`, update expected-version pins and C syntax coverage. Acceptance: pairing, KI-store, capability pairing, C ABI/header/keep/version targets; root all-features compile.

### Task 2: Exact retained-index resolver (parent-owned security implementation)

In `forms/chain/xmr/subaddress.rs`, expose a crate-private full-key-pair predicate for one explicit `(major,minor)`. In `forms/business/sign.rs`, resolve against fingerprint-matching `WalletKiRecord` candidates. Main `(0,0)` remains an exact key-pair check. At least one matching-fingerprint record selects retained-only mode; zero matching records selects the legacy exact scan. Reuse this resolver for new-output ownership and the non-zero change guard. Do not change true-KI or ECDH logic.

TDD order: chain predicate KAT (valid main/subaddress, wrong index, wrong view key); business resolver tests (retained hit, retained miss, no records, foreign records, main); real review→prepare→sign regression proving a retained miss omits an owned output while Seed/no-record control includes it. Mutation set: skip full spend comparison, skip view-pair check, ignore fingerprint, fall back on retained miss. Each mutation must fail a named runtime assertion.

### Task 3: Retire production full-window cache

Remove `forms/types/subaddress_cache.rs`, `KeySession.subaddr_cache` and accessors, `SignInput::subaddress_cache`, `build_subaddress_cache`, `prepare_session_signing_cache`, all keysource/LuckyFox/pico2/ForgeBox key-open hooks and cache-only tests/diagnostics. Preserve `SignInput::Session`, entropy lifetime, real true-KI/change/owner tests, and carrier chain-neutrality. Update pico2 console policy/tests that described a cached session.

Acceptance: keysource, shell, LuckyFox, pico2 and ForgeBox targeted tests; `check_chainaxis_scope`, source-face/noalloc checks; default and XMR feature faces.

### Task 4: Carrier budgets and final documentation

Measure final `KeySession`, keysource workspace and ForgeBox linked windows. Remove cache-only ForgeBox `KEY_WS_MAX` growth/QR-pool relocation only if the measured runtime query and linker assertions prove the original placement safe; otherwise keep the minimum required capacity with recorded numbers. Update LuckyFox stack measurement and mark old cache measurements historical. Rewrite the superseded cache spec status and current handoff pointers.

### Task 5: Final verification and reviews

Run root all-features and no-default all-targets, strict clippy for every touched package, no-panic scan plus default/all-features `-D clippy::panic`, header/keep/surface/version gates, device-target checks and complete `gates_run.sh` from a correctly rebound worktree copy. Restore generated report drift and compare against pre-batch backups. Bind final spec/quality reviews to final diff SHA and evidence. Build clean ForgeBox/LuckyFox candidates with identity hashes; same-request A/B and real Cake/Feather coverage remain operator-gated acceptance, not inferred from host tests.

## Invariants / acceptance map

- I1 → Task 2 chain predicate + spend/view mutation tests.
- I2 → Task 2 foreign-fingerprint tests and mutation.
- I3 → Task 2 retained-miss production sign test and no-fallback mutation.
- I4 → Task 2 no-record Seed/Mnemonic control.
- I5 → Existing indexed/wallet2/keyed signer suites plus Task 2 production sign.
- I6 → Task 1 pairing byte/order and multi-index test.
- I7 → noalloc/device gates and no new dependencies.
- I8 → cache-symbol absence gate plus carrier runtime/source tests.

## Explicitly out of scope

#123, #126 Phase 3/4, #72, #121, upstream changes, persistent storage, main integration and unattended hardware acceptance.