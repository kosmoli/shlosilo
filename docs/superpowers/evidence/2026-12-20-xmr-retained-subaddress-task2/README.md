# Task 2 evidence — retained exact-index resolver

- Base HEAD: `f2c129ca` (Task 1).
- Scope: exact retained-index predicate, business resolver, production new-output/change wiring and fixture provenance. Full-cache retirement is Task 3 and is not included.
- No commit, push, full gate batch or hardware action performed by the parent at this stage.

## Contract delivered

- `destination_matches_subaddress_index` validates the full spend-public-key and view-key pair for one explicit index.
- Production iterates retained records only after one destination view-key validation; spend candidates are derived directly without repeating the view point multiplication.
- A matching-fingerprint record set makes a retained miss final. With no matching-fingerprint records, the legacy cache/exact-scan path remains available during the migration.
- The same resolver guards non-zero change and `Wallet2Owned` new outputs. `AllPlusRetained` is unchanged.
- Main `(0,0)` is accepted only by its exact main key pair.

## Red → green

| Check | Red | Green |
| --- | --- | --- |
| Explicit-index predicate | `red-retained-predicate.log`: missing API, RC 101 | `green-retained-predicate.log`: 1 passed |
| Production retained behavior | `red-retained-sign.log`: retained miss returned a signed artifact, RC 101 | `green-retained-sign.log`: 4 passed |
| Existing true-KI/ECDH suites | Initial synthetic records carried only `(0,0)` for a `(1,0)` change; targeted run failed | Fixture provenance corrected; `targeted-existing-sign.log`: 7 + 2 + 12 passed |
| Root all-features | Earlier runs exposed missing fixture provenance and review gaps | Final `root-all-features.log`: 154 targets, 1947 passed, 0 failed, 45 ignored |

The C smoke fixture now uses a real TEST2 `exportOutputs(all)` container. Each retained record's `out_pub` and `(major,minor)` comes from the same export detail; the first 13 derived key images match the historical `KI_HEX` anchor. Key-image derivation follows wallet2's full bounded candidate order (main tx key, then indexed/sole additional key). The real export covers every owned destination, so the full candidate preserves the prior golden exactly: 12120 bytes and `fc16c3c8…`.

The earlier 12055-byte result was a test-harness error, not a product semantic: the harness tried only the main tx key and silently skipped slot 15, which requires an additional key. That attribution is withdrawn. The final A/B keeps all real records and mutates only one unique, unselected retained index to `u32::MAX`. It proves identical signed transaction bytes, full TKI count 2 versus 1, unchanged surviving entry, and the isolated incomplete container 12055 bytes / `44bb499b…` (`golden-isolation-ab.log`).

## Mutation evidence

All mutations were applied to the final implementation shape, observed failing at a named runtime assertion, restored from a `cp` backup, and verified by SHA-256.

| Mutation | Named failing assertion | Log |
| --- | --- | --- |
| Skip full spend-public-key comparison | Production resolver: `retained_resolver_falls_back_only_without_matching_fingerprint` (`left: Some((1,1)), right: None`) | `mutation-production-spend-compare-red.log`; exact mutant diff `mutation-production-spend-compare.patch` |
| Skip destination view-key validation | `retained_index_predicate_requires_exact_key_pair` | `mutation-skip-view-check-red.log` |
| Ignore wallet fingerprint | `retained_resolver_falls_back_only_without_matching_fingerprint` (`left: None`, `right: Some((1,0))`) | `mutation-ignore-fingerprint-red.log` |
| Fall back to scan on retained miss | `production_sign_entry_retained_miss_is_final_and_emits_nothing` | `mutation-retained-miss-fallback-red.log` |

Restored final business suite: `green-retained-sign-restored.log`, 4 passed.

## Final checks

- `cargo test --offline --all-features --no-fail-fast`: RC 0; 154 result targets, 1947 passed, 0 failed, 45 ignored.
- `cargo test --offline --no-default-features --all-targets --no-run`: RC 0.
- `cargo clippy --offline --all-features --all-targets --no-deps -- -D warnings`: RC 0.
- Default and all-features `cargo clippy --offline --lib --no-deps -- -D clippy::panic`: RC 0.
- `python3 scripts/check_no_panic.py`: RC 0; ratchet unchanged.
- `cargo fmt --all`: applied; final check is part of review/commit verification.

## Spec-review remediation

The first spec review found three enforcement/evidence gaps, all fixed before re-review:

1. AllPlus change ownership again uses only the legacy lookup; retained-index completeness cannot affect it. `allplus_change_guard_ignores_retained_index_completeness` compares public-capability artifacts from incomplete and complete record sets. Restoring the shared retained resolver for AllPlus makes this named test fail (`mutation-allplus-retained-guard-regression-red.log`).
2. `capability_retained_miss_omits_owned_output_but_complete_records_include_it` drives `review_and_classify → PreparedAttempt::prepare → sign_prepared` on a zero-change owned-subaddress recipient. It reaches the new-output branch and observes map lengths 0 versus 1. Restoring scan fallback makes it fail with `left: 1, right: 0` (`mutation-new-output-retained-miss-fallback-red.log`).
3. The production resolver view precheck now has its own named runtime assertion using a correct retained index plus a corrupted view key. Removing that production precheck fails with `left: Some((1,0)), right: None` (`mutation-production-view-guard-red.log`). The earlier test-helper view mutation is not used as production enforcement evidence.

Final focused suite: `review-public-and-allplus-green.log`, 14 passed.

## Quality-review remediation

- No-record fallback now selects the legacy lookup before the retained view precheck, avoiding a duplicate view point multiplication. Non-zero change ownership is computed once and reused when the same destination appears in the output loop.
- The AllPlus completeness test now compares genuinely different record sets: complete `(1,0)` versus incomplete `(0,0)`.
- Production spend enforcement is mutated directly; the exact 8-line mutant diff and matching pre-mutation SHA-256 are retained. The earlier test-helper spend mutation is not used as production evidence.
- The real TEST2 export fixture uses wallet2's complete candidate order and covers every owned destination. The prior 12055-byte attribution was a harness bug (missing additional-key candidate) and is withdrawn; the full 12120-byte golden is preserved. `golden-isolation-ab.log` isolates a one-index mutation with identical tx bytes and exactly one omitted TKI entry.

Final focused suite: `review-quality-focused-green.log`, f1 7 passed and XMR parity 14 passed.

## Notes

- The temporary resolver still accepts the legacy cache argument so Task 2 can be reviewed independently. Task 3 removes that argument and all cache construction after this resolver is accepted.
- Test-only `destination_matches_subaddress_index` is `#[cfg(test)]`; production uses the separate view check plus spend candidate helper to avoid dead code and repeated point multiplication.
