#!/usr/bin/env bash
# Prove the XMR review destination capacity and style tests fit every limits profile.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

for profile in host luckyfox forgebox pico2 stress-test tiny-test; do
    echo "== XMR review profile: ${profile} =="
    if ! CARGO_TERM_COLOR=never SHLOSILO_LIMITS="${profile}" cargo test --offline --locked --test xmr_review_page \
        configured_destination_capacity_fits_the_profile_review_budget -- --exact >"${log}" 2>&1; then
        cat "${log}"
        exit 1
    fi
    # The capacity pin uses synthetic facts. The full lab fixture exceeds tiny-test's
    # plaintext budget; xmr_review_style uses the documented txes-only repack there.
    # A filtered-out test exits successfully with "0 passed"; require the exact pin to run.
    if ! grep -q 'test result: ok\. 1 passed; 0 failed;' "${log}"; then
        cat "${log}"
        echo "ERROR: ${profile} did not run exactly one XMR review capacity test" >&2
        exit 1
    fi
    grep 'test result:' "${log}"

    if ! CARGO_TERM_COLOR=never SHLOSILO_LIMITS="${profile}" cargo test --offline --locked --test xmr_review_page \
        multi_tx_capacity_matches_the_profile_review_budget -- --exact >"${log}" 2>&1; then
        cat "${log}"
        exit 1
    fi
    if ! grep -q 'test result: ok\. 1 passed; 0 failed;' "${log}"; then
        cat "${log}"
        echo "ERROR: ${profile} did not run exactly one XMR multi-tx capacity test" >&2
        exit 1
    fi
    grep 'test result:' "${log}"

    case "${profile}" in
        tiny-test) expected_branch="tiny-synthetic-refusal" ;;
        *) expected_branch="real-fixture" ;;
    esac
    if ! CARGO_TERM_COLOR=never SHLOSILO_LIMITS="${profile}" cargo test --offline --locked --test xmr_review_page \
        multi_tx_real_fixture_profile_matrix -- --exact --nocapture >"${log}" 2>&1; then
        cat "${log}"
        exit 1
    fi
    if ! grep -q 'test result: ok\. 1 passed; 0 failed;' "${log}"; then
        cat "${log}"
        echo "ERROR: ${profile} did not run exactly one XMR real-fixture profile matrix test" >&2
        exit 1
    fi
    if ! grep -Fq "branch=${expected_branch} " "${log}"; then
        cat "${log}"
        echo "ERROR: ${profile} did not report expected branch=${expected_branch}" >&2
        exit 1
    fi
    grep 'branch=' "${log}"
    grep 'test result:' "${log}"

    if ! CARGO_TERM_COLOR=never SHLOSILO_LIMITS="${profile}" cargo test --offline --locked --test xmr_review_style \
        >"${log}" 2>&1; then
        cat "${log}"
        exit 1
    fi
    # Require a non-zero, unfiltered style-test result so a silent skip cannot pass.
    if ! grep -Eq 'test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;' "${log}"; then
        cat "${log}"
        echo "ERROR: ${profile} did not run the complete XMR review style test target" >&2
        exit 1
    fi
    grep 'test result:' "${log}"
done
