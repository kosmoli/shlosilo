#!/usr/bin/env bash
# Prove the XMR review destination capacity fits every limits profile.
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
    # A filtered-out test exits successfully with "0 passed"; require the exact pin to run.
    if ! grep -q 'test result: ok\. 1 passed;' "${log}"; then
        cat "${log}"
        echo "ERROR: ${profile} did not run exactly one XMR review capacity test" >&2
        exit 1
    fi
    grep 'test result:' "${log}"
done
