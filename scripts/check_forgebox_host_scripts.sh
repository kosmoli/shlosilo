#!/usr/bin/env bash
# Run the ForgeBox C-host regressions that used to sit red and uncalled.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

PYTHON="${PYTHON:-python3}"

# The pairing and carousel harnesses link the real POSIX staticlib. Build it once
# here so a missing/stale artifact fails before any source-level check runs.
cargo build --offline --locked -p shlosilo-host-sim --release

for script in test_wrap.py test_no_session_sign_guard.py test_review_session_route.py test_pairing_flow.py test_carousel_ffi.py test_product_entropy.py test_product_identity.py test_product_handle_cleanup.py test_product_workspace.py test_smoke_workspace.py; do
    echo "== ForgeBox host regression: ${script} =="
    "${PYTHON}" "flux/forgebox/scripts/${script}"
done

echo "== ForgeBox host regression: test_qr_render.py =="
if ! "${PYTHON}" -c 'import PIL, zxingcpp' >/dev/null 2>&1; then
    echo "ERROR: test_qr_render.py requires Pillow and zxing-cpp in ${PYTHON}" >&2
    exit 1
fi
"${PYTHON}" flux/forgebox/scripts/test_qr_render.py

echo "PASS: all ForgeBox C-host regressions"
