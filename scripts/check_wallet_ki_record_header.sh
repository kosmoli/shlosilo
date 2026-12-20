#!/usr/bin/env bash
# Compile-time probe for the generated WalletKiRecord C ABI.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

cc -std=c11 -fsyntax-only -I. scripts/probes/wallet_ki_record_header.c

echo "wallet KI record header OK (C initializer and layout)"
