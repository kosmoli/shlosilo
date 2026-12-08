# LuckyFox rkaiq default with emergency self fallback

Date: 2026-12-09
Status: approved

## Decision

- The LuckyFox product default exposure owner is the official `rkaiq_3A_server`.
- `--ae self` remains supported only as a diagnostic and emergency fallback.
- A product launch wrapper owns daemon lifecycle; the carrier does not spawn or kill processes.
- External mode fails closed when the expected rkaiq daemon is not healthy.

## Evidence

The same 506-byte `ur:xmr-output` at the same 8–10 degree angle did not decode with the
self-controlled frame (`exposure=1624 / gain=459`), while rkaiq converged to
`exposure=408 / gain=374` and decoded in 104 ms. A complete product-mode mainnet flow followed:
TEST2 plate → 13-frame unsigned → review → 6730-byte signed artifact → Feather broadcast →
block 3823593. The transaction is
`49e3cb32083ff0a819e4411aa714cc60da173fe59a3b9914ce894d74546e9f1a`.

## Architecture

### Carrier

- `--ae` defaults to `rkaiq`.
- Before opening the camera in External mode, verify the daemon pidfile and `/proc/<pid>/exe`.
- A missing, stale, or wrong-executable daemon is a startup error; the carrier must not silently
  run with the last sensor settings.
- `--ae self` keeps the existing controller and sensor writes unchanged.

### Product wrapper

`flux/luckyfox/scripts/start_product.sh`:

1. Reuse a healthy rkaiq daemon when one is already running.
2. Otherwise start `/oem/usr/bin/rkaiq_3A_server --silent` with the board library path and a log.
3. Verify the daemon is alive before starting the carrier.
4. Start the carrier with `--product --network monero-mainnet`; rkaiq is the binary default.
5. On exit, stop the carrier and stop the daemon only if this wrapper started it.

`flux/luckyfox/scripts/rollback_self.sh`:

1. Stop any rkaiq daemon so it cannot contend with the self-controlled sensor writes.
2. Start the carrier with `--product --network monero-mainnet --ae self`.
3. Verify the running process and log `ae SelfControlled`.

The wrapper is the supported product entrypoint. Direct carrier invocation in External mode is
allowed only when the daemon preflight passes.

## Tests

- CLI default is External; `--ae self` and `--ae rkaiq` remain the only accepted values.
- Daemon preflight accepts a live pidfile whose `/proc/<pid>/exe` matches the expected daemon.
- Daemon preflight rejects a missing pidfile, malformed pid, dead pid, and wrong executable.
- External mode still produces zero sensor-write requests.
- Shell scripts pass `sh -n`; a mock board-root lifecycle test proves reuse, startup, cleanup,
  and rollback behavior without touching the real board.

## Acceptance

1. LuckyFox tests and clippy pass.
2. The full 47-gate batch passes in the isolated worktree.
3. A clean armv7 release is archived with commit identity and SHA-256.
4. On-board regression: wrapper starts daemon and carrier; identity/args are correct; a real QR
   decodes; wrapper exit cleans up the daemon it started.
5. Rollback regression: `rollback_self.sh` stops rkaiq, starts `--ae self`, and the product log
   reports `ae SelfControlled`.
6. The normal product process is restored after the regression.
