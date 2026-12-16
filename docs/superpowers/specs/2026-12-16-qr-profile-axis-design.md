# QR Profile Axis and Directional UR Caps

Date: 2026-12-16

Status: D1 removal, QR profile axis, and directional cap split approved; LuckyFox uses inbound/outbound = 1024/1024

Scope: LuckyFox QR controls, build declarations, UR fountain capacity sizing

## Problem

The current QR implementation hard-codes three density levels, three speed levels, lowercase byte mode, and one shared `ur_source_fragments_max` for both outbound encoding and inbound decoding. This creates three problems:

1. D1 is too small to be operationally useful.
2. Raising the shared fragment cap to cover D1's maximum payload also enlarges the inbound decoder workspace; `8192` exceeds the LuckyFox decode-pool budget.
3. Firmware that does not target Cake cannot select QR alphanumeric mode, even though it would allow larger fragments at the same QR versions.

## Decisions

### D1 — Remove D1

The product density set is exactly D2 and D3. `DensityLevel::L1` is removed from the shell policy, LuckyFox mapping, labels, tests, demo, and documentation.

### D2 — Split inbound and outbound fragment caps

`ur_source_fragments_max` is replaced by two independent resource ceilings:

- `ur_inbound_fragments_max`: maximum source-fragment count accepted by the local UR decoder.
- `ur_outbound_fragments_max`: maximum source-fragment count produced by the local UR encoder.

LuckyFox uses `inbound = 1024` and `outbound = 1024`. The decoder workspace remains sized by the inbound cap. The fountain encoder and its alias sampler become const-generic over the outbound cap, so outbound policy changes no longer resize decoder pools.

There is no current LuckyFox memory saving because both caps are 1024. The value is architectural: a future QR profile can change outbound capacity without changing the inbound decoder budget. The earlier 4096/1024 and 43 KiB saving claim was based on a misread of the committed profile and is withdrawn. Existing decode-pool budget tests and the 1.4 MB ratchet remain unchanged except for renaming the constant they inspect; this refactor must not relax them.

### D3 — Add a named QR profile axis

QR policy is a build axis orthogonal to limits and chains:

- `limits/<name>.toml` remains resource ceilings only.
- `builds/<name>.toml` declares `limits`, `chains`, `target`, `role`, and optional `qr`.
- `qr/<name>.toml` declares QR encoding policy.
- `scripts/build_declared.sh` exports `SHLOSILO_QR_PROFILE`.
- Root `build.rs` includes the QR profile name and file SHA-256 in `BUILD_FINGERPRINT`.
- LuckyFox `build.rs` validates the selected QR profile and generates carrier constants.

Alphanumeric mode is a build-time choice, not a runtime toggle. Runtime K1/K2 still adjust density and speed among the configured tiers.

## QR Profile Schema

Initial profiles:

- `qr/cake-d2d3.toml`: lowercase `ur:`, byte mode, D2/D3 fragments 99/570 B.
- `qr/alphanumeric-d2d3.toml`: uppercase `UR:`, alphanumeric mode, D2/D3 fragments 107/580 B.

Example:

```toml
schema_version = 1
text_mode = "byte"              # byte | alphanumeric
default_density = "d3"          # d2 | d3
default_speed = "s2"            # s1 | s2 | s3

[density.d2]
fragment_len = 99
version = 10
module_px = 2

[density.d3]
fragment_len = 570
version = 25
module_px = 1

[speed.s1]
dwell_ms = 400

[speed.s2]
dwell_ms = 120

[speed.s3]
dwell_ms = 80
```

Validation rules:

- `schema_version` must be 1.
- `text_mode` is exactly `byte` or `alphanumeric`.
- `default_density` and `default_speed` must name declared entries.
- Both `density.d2` and `density.d3` are required.
- All three speed entries are required.
- `fragment_len > 0`, `1 <= version <= 40`, `module_px > 0`, `dwell_ms > 0`.
- Unknown keys or sections are rejected.
- The file is a strict ASCII subset: non-ASCII bytes and control characters are rejected, including inside comments; only ASCII space and tab are accepted as inline whitespace.
- Integers are plain non-negative ASCII digits with no leading zeros (`01` is rejected).
- Generated compile-time assertions always require each fragment to fit `UR_ENCODE_FRAGMENT_LEN` and each geometry to fit the 128×128 glass with `QUIET_MIN_PX`.
- Static text exports never apply `text_mode`; only UR carousel frames are case-folded.

## Build Declaration

`builds/<name>.toml` gains an optional top-level `qr` string. Omitting it means `qr_profile=none`, which is valid for non-QR builds. LuckyFox requires a named profile for declared builds and always requires an explicit `SHLOSILO_LIMITS=luckyfox`; a missing or different limits profile fails closed. Bare development builds default the QR profile to `cake-d2d3` but must still name the LuckyFox limits profile.

New manifests:

- `builds/luckyfox.toml` → `qr = "cake-d2d3"`.
- `builds/luckyfox-alphanumeric.toml` → `qr = "alphanumeric-d2d3"`.

The wrapper rejects an unknown QR profile name or missing `qr/<name>.toml` before cargo starts.

### LuckyFox chain scope

LuckyFox manifests currently enable all three chains (`btc,eth,xmr`). `flux/shell` still enables that full set, so LuckyFox is not chain-subset capable in this batch: `flux/luckyfox/build.rs` rejects any present `SHLOSILO_CHAINS` value other than `btc,eth,xmr`, and the declared-build wrapper fails closed with the same carrier-specific message before cargo starts.

Making `flux/shell` chain-neutral is an independent follow-up, not part of Task 8.2. The QR profile axis remains orthogonal to limits and chains.

## Build Identity

`BUILD_FINGERPRINT_SCHEMA` moves from 2 to 3 for the QR profile axis. The directional cap split then moves it from 3 to 4 because the canonical limits key set changes: `ur_source_fragments_max` is replaced by `ur_inbound_fragments_max` and `ur_outbound_fragments_max`. The canonical encoding adds:

```text
qr_profile=<name|none>
qr_profile_sha256=<64 hex|absent>
```

The generated Rust constants and C identity macros expose the same values. `build_identity.txt` and declared-build receipts include both fields. A different QR profile therefore produces a different build identity even when source, limits, target, and chains are unchanged.

## Shell and Carrier Wiring

### Shell

- `DensityLevel` contains only `L2` and `L3`.
- `QrControls::with_defaults(density, speed)` allows the carrier to inject profile defaults.
- `Default` remains D3/S2 for non-LuckyFox consumers and tests.
- Density adjustment is a two-state transition; boundary input is a no-op.
- Speed remains S1/S2/S3.

### LuckyFox

- `qr_controls.rs` reads generated density and speed constants.
- `DensitySpec` keeps `fragment_len`, `version`, and `module_px`.
- `QrTextMode` is `Byte` or `Alphanumeric`.
- Product carousels store the selected text mode. `advance()` upper-cases the carrier-owned frame buffer in place when the mode is alphanumeric; forms continues to emit canonical lowercase UR text.
- Legacy carousels and static text exports remain byte mode.
- `--dump-frames` reports the same text that is placed on the glass.

## Directional Cap Refactor

`forms/encoding/fountain.rs`:

- `MAX_SEQUENCE_COUNT` becomes the inbound cap and is renamed `MAX_INBOUND_SEQUENCE_COUNT` internally where clarity matters.
- `Weighted<const N: usize>` and `FountainEncoder<'a, const N: usize>` carry their own array sizing.
- `choose_fragments_into` is const-generic over the same cap.
- Decoder types continue using `UR_INBOUND_FRAGMENTS_MAX`.
- `UrMultipartEncoder` uses `FountainEncoder<'a, { UR_OUTBOUND_FRAGMENTS_MAX }>`.

`forms/ur/ur_multipart.rs`:

- `parse_frame` validates incoming `count` against the inbound cap.
- Outbound construction validates fragment count against the outbound cap.

`build.rs`:

- The limits schema accepts both new keys and rejects the removed shared key.
- Outbound reachability is checked against `sign_output_bytes / ur_encode_fragment_len`.
- Inbound reachability is checked against `ur_payload_max / ur_inbound_fragment_max`.
- Existing decode-pool budget tests continue to enforce the inbound workspace ceiling.

## Profile Values

| Profile | Inbound cap | Outbound cap |
|---|---:|---:|
| luckyfox | 1024 | 1024 |
| host | 1024 | 1024 |
| forgebox | 1024 | 1024 |
| pico2 | 1024 | 1024 |
| stress-test | 4096 | 4096 |
| tiny-test | 32 | 32 |

## Testing and Gates

1. Profile schema tests cover valid profiles, unknown keys, missing entries, invalid defaults, zero values, and invalid geometry.
2. Shell tests cover D2↔D3 only, configured defaults, and speed behavior.
3. Carousel tests cover lowercase byte mode and uppercase alphanumeric mode, including `--dump-frames` text and unchanged static-text output.
4. Capacity tests generate maximum legal payloads for every outbound UR type under both profiles and assert exact version, module scale, frame length, and fragment count.
5. Consumer regression runs Cake's pinned Dart decoder against lowercase multipart output. Alphanumeric output is checked with the same decoder, which is case-insensitive.
6. `size_of::<Weighted<N>>()` and encoder workspace size are recorded for inbound and outbound caps.
7. Root budget tests run with LuckyFox limits and must remain green without raising the inbound pool.
8. `scripts/check_qr_profiles.sh` builds/tests LuckyFox under both QR profiles, exercises the declared-build wrapper for both profiles, verifies that the generated identity names the selected profile, and rejects malformed schema input, missing/non-LuckyFox limits, over-cap fragments, and chain subsets.
9. The QR profile gate runs in `scripts/gates_run.sh` and CI.

## Non-Goals

- No runtime alphanumeric toggle.
- No D1 reintroduction.
- No change to forms' canonical lowercase UR output.
- No change to signing, review, export semantics, or static text bytes.
- No QR controls for pico2, forgebox, or desktop in this batch.

## Migration

The pre-change lowercase patch is archived at `~/works/shlosilo-qr-density-122-20261215/pre-qr-profile-20261216/`. Implementation starts from clean HEAD `ff48faac`; the invalid `8192` candidate is not committed.
