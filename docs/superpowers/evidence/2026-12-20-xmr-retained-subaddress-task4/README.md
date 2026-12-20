# Task 4 evidence — post-cache carrier budgets

- Base HEAD: `4a4fbc15` (Task 3).
- Status: measurements and candidate budget changes complete; no hardware action or firmware flashing.

## Measured layouts

| Surface | Measurement | Evidence |
| --- | --- | --- |
| Host `KeySession` | 144 B | `host-key-sizes.log` |
| Host QR/SE keysource workspace | 183 B | `host-key-sizes.log` |
| ForgeBox target QR/SE workspace query | 171 B (`movs r0, #171`) | `target-ws-len-disassembly.log`, `candidate-ws-disassembly.log` |
| Baseline `g_key_ws` | 12,288 B at `0x200118c4` | `target-ws-len-disassembly.log` |
| Baseline `_ebss` | `0x200858d4` | `~/works/shlosilo-acceptance/retained-indices-20261221/task4/forgebox-baseline.map` |
| Candidate `g_key_ws` | 256 B at `0x20011360` | `candidate-symbols.log` |
| Candidate `_ebss` | `0x200829d4` | `~/works/shlosilo-acceptance/retained-indices-20261221/task4/forgebox-candidate.map` |
| Candidate QR pool | `0x20084000..0x200EA800` | source + candidate linker map |
| Candidate pool margin | 5,676 B (`0x20084000 - 0x200829d4 = 0x162c`) | candidate map |
| Pool end vs parser | below `0x200FC000` | linker layout |

The target query is authoritative for the runtime open-capacity check. `KEY_WS_MAX=256` leaves 85 B above the 171 B target query; it is a carrier static budget, not an ABI freeze.

## Candidate changes

- `KEY_WS_MAX`: 12,288 → 256.
- QR pool: `0x20086000` → `0x20084000`.
- Linker assert, runtime guard, allocator handoff comment and FreeRTOS heap comment now name `0x20084000`.
- `tests/forgebox_key_cache_guards.rs` now pins the measured 256 B budget while retaining the watchdog-window guard.
- ForgeBox BSS: 914,352 → 902,320 B (−12,032 B).

Both baseline and candidate firmware builds completed with RC 0 (`forgebox-baseline-build.log`, `forgebox-candidate-build.log`). The candidate linker assertion passed, proving the restored pool does not overlap `.bss`.

## LuckyFox static frame

The final armv7 musl release `product::import_plate` prologue is:

- `push {r4-r10, lr}` = 32 B
- `sub sp, sp, #312` = 312 B
- static frame = **344 B**

Evidence: `luckyfox-import-plate-prologue.log`; release build: `luckyfox-release-build.log`.

The cache-era 22,800 B frame is historical and is not used as a current measurement. This 344 B figure is a static frame measurement only, not a runtime stack high-water mark; the latter remains an operator-gated board measurement.

## Remaining

- Final full gate batch and final dual review.
- Clean delivery builds with committed identities.
- Same-request firmware A/B and real Cake/Feather acceptance.
