# OpenSBI PMU zero-mask firmware crash reproducer

## Identifiers

- CVE: CVE-2025-63913 (reserved; publication requested)
- CNVD: CNVD-2026-24311
- Security contact: security@rustsbi.com

## Summary

OpenSBI versions 1.3 through 1.6 do not reject a zero `counter_idx_mask`
before processing `SBI_PMU_COUNTER_CFG_MATCH`. An S-mode caller can combine
the zero mask with configuration flags that include `SKIP_MATCH` and
`CLEAR_VALUE`. On OpenSBI v1.3, this causes `sbi_ffs(0)` to produce counter
index 63, followed by an out-of-bounds read of `phs->active_events[63]`.
If execution continues, the `CLEAR_VALUE` path calls `pmu_ctr_write_hw(63, 0)`
and attempts to access the nonexistent CSR `0xb3f`. The M-mode firmware
then crashes, causing a system-wide denial of service.

This reproducer demonstrates the issue on OpenSBI v1.3. Source review shows
that the vulnerable zero-mask handling remains present through OpenSBI v1.6.
The upstream fix is included in OpenSBI v1.7.

## Affected and fixed versions

| Version | Status | Basis |
| --- | --- | --- |
| OpenSBI 1.3 through 1.6 | Affected | v1.3 reproduced; vulnerable path confirmed by source review through v1.6 |
| OpenSBI 1.7 and later | Fixed | Includes upstream commit `69a0f0245f39ea3af4685cab4cb2dda90acd17cd` |

OpenSBI 1.0 through 1.2 also contain earlier zero-mask handling without the
upstream validation helper, but they have not been dynamically verified as
part of this reproducer and are not included in the conservative affected
range above.

## Security impact

- Attack vector: local SBI call from S-mode or HS-mode
- Required privilege: control of privileged supervisor software
- User interaction: none
- Primary impact: complete loss of availability
- Security boundary: malformed supervisor input crashes M-mode firmware

This issue does not provide confidentiality or integrity impact by itself.

## Triggering call

The reproducer makes the following SBI call:

| Register | Parameter | Value |
| --- | --- | --- |
| `a7` | Extension ID | `0x504d55` (`PMU`) |
| `a6` | Function ID | `0x2` (`SBI_PMU_COUNTER_CFG_MATCH`) |
| `a0` | `counter_idx_base` | `0` |
| `a1` | `counter_idx_mask` | `0` |
| `a2` | `config_flags` | `0x4f` |
| `a3` | `event_idx` | `0` (`CPU_CYCLES`) |
| `a4` | `event_data` | `0` |

`config_flags = 0x4f` includes both `SBI_PMU_CFG_FLAG_SKIP_MATCH` and
`SBI_PMU_CFG_FLAG_CLEAR_VALUE`. A zero counter mask is a degenerate input
that should be rejected with `SBI_ERR_INVALID_PARAM`; it must not crash
firmware.

## Root cause

OpenSBI v1.3 performs the range check without first rejecting a zero mask:

```c
if ((cidx_base + sbi_fls(cidx_mask)) >= total_ctrs)
	return SBI_EINVAL;
```

The `SKIP_MATCH` path then derives a counter index with `sbi_ffs()`:

```c
unsigned long cidx_first = cidx_base + sbi_ffs(cidx_mask);

if (phs->active_events[cidx_first] == SBI_PMU_EVENT_IDX_INVALID)
	return SBI_EINVAL;
ctr_idx = cidx_first;
goto skip_match;
```

For the zero mask used by the reproducer, `cidx_first` becomes 63. This first
causes an out-of-bounds read of `active_events`. The `CLEAR_VALUE` flag then
reaches:

```c
if (flags & SBI_PMU_CFG_FLAG_CLEAR_VALUE)
	pmu_ctr_write_hw(ctr_idx, 0);
```

On RV64, `pmu_ctr_write_hw(63, 0)` evaluates `CSR_MCYCLE + 63`, or `0xb3f`.
That CSR does not exist, and OpenSBI prints:

```text
csr_write_num: Unknown CSR 0xb3f
```

## Build

```bash
rustup target add riscv64imac-unknown-none-elf
cargo build --target riscv64imac-unknown-none-elf --release -p repro
```

## Run

```bash
qemu-system-riscv64 \
  -machine virt \
  -display none \
  -kernel target/riscv64imac-unknown-none-elf/release/repro \
  -serial stdio
```

The relevant output on OpenSBI v1.3 is:

```text
OpenSBI v1.3
...
Hello World!
csr_write_num: Unknown CSR 0xb3f
```

Expected safe behavior is to return `SBI_ERR_INVALID_PARAM` without accessing
an out-of-range counter or CSR.

## Remediation

Upgrade to OpenSBI v1.7 or later. The upstream fix adds a common validation
helper that explicitly rejects a zero counter mask:

```c
static bool pmu_ctr_idx_validate(unsigned long cbase, unsigned long cmask)
{
	return cmask && cbase + sbi_fls(cmask) < total_ctrs;
}
```

The helper is used by `sbi_pmu_ctr_cfg_match`, `sbi_pmu_ctr_start`, and
`sbi_pmu_ctr_stop`.

## References

- OpenSBI upstream repository:
  https://github.com/riscv-software-src/opensbi
- Upstream fix:
  https://github.com/riscv-software-src/opensbi/commit/69a0f0245f39ea3af4685cab4cb2dda90acd17cd
- Upstream patch discussion:
  https://lore.kernel.org/r/20250520132533.30974-1-jamestiotio@gmail.com
- RISC-V SBI specification v1.0:
  https://github.com/riscv-non-isa/riscv-sbi-doc/releases/tag/v1.0.0
- SpacemiT K1 downstream fix:
  https://github.com/spacemit-com/opensbi/commit/737dc5063aebc03156adca5608f4cd54a4b5ba2b
- SpacemiT K3 downstream fix:
  https://github.com/spacemit-com/opensbi/commit/f13ce7a102b147e9fd21d67568efb1769d4ad14d

## Reproducer and impact-analysis credits

This reproducer and its impact analysis were prepared by the RustSBI security
team:

- Bingqi Ge
- Zhouqi Jiang
- Zhenchen Wang
- Junxing Zhu
- Ji Qi
- Yanjun Wu

Please confirm each English name spelling before requesting CVE credits.

