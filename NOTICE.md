# NOTICE — provenance, attribution and modification scope

This repository is a GPL-2.0 derivative of the GhostLock 4.19 work for
Redmi K40 (`alioth`).

## Upstream

Primary source used for this PD1950 port:

- **VastCoreOS3/GhostLock_CVE_2026-43499-4.19_alioth**
  - `exploit/gl12.c`
  - `exploit/target_alioth.h`
  - `tools/probe/stackprobe.c`
  - `LICENSE` / `NOTICE`

The alioth NOTICE records that `gl12.c` derives from:

- Repobor/ghostlock-cve-2026-43499-4.19-thyme (GPL-2.0)
- ccp-p/ghostlock-cve-2026-43499-4.19-k40
- IonStack/CVE-2026-43499 (Apache-2.0)

The exploit mechanism (five-thread futex PI stage orchestration, stack stamp,
`rb_erase_cached` consumer) is upstream work. This repository is an independent
device port and hardening/debugging effort for PD1950; it does not claim
original authorship of the core GhostLock technique.

## PD1950 changes in this repository

`src/gl12_pd1950.c` is a modified `gl12.c`; `src/target_pd1950.h` replaces
`target_alioth.h`; `tools/stackprobe_nex.c` is a re-windowed copy of the alioth
stack probe.

Major changes from the alioth source:

1. New PD1950 target constants (`init_cred`, `real_cred`, `cred`, `init_task`,
   PI fields, measured `WAITER_DEPTH`/`STAMP_DEPTH`).
2. KASLR hot offsets changed to the PD1950 syscall dispatcher; `__schedule`
   offset changed.
3. Current-task discovery replaced by a perf `prepare_creds` anchor sampling
   `x23` (`mrs x23, sp_el0`).
4. Added `leak_current_anchor`, per-thread HB perf IP/LR/register sampling,
   same-process `/proc/self/task/<tid>/stack` diagnostics, and several oracle
   modes (`zerocomm`, `writetest`, `initptr`, `spinreal`, `fastcred`, `fullroot`).
5. `stamp_waiter()` restored to the raw fixed-length `setsockopt` copy and
   deliberately performs **no syscall after stamping**.
6. Fake `rt_mutex` moved from alioth's low stack `+0x100` to the freshly
   zeroed stamp buffer at `stack_base+0x3c80` (`W-0x60`).
7. Added two-stage `fullroot`: write `real_cred`, then retry writing `cred`,
   verifying via `getuid/geteuid` and publishing the result through
   `PR_SET_NAME("R0_0")`.
8. Added the externally observable write oracles and the final verification
   logic used on real hardware.

The stock alioth target header and unrelated SukiSU/LKM components are not
bundled.

## CVE-2026-143204 / UAR companion work

The PD1950 port was developed alongside a separate temporary-root effort for
CVE-2026-143204 on the same phone. No UAR source, binary, daemon or helper is
linked into this repository's exploit binary. The companion effort was used
for independent cross-checks of PD1950 symbol addresses and SELinux/observability
constraints; its code and artifacts are not part of this runtime dependency.

## License

The repository is licensed under GNU GPL version 2. See `LICENSE`.
