# PD1950 SukiSU one-click v2.0.0

Single-boot SukiSU root on vivo NEX 3S (PD1950, 4.19.81-perf+, Android 10): GhostLock loads the experimental LKM, the `ksu` SELinux type is written into the live policydb, shell and one App UID reach a real `u:r:ksu:s0` root, and the grant is persisted to `/data/adb/ksu/.allowlist`.

Nothing is flashed. No partition, no devinfo, no bootloader change. Everything lives in RAM plus `/data/local/tmp` and `/data/adb`; a reboot drops the module, the `ksu` type and the kernel allowlist.

## Quick start

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run_oneclick_ksu.ps1
```

The script reboots to a clean boot, verifies every payload hash on both ends, loads the module, waits for `Live`, applies the SELinux policy, grants the App profile, runs the acceptance checks, and exits non-zero if any check fails.

Options: `-SkipReboot`, `-GrantUid 10227 -GrantKey me.weishu.kernelsu`, `-DeniedUid 10248`, `-Serial <device>`.

## Verified on device

```text
kernelsu 417792 1 - Live 0x0000000000000000 (OE)
getenforce -> Enforcing

/data/local/tmp/ksu-su -c id
uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0
CapPrm/CapEff/CapBnd = 0000003fffffffff   NoNewPrivs=0   Seccomp=0

/data/local/tmp/execsu id 10226   -> uid=0(root) context=u:r:ksu:s0
/data/local/tmp/execsu id 10248   -> execv: No such file or directory, rc=127

UID_GRANTED_ROOT uid=10226 granted=1
GET_APP_PROFILE uid=10226 key=com.sukisu.nova allow_su=1 use_default=1
NEW_GET_ALLOW_LIST count=1 total=1 uids=[10226]
.allowlist size=792, FILE_MAGIC 0x7f4b5355, version 4, profile 784 bytes

one-click acceptance: 8 PASS, SUMMARY failures=0
```

## What it fixes

- `compat/shims419.c` forwarded same-name kernel symbols through `kallsyms_lookup_name`, which on this build resolved back to the module's own wrappers and produced a tail-call loop (`ebitmap_set_bit`, `__rcu_read_lock` spinning in place). Renamed to unique `ksu_shim_*` symbols.
- PD1950 kallsyms has no `ebitmap_set_bit`; the old shim returned `-ENOSYS`, so a freshly added type never got its attribute/permissive bits and `security_secctx_to_secid("u:r:ksu:s0")` failed. The Linux 4.19 algorithm is now implemented in-module against `ebitmap_node_cachep`.
- 4.19 `handle_sepolicy` edits the live `selinux_state.ss->policydb` in place and cannot roll back, so `ksud sepolicy patch` rc0 proves only that the parser accepted the batch; kernel state must be read back through `ksu_appctl status`.
- `__rcu_read_lock` now performs the real PREEMPT_RCU nesting increment (`current->rcu_read_lock_nesting`, offset `0x488`, from the vendor layout minus the recovered `0x20` field shift) and pairs with the kernel-exported `__rcu_read_unlock`.
- `execve` of `/system/bin/su` (absent on this system) is redirected to `/data/adb/ksud` through a user-stack scratch buffer, gated by the KSU allowlist.

## Known limitations

- **Loading this module makes third-party App startup abort.** On a clean boot with no module, both the official SukiSU Nova manager and the older KernelSU manager stay alive; after the module reaches `Live`, both die with `Fatal signal 6 (SIGABRT)` and `crash_dump helper failed to exec`, with no Java/native backtrace. Permissive/allowlist, the empty RCU shim, the `sys_enter` tracepoint, all of `ksu_syscall_hook_manager_init` and `ksu_syscall_hook_init` have each been ruled out by bisect; the responsible initializer is still unknown. The manager UI therefore cannot start or report the kernel.
- `ksu` is permissive, not a minimal enforcing policy.
- Grants are made with the in-tree `ksu_appctl` tool; the manager UI and `ksud` have no authorisation command here, and the experimental build lets `only_manager()` accept `uid==0`.
- The in-kernel async `ksu_persistent_allow_list()` was not observed to write; `.allowlist` is written by `ksu_appctl` in the kernel's own format. Reload across reboot is unverified.
- Experimental only. Do not run this module on a daily-driver device.
