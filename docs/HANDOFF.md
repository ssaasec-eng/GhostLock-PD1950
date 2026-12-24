# vivo NEX 3S (PD1950) SukiSU / KernelSU 完整交接文档

更新时间：2026-12-25 00:48 (CST)

本文档是当前有效版本，覆盖旧的中间过程记录。设备为 **vivo NEX 3S / V1950A / PD1950，Android 10，内核 `4.19.81-perf+` #1 SMP PREEMPT Mon Apr 28 00:30:56 CST 2025 aarch64**，操作只针对这一精确固件/内核。

## 1. 目标、当前结论和边界

原始目标：让 SukiSU v3.0.0 内核模块加载完成，让 SukiSU 管理器识别内核，并最终让 `su -c id` 返回 uid 0。

**已验证到当前进度的结论：**

- SukiSU PD1950 模块可以在一次 boot 内加载到 `Live`，初始化到 `KSTEP(44)` 并返回成功。
- `ksud` 3.0.0 已能通过内核 tracepoint 安装的驱动 fd 识别内核：`debug version` / `debug info` 正常返回 `version: 30000`、`uapi_version: 6`、`lkm: true`、`late_load: true`。
- `ksud debug su` 和 `exec -a su /data/local/tmp/sutool -c id` 均实测得到真正的 `uid=0 euid=0`，但 SELinux 上下文是 **`u:r:shell:s0`**（shell 域 root），不是 `u:r:ksu:s0`。
- 从普通 adb shell 到 shell 域 root 的流程已做成一键 PoC，从干净 reboot 实测通过；入口是 `repo/scripts/run_sukisu.ps1`。
- 已提交 Git commit：`588b811 Add PD1950 SukiSU one-click PoC reaching shell-domain root`。

**尚未完成，不能误报：**

1. **字面意义的 `su -c id` 不可用**：`/system/bin/su` 不存在；SukiSU 的 `/system/bin/su → /data/adb/ksud` sucompat dispatcher 未安装，因为无法安全修补 `sys_call_table`。`/data/local/tmp/su` 路径也被 vendor SELinux 拒绝。
2. **SukiSU 管理器 UI 启动即 SIGABRT**（`Fatal signal 6`）；即使 `/data/adb/ksud` 已写入仍存在。原因是启动期 native/运行时路径，未拿到有效后堆栈。
3. **没有 `u:r:ksu:s0`**：`apply_kernelsu_rules()` 仍是 bypass，live SELinux policy 里没有 `ksu` / `ksu_file` 类型；内置 root profile 的 SELinux 域被设为 `u:r:shell:s0`，以绕过 `u:r:init:s0` / `vendor_init` 下执行白名单和输出限制。
4. 当前 root 不能访问 `/data/adb`（shell 域受限），所以已安装的 `/data/adb/ksud` 不保证可复用或跨重启持久化。
5. 最终模块保留 `ksu_mark_progress()` / `msleep()` 诊断进度标记，启动时会改写 `/proc/sys/kernel/perf_event_paranoid` 为进度码，且 init 会多花几十秒，不是清理后的生产版本。
6. 本阶段没有进行、也不会包含任何 devinfo 分区读取或刷写操作。

## 2. 设备与环境

| 项 | 值 |
|---|---|
| 设备 | vivo NEX 3S，型号 V1950A / PD1950 |
| adb 序列号 | `fe07f865` |
| 系统 | Android 10 |
| 内核 | `4.19.81-perf+ #1 SMP PREEMPT Mon Apr 28 00:30:56 CST 2025 aarch64` |
| 固件 | `PD1950_A_7.9.35` |
| 工作目录 | `E:\workspace\nex3s_ksu` |
| 旧参考工作区 | `E:\workspace\nex3s\work`（Image、config、kallsyms、relocs、policy CIL 等） |
| adb | 统一用 `D:\adb\adb.exe`，避免混用 PATH 里另一版 adb 导致 protocol fault |
| NDK clang | `E:\workspace\nex3s\work\toolchain\android-ndk-r29\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd` |

设备侧统一目录：`/data/local/tmp`。主要文件：

```text
/data/local/tmp/gl12_nex           GhostLock 二进制
/data/local/tmp/ksu_handoff.so     接管库（当前为 repo/bin/ksu_handoff.so）
/data/local/tmp/h.so               -> ksu_handoff.so
/data/local/tmp/kernelsu.ko        PD1950 SukiSU 模块
/data/local/tmp/ksud               6.8MB Rust ksud（由 APK 提取）
/data/local/tmp/stop_at            当前期望 44
/data/local/tmp/ksud_test.log      setup 阶段的调试输出
```

设备在压力/失败后会掉线 1–3 分钟并自行重启；runner 会轮询 `adb get-state` 与 `getprop sys.boot_completed`。

## 3. 当前已验证产物和哈希

| 产物 | 路径 | SHA-256 | 大小 |
|---|---|---|---|
| GhostLock | `repo/bin/ghostlock-pd1950` | `04494c582bc2413ccb417c1fa5964973bd4be629a6baa90a4ba6fc691c7401f3` | 50640 |
| 接管库 | `repo/bin/ksu_handoff.so` | `bcc93b035160e9da6126bf3be5596c2c8aec40f850b2f0e1ce685045abeb18e4` | 28296 |
| ksud（APK native） | `repo/bin/ksud` | `726f2b42d4c092c3e0222ca9c484e91c0ba71f03690f2ffe5a2041d8f230e187` | 6849760 |
| 内核模块 | `repo/lkm/sukisu/kernelsu-pd1950-v3.0.0.ko` | `19a646fd2f0cca38170cbfb1f7bbf80de024d3f15dffbc9566d93a22380cfb8c` | 396312 |
| 一键脚本 | `repo/scripts/run_sukisu.ps1` | `ce9352fed266a85e68e5326e8a35163d4600d7923b2d8d099800d396ca65c4b0` | - |
| SukiSU APK | `repo/apk/SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk` | `1202adb835a64d8b3df703da7884a2966f8728c131cffb29fb5f48d31d81ac85` | 12016450 |

`ksu_handoff.so` 是 `bcc93b...`；`repo/build/ksu_handoff.so` 与它相同。旧的 `ksu_handoff2.so` / `o1.so` 等是历史调试产物，不应再用。`kernelsu-alioth-v3.0.0.ko` 是非目标机型历史产物，已从提交中排除。

## 4. 一键 PoC 使用方式（当前进度终点）

### 4.1 运行

```powershell
cd E:\workspace\nex3s_ksu\repo
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_sukisu.ps1 -Adb D:\adb\adb.exe
```

可选参数：

```text
-Attempts <N>          最大尝试次数，默认 8
-MonitorSeconds <N>    单次尝试监控秒数，默认 240
-BootTimeoutSeconds    开机等待秒数，默认 240
-Serial <serial>       指定 adb 序列号
```

### 4.2 脚本流程

1. 等待设备 online 且 `sys.boot_completed=1`。
2. 对 `gl12_nex`、`ksu_handoff.so`、`ksud`、`kernelsu.ko` 做本地 SHA-256 校验，拒绝任何哈希不匹配的 payload；然后 push 到 `/data/local/tmp`、设置模式并核对设备端哈希。
3. 写 `/data/local/tmp/stop_at=44`、建立 `h.so` 符号链接、设置 `security.perf_harden=0`、清理旧日志。
4. 执行 `LD_PRELOAD=/data/local/tmp/h.so ./gl12_nex fullroot`；接管库在特权域下加载模块、执行 setup。
5. 轮询 `/proc/modules` 直到出现 `kernelsu ... - Live`。
6. 调用 `echo id | timeout 8 /data/local/tmp/ksud debug su`，要求同时看到 `uid=0(root)` 与 `context=u:r:shell:s0`。
7. 失败、模块未到 Live 或验证失败时，自动 `adb reboot` 后继续下一次尝试；成功退出码 0。

### 4.3 干净 reboot 实测输出

实测日志在 `work/run_sukisu_test.log`，脚本退出码 0：

```text
[00:37:54] MODULE kernelsu 475136 1 - Loading 0x0000000000000000 (OE+)
[00:38:51] OUTCOME=live
[00:38:51] LIVE kernelsu 417792 1 - Live 0x0000000000000000 (OE)
[00:38:52] verification output: uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
[00:38:52] SUCCESS: ksud debug su reached uid=0 shell-domain root (u:r:shell:s0)
```

### 4.4 当前设备状态（2026-12-25 00:48 复核）

```text
kernelsu 417792 1 - Live 0x0000000000000000 (OE)
Enforcing
echo id | timeout 6 /data/local/tmp/ksud debug su
uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
```

### 4.5 复现的等价值入口

```sh
echo id | /data/local/tmp/ksud debug su
exec -a su /data/local/tmp/sutool -c id
```

第二条依赖 `work/su_client.c` 编译出的 `/data/local/tmp/sutool`（不在最小一键 payload 中）。两条都不是字面 `/system/bin/su`。

## 5. Git 状态与仓库结构

仓库：`E:\workspace\nex3s_ksu\repo`，`main` 分支，最新提交：

```text
588b811 Add PD1950 SukiSU one-click PoC reaching shell-domain root
8fdad21 GhostLock PD1950 v1.0.0: verified CVE-2026-43499 root PoC
```

提交后工作树应为空（无未提交改动）；没有 push。提交内容：

- `scripts/run_sukisu.ps1` 一键脚本
- `bin/ghostlock-pd1950`、`bin/ksu_handoff.so`、`bin/ksud`
- `lkm/sukisu/`：PD1950 模块、patches、overrides、compat、mod_glue、build.sh/check-exports.sh
- `sukisu/ksu_handoff.c`、`sukisu/ksu-setup.sh`
- `docs/SUKISU_POC.md`、`docs/HANDOFF.md`、更新后的 `README.md`、`SHA256SUMS`
- `src/gl12_pd1950.c`、`src/target_pd1950.h` 的早期 PD1950 改动

`.gitignore` 排除 `build/`、`lkm/sukisu/out/`、`*.log` 等；`.gitattributes` 将 `*.so`、`*.ko`、`*.apk`、`bin/*` 标为二进制。`SHA256SUMS` 由仓库内跟踪文件生成，当前为 64 条。

工作目录分区：`repo/` 是交付仓库，`work/` 是研究、临时探针、日志和构建脚本，不纳入 Git 提交。`HANDOFF.md` 位于工作区根，同时复制到 `repo/docs/HANDOFF.md`。

## 6. 内核事实与偏移（PD1950 实测）

### 6.1 符号偏移（相对 `g_text`）

```text
init_cred                    g_text + 0x23b6d30
init_stack                   g_text + 0x2380000
kallsyms_lookup_name         g_text + 0x16f490
sig_enforce                  g_text + 0x23ecc18  (.data，可写)
modules_disabled             g_text + 0x27fbe18  (实测为 0)
sysctl_unprivileged_bpf_disabled g_text + 0x238e280
sysctl_perf_event_paranoid   g_text + 0x238e284  (对齐注意)
selinux_state                名义 g_text + 0x1d32b68，ro_after_init/只读
sys_call_table               g_text + 0x1581ea0
__arm64_sys_ni_syscall       g_text + 0x58230（native wrapper）
kimage_voffset               g_text + 0x1d31f70（运行值曾读出，模块最终未依赖）
```

`g_text` 由原版 `gl12` 泄露；KASLR 下 `runtime = g_text + offset`。

### 6.2 `task_struct`、`cred`、安全结构

```text
task_struct.comm             0x7a0
task_struct.real_cred        0x7d0
task_struct.cred             0x618
task_struct.pid              0x5e8
task_struct.tgid             0x5ec
task_struct.real_parent      0x5f8
task_struct.group_leader     0x638
task_struct.mm               0x538
task_struct.flags            0x64
task_struct.files            0x7e8
task_struct.fs               0x7e0
cred.security                cred + 0x78
cred.user                    cred + 0x80
cred.user_ns                 cred + 0x88
cred.group_info              cred + 0x90
cred.ucounts                 cred + 0xa8
sizeof(cred)                 0xb0

task_security_struct: osid+0, sid+4, exec_sid+8, create_sid+12,
                      keycreate_sid+16, sockcreate_sid+20; sizeof 24
```

`struct file.f_inode = file + 0x20`，`f_security = file + 0xd0`，`private_data = file + 0xd8`；`struct inode.i_security = inode + 0x38`；`inode_security_struct.sid = isec + 0x1c`、`sclass +0x20`（u16）、`initialized +0x22`（u8，运行时为 1）。实测 tmpfs inode qword 为 `0x0001000700000051`（sid=0x51、sclass=7、initialized=1）。

### 6.3 SELinux 事实

- `selinux_state` 字段：`disabled +0`、`enforcing +1`、`checkreqprot +2`、`initialized +3`、`policycap[6] +4..`、`avc +0x10`、`ss +0x18`；位于只读页，直接 GhostLock 写会 panic。
- `finit_module` 先走 SELinux `module_load`，再看签名；`init_module(NULL file)` 对任何域都无 `self module_load`，一律 EACCES。
- `finit_module` 需要 inode 标签 `vendor_file`（伪造 inode sid=33）且源域 `ueventd`/`vendor_init`/`vendor_modprobe`。
- live policy 不允许任何域对 `vendor_file` 执行 create/write/relabelto；因此伪造 inode sid 通过 SELinux 后进入签名检查。
- `sig_enforce=1` 时返回 `ENOKEY(126)`；替零 `sig_enforce` 后模块可进入 init。
- 当前 live policy 中**没有** `ksu` / `ksu_file` 类型；只有既有的 `su` 类型。

## 7. GhostLock 接管流程（`repo/sukisu/ksu_handoff.c`）

### 7.1 constructor

`handoff_ctor` 打开 `/data/local/tmp/ksu_handoff.log`（16KB mmap 日志）、读 `/data/local/tmp/stop_at`、`mkdir /data/local/tmp/ksumnt`、打开 `/proc/self/attr/current`、预读 `/data/local/tmp/kernelsu.ko` 与 `/data/local/tmp/ksud`（6.8MB，供 setup 阶段写入 `/data/adb/ksud`）、扫描 `/proc/*/comm` 和 `/proc/*/cmdline` 生成 `mark_pids`（adbd、zygote、zygote64、sh、ksud）。

### 7.2 注入阶段

`LD_PRELOAD` 截获 `gl12` 的线程创建；`run_injected_stages()` 在接管后依次做：

1. **cred root**：最多 6 次，`helper_stage_idx(STAGE_HELPER, init_cred, cur_task + 0x618, ...)`，以 getuid/euid 是否 0 验证。
2. **real_cred root**：最多 6 次，同一 helper 形状写到 `cur_task + 0x7d0`，以 `/proc/self/status` 的 Uid 及 `/proc/self/attr/current` 是否转到 `u:r:kernel:s0` 验证。
3. **ACTUAL 重定向**：最多 8 次，把当前进程 `cred->security` 指向由当前 comm 构造的 fake `task_security_struct`；确认 `u:r:init:s0`（或从 `<open errno=13>`/`shell:s0` 变到目标）后进入 takeover。ACTUAL 未确认但有 cred root 时，再执行 post-ACTUAL real_cred 修复循环。
4. 未命中则抛出 `INJECT cred miss abort` / `INJECT actual miss abort` 并 park，由 runner reboot 重试。

最终稳定条件是：`cred` 指向 `init_cred`（uid 0）、`real_cred` 也指向 `init_cred`（kernel 域）、`cred->security` 实际重定向到构造的 init sid（随后 takeover 做的 SID 扫描与模块加载）。这样 `commit_creds()` 不再触发 `BUG_ON(task->cred != task->real_cred)`。

### 7.3 takeover

调用 `helper_stage_idx(0, V, X, ...)` 做 inode 覆写；`SIGZERO` 用 `helper_stage_idx(0, S-8, 0, ...)` 清 `sig_enforce`，通过 eBPF 读回确认低 32 位为 0。失败 3 次则 `SIGZERO cap reached with sig_enforce=...` 并 park。之后：

- 在 `/proc/*` 扫描 admin/capable SID，寻找 `finit_module` 的可用源域；
- 用 tmpfs 在 `/mnt` 写 `/mnt/ksu0.ko`，并校验 inode 指向；
- 对打开文件的 inode 构造 fake `inode_security_struct`（BPF array map value offset 0xd0），GhostLock 写 `inode->i_security` 指向 fake；
- 以 `vendor_init` SID 316 调用 `finit_module`，成功日志 `FINALTRY src=316 sid=33 fd=15 ret=0 errno=0`；
- 向内核模块传入 params（256 字节）：

```text
kln=0x<kallsyms_lookup_name> level=3 allow_shell=1 stop_at=<44>
ksu_trace_addr=0x<g_text+0x238e284>
sys_call_table=0x<g_text+0x1581ea0>
ni_syscall=0x<g_text+0x58230>
mark_pids=<逗号分隔 PID>
```

### 7.4 helper 机制

`N_HELPERS=1`、`STAGE_HELPER=0`、`POST_BASE=0`。helper 0 是 manager：fork 一个短命子进程，子进程新建 UDP socket 赋给 `main_base+0x16310` 的 `g_sock`，调 `main_base+0xb224` 的 stage，写回共享槽后 `_exit(0)`，父进程 waitpid。要求 helper 是 fresh short-lived child；曾经改成常驻子进程反而降低命中。每 boot 只允许有限次数（cred ≤6、real_cred ≤6、ACTUAL ≤8、zero ≤3、inode ≤4），达到上限 park 让 runner reboot，避免多线程进一步拖垮内核。

### 7.5 setup 阶段

`run_setup()` 在接管完成后由模块初始化流程在模块内 fork/exec，不是 shell 里运行 `ksu-setup.sh`。会把 `/data/local/tmp/ksud` 复制到 `/data/adb/ksud` 并创建 `/data/adb/ksu/bin/{ksud,su,resetprop}` 入口（受各 boot 时 SID 权限影响），并把 `/data/local/tmp/ksud debug info` 的结果记到 `ksud_test.log`。在当前 shell 域 root 下不能访问 `/data/adb`，因此这些文件只对相应 root helper 生效，常规 shell 看不到或无法遍历。

## 8. SukiSU 模块（当前最终版本）

### 8.1 构建

源树：`work/SukiSU-Nova`（v3.0.0，含 userspace/ksud 与 kernel）。项目构建脚本：`work/build_lkm.py`。每次构建会：

1. 删除 `repo/lkm/sukisu/out`；
2. 把 `work/SukiSU-Nova/kernel` 复制到 `out/tree`；
3. 应用 `repo/lkm/sukisu/patches/*.patch`；
4. 覆盖 `repo/lkm/sukisu/overrides/` 下文件；
5. 用 NDK clang + ld.lld 编译 51 个对象，链接并 strip debug 到 `repo/lkm/sukisu/kernelsu-pd1950-v3.0.0.ko`。

构建命令：

```powershell
python -X utf8 E:\workspace\nex3s_ksu\work\build_lkm.py
```

**不要直接改 `out/tree`**，会被删除重建；改 `overrides/`、`patches/` 或更新后的 `work/SukiSU-Nova/kernel` 源。当前 `work/op8-src` 的 SELinux 头文件已从 `work/op8-src-selinux-backup` 恢复为构建原始版本。

### 8.2 已修的关键源码

| 文件 | 改动 |
|---|---|
| `overrides/hook/arm64/syscall_hook.c` | `ksu_syscall_hook_init()` 解析 `sys_call_table` 后直接设置 `ksu_dispatcher_nr=-1` 返回；不再执行 `ksu_find_ni_syscall_slots` / fixmap `ksu_patch_text()`，避免 `stop_machine()` 返回 `-EFAULT/-ENODEV` |
| `overrides/hook/syscall_hook_manager.c` | 新增 `ksu_try_direct_install_fd()`：在 `sys_enter` 对 `__NR_reboot` 魔数 `0xDEADBEEF/0xCAFEBABE` 请求，用 `task_work_add()` 调 `ksu_install_fd()` 把驱动 fd 写到用户指针；另新增 `ksu_try_direct_elevate_su()` 对 `__NR_execve`、`argv[0]=="su"` 调 `escape_with_root_profile()` |
| `overrides/hook/tp_marker.c` | `ksu_mark_running_process_locked()` 只标记 current 与 `mark_pids=` 模块参数里的 PID；不再走 `for_each_process_thread()` 全表链表遍历 |
| `overrides/policy/app_profile.c` | `escape_with_root_profile()` 的线程遍历改为只标记 current；保留 `ksu_mark_progress` 诊断点 |
| `overrides/policy/allowlist.c` | `ksu_get_root_profile()` 对 `allow_shell && uid==SHELL_UID` 直接返回内置 `default_root_profile`（绕过挂死的 RCU 查询）；`default_root_profile.selinux_domain` 改为 `u:r:shell:s0` |
| `overrides/core/init.c` | 保留 KSTEP/ksu_mark_progress 诊断；跳过 `ksu_observer_init()`；后续执行 `track_throne(false)` 等正常路径 |
| `overrides/selinux/rules.c` | `apply_kernelsu_rules()` 当前在 `RSTEP(100)` 后 `return; /* PD1950 diagnostic: bypass hanging live-policy mutation */` |

`ksu_mark_progress(n)` 写 `g_text + 0x238e284`（`sysctl_perf_event_paranoid`），并 `msleep(1200)`；runner 通过读 `/proc/sys/kernel/perf_event_paranoid` 看到进度码（如 3..44、801..808、910 等）。最终态通常显示 44 或 910，不代表真实 perf 值。

### 8.3 模块参数

由 handoff takeover 传给模块参数：

```text
kln=0x... level=3 allow_shell=1 stop_at=44 ksu_trace_addr=0x...
sys_call_table=0x... ni_syscall=0x... mark_pids=...
```

`stop_at=44` 让 `KSTEP(44)` 返回并进入 Live；`stop_at=-1` 表示不提前返回，完整 init 同样可到 44（依赖 bypass + tracepoint 修复）。`/data/local/tmp/stop_at` 是 handoff 读取后传给模块的源。

### 8.4 本地端到端验证记录

- 完整 init 到 Live：`work/probe_stop44e.log`、`work/probe_sufix.log`、`work/probe_initdom.log`、`work/probe_alwfix.log`、`work/probe_final2.log`、`work/probe_restore_live2.log`
- 模块 Live 但不同域尝试：`work/probe_initdom.log`、`work/probe_vendinit.log`
- 最终模块重新构建日志：`work/build_lkm_restore2.log`，输出 `failures 0 objects 51`、`link 0`、`objcopy 0 ... 396312`

## 9. 历史实验及根因（供接手理解，不是当前配置）

### 9.1 fixmap 修补 `sys_call_table` 失败

早期 `ksu_syscall_hook_init()` 用供应商 fixmap poke / `stop_machine()` 写 `sys_call_table`，在 PD1950 上 `phys_from_virt()` 页表翻译失败，`stop_machine()` 返回 `-EFAULT`（进度编码 832），导致后续 init 流程挂起。构建头的 `FIX_TEXT_POKE0`/fixmap 枚举与目标内核不一致；直接计算 `kimage_voffset` 写物理地址也导致 panic。**当前不依赖 fixmap**，改用 `sys_enter` tracepoint + `task_work_add()` 安装驱动 fd。

### 9.2 task_struct 链表遍历挂死

`for_each_process_thread()` / `for_each_thread()` 沿构建头偏移遍历时 fault/自旋。修复见 8.2（tp_marker 只标记 current + selected PIDs；app_profile 只标记 current）。

### 9.3 cred/real_cred 一致性

早期只改 `task->cred` 为 `init_cred` 而 `task->real_cred` 不是，`commit_creds()` 的 `BUG_ON(task->cred != task->real_cred)` 导致 KSTEP24 后崩溃。handoff 现先 cred，再 real_cred，再 ACTUAL 重定向；稳定通过。

### 9.4 `ksud debug su` 挂死

`escape_with_root_profile()` 的 `for_each_thread` 自旋；`ksu_get_root_profile()` 的 RCU 路径在 PD1950 上挂死。改为只标记 current 并让 `allow_shell` 直接返回默认 profile 后，`ksud debug su` 可正常输出并在 shell 域执行命令。

### 9.5 为什么没有单纯“重新打开 apply_kernelsu_rules()”就成功

尝试关闭 bypass 后，模块停在 `PROGRESS=152`，即进入 `ksu_type(db, KERNEL_SU_DOMAIN, "domain")` 后不返回；把 `work/vivo-src` 的策略布局头文件选择性替换进 `work/op8-src` 后又在 `apply_kernelsu_rules()` 中挂起或设备掉线。相关日志：`work/probe_rules_fine.log`、`work/probe_sel_policy.log`、`work/probe_sel_policy_norcu.log`、`work/probe_vivo_headers.log`、`work/probe_rules_on.log`。相关诊断模块已保存于 `work/kernelsu_sel_policy*.ko` 等，但**不是最终 payload**；随后已恢复原始头文件与 bypass。

### 9.6 manager-appid / setresuid 短路径的否定结果

- 临时插桩读 `ksu_manager_appid`：`.data` 偏移 `0xb0`；某 boot 运行时地址 `0xffffff912f7520b0`，值 **-1 (`KSU_INVALID_APPID`)**；日志 `work/probe_appidtrace.log`。
- 强制写成 manager UID `10236`（`com.sukisu.nova` 的 userId）后另一 boot 地址 `0xffffffa75d8270b0`、值 10236（`work/probe_pathtest_su.log`）；这只是诊断构建，最终已移除。
- 在 `u:r:shell:s0` root 进程 `setresuid(10236,10236,10236)` 返回 **-1 errno=1 EPERM**，`getuid()` 仍 0；对照 uid 2000 也同样 EPERM。测试程序 `work/ksu_grant_test.c`、设备 `/data/local/tmp/ksu_grant_test`；日志 `/data/local/tmp/ksu_grant_test.log`。
- 临时把默认 root profile 改为 `u:r:init:s0` 或 `u:r:su:s0`：能加载到 Live，但该域下 `/data/local/tmp` 辅助程序无法正常执行/产生输出，无法完成后续测试。
- 临时 `setenforce(false)` 诊断在 KSTEP44 后设备掉线，已回滚。
- 结论：该短路径在当前镜像不可直接成立；要恢复至少需要让 `ksu_manager_appid` 正确注册、让 `setresuid` 的域有 SELinux `CAP_SETUID` 许可或改用内核 cred 切换，并先有 `u:r:ksu:s0` 类型。

### 9.7 其它路线与负面结果

- `ksud module list` 在 shell 域下仍 `Permission denied (os error 13)`（`/data/adb` 不可访问）；`ksud debug mark get` 等 manager-only 命令也可能被拒。
- `/data/local/tmp/su` 直接 execve 即使使用中性 argv0 `exec -a notsu /data/local/tmp/su -c id` 仍 `Operation not permitted`；同二进制改名 `sutool` 可执行。因此字面 `su` 路径不是单纯 argv0 hook 问题。
- 早期“路线一 CVE-2021-22555”只做过 ARM64 编译与 pipe-buffer 写测试；未完成可靠利用，后续重心回到 GhostLock+LD_PRELOAD。相关临时文件在 `work/cve22555/`。
- GhostLock 多次失败会造成设备短时掉线或要求 reboot；这是该 exploit 的概率性和副作用，不是普通脚本错误。
- `ksud debug su` 在 `u:r:init:s0` 下 stdout 被 vendor SELinux 阻止；最终已把 root profile 改为 `u:r:shell:s0`。

## 10. 常用命令与排障

### 10.1 一键运行/重试

```powershell
# 推荐：直接运行仓库脚本，自动尝试 8 次
powershell -NoProfile -ExecutionPolicy Bypass -File E:\workspace\nex3s_ksu\repo\scripts\run_sukisu.ps1 -Adb D:\adb\adb.exe -Attempts 8 -MonitorSeconds 240

# 手工启动（设备已重新部署 payload 后）
& D:\adb\adb.exe shell 'echo 44 > /data/local/tmp/stop_at; ln -sf ksu_handoff.so /data/local/tmp/h.so; setprop security.perf_harden 0'
& D:\adb\adb.exe shell 'cd /data/local/tmp; LD_PRELOAD=/data/local/tmp/h.so nohup ./gl12_nex fullroot >/dev/null 2>&1 &'
```

研究期间旧 runner 仍在 `work/probe_runner.py`（用法 `python -u -X utf8 work/probe_runner.py <attempts> <monitor_sec>`），它使用同一个 `D:\adb\adb.exe`、等 `/proc/modules` 里模块出现 ` Live ` 后退出 0；业务交付以 `repo/scripts/run_sukisu.ps1` 为准。

### 10.2 验证命令

```powershell
& D:\adb\adb.exe shell 'grep kernelsu /proc/modules; getenforce; cat /proc/sys/kernel/perf_event_paranoid'
& D:\adb\adb.exe shell 'echo id | timeout 6 /data/local/tmp/ksud debug su'
& D:\adb\adb.exe shell '/data/local/tmp/ksud debug version; /data/local/tmp/ksud debug info'
& D:\adb\adb.exe shell 'exec -a su /data/local/tmp/sutool -c id'
& D:\adb\adb.exe shell 'strings /data/local/tmp/ksu_handoff.log | tail -30'
```

成功判据是 `uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0`，不是只看到模块 `Live`。

### 10.3 设备/构建排障

- `adb` 混用会造成 `protocol fault` / server 冲突；始终用 `D:\adb\adb.exe`。
- 设备掉线后等 1–3 分钟，必要时 `adb kill-server; adb start-server`，并确认 `getprop sys.boot_completed` 为 1；不要在一次失败后立即重复启动多个 GhostLock 实例。
- 清理残留设备进程可 reboot（会清掉 GhostLock 留下的线程/模块）。
- 重建模块前确认 `work/op8-src/security/selinux` 与 `work/op8-src-selinux-backup` 一致，`overrides/selinux/rules.c` 有 bypass 仅当需要恢复最终稳定版；构建产物哈希应回到 `19a646fd...`。
- 若脚本提示本地/设备端哈希不匹配，重新从仓库 payload 部署；不要用 `work/` 中诊断模块替代 `bin/` payload。
- `ksud` 不在 PATH 里，用 `/data/local/tmp/ksud` 全路径；`sutool` 也只在 `/data/local/tmp`。

## 11. 继续推进的下一步（可选）

1. **先让字面 `su` 路径可用**：在 `sys_enter` tracepoint 里对 `__NR_execve` 的 `/system/bin/su` 路径做用户态重定向到已有 sutool（不改 system 分区）；这只需修改模块/用户入口，不改 `/system`。
2. **修 live SELinux 策略注入**：需要针对 PD1950 真实 `selinux_ss`/`policydb` 布局做最小 `ksu` 类型注入，而不是当前 bypass；成功后 `setup_selinux("u:r:ksu:s0")` 才能让 root profile 真正进入 `u:r:ksu:s0`，并改善 `/data/adb` 访问。
3. **管理器 SIGABRT 可观测性**：制作 debuggable APK/用 gdbserver 或日志分段打点，定位启动期 native abort；不要在没有调用栈时猜测原因。
4. **不依赖策略注入的内核侧方案**：在模块内核侧用页属性/text-poke 接口修复 `sys_call_table` dispatcher，但这必须验证 `set_memory_rw`/`text_poke` 在目标内核上的可用性；之前 fixmap 和裸物理写路线已失败，不要复用。

任何下一步都应保留本文件的明确边界：当前成果是 **shell 域 root**，不是 `u:r:ksu:s0`；没有把字面 `su -c id` 或 SukiSU 管理器 UI 当成已完成。

## 12. 最终不要误报清单

- 不声称 `/system/bin/su -c id` 可用（不存在且 dispatcher 未装）。
- 不声称 SukiSU 管理器 UI 可识别内核（仍 SIGABRT）。
- 不声称 `u:r:ksu:s0` 已获得（`setselinux` 没有 ksu 类型，root profile 是 `u:r:shell:s0`）。
- 不声称 `apply_kernelsu_rules()` 已生效（仍是 diagnostic bypass）。
- 不声称 `ksu_manager_appid` 已注册（实测 -1；强制 10236 也未通过 setresuid 路径）。
- 不声称 `/data/adb` 下文件持久可用（shell 域不可访问，重启后需重跑）。
- 不把 `ksu_mark_progress` 写出的 `perf_event_paranoid` 值当作真实系统配置。
- 不把历史 `work/kernelsu_*diagnostic*.ko`、`kernelsu-alioth-*` 模块或旧 `ksu_handoff` 产物作为最终 payload；最终 payload 哈希见第 3 节。
- 不声称进行过 devinfo 读取或刷写；当前 shell 域 root 对 `/dev/block/by-name/devinfo` 即使 open 也被 SELinux `EACCES` 拒绝。
