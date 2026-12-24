# vivo NEX 3S (PD1950) SukiSU / KernelSU 交接文档

更新时间：2026-12-24 11:22 (CST)

## 1. 目标与当前结论

目标：在 vivo NEX 3S（PD1950 / V1950A，Android 10，内核 `4.19.81-perf+`）上让 SukiSU v3.0.0 内核模块加载完成，使 SukiSU 管理器可识别内核并最终让 `su -c id` 返回 uid 0。

**当前结论：目标尚未完成。**

已经打通的关键能力：

- 原版 GhostLock `gl12_nex fullroot` 在设备健康时可取得 uid 0 进程；
- LD_PRELOAD 可截获第一阶段并完成 `init_cred.security` 指向伪造 `task_security_struct`；
- 原版 `fullroot` 的 `real_cred`/`cred` 可随后取得真正 uid 0；
- 自定义 `pause()` 覆盖可接管 root 进程；
- 通过 eBPF raw tracepoint + `bpf_probe_read` 已实现任意内核读；
- 已用 BPF array map value 构造合法 fake `inode_security_struct`；
- 已实测用 GhostLock 覆盖打开文件 inode 的 `i_security` 指针，使 `finit_module` 从 SELinux `EACCES(13)` 变为签名 `ENOKEY(126)`；
- 已实测用 GhostLock collateral 写将 `sig_enforce` 从 1 清 0；
- 已实测 `finit_module` 可把 `kernelsu.ko` 加载到 `/proc/modules`；
- 已实测模块在 `stop_at=21` 时正常返回并显示 `Live`；
- 已把完整 init 的挂起定位到 `apply_kernelsu_rules()` 前段；
- 已构建绕过 `apply_kernelsu_rules()` 的诊断模块，但因 root 链不稳定，尚未成功验证该绕过版完整返回 `Live`。

未完成：

- 同一次 boot 内同时命中 `ACTUAL + 原版 fullroot + sig_enforce=0 + inode i_security 覆写` 的概率很低；
- `apply_kernelsu_rules()` 挂起根因尚未完全定位；
- 绕过版模块尚未验证完整 init；
- `ksud`、SukiSU 管理器、`su -c id` 均未验证成功。

当前工作重心已经切换到路线一：利用已取得 root 权限时的内核漏洞获得确定性任意写，替代高方差的 post-root GhostLock 写。

## 2. 设备与环境

- 设备：vivo NEX 3S，型号 V1950A / PD1950
- adb 序列号：`fe07f865`
- Android 10，内核 `4.19.81-perf+`，aarch64
- 设备有时重启/掉线较慢，可能 1–3 分钟才重新枚举
- 工作目录：`E:\workspace\nex3s_ksu`
- 旧工作区：`E:\workspace\nex3s\work`（`Image.raw`、`config`、`symbols_addressed.json`、`kallsyms_full.json`、`relocs.json`、`plat_sepolicy.cil`、`vendor_sepolicy.cil` 等）
- adb 可执行文件：**统一使用 `D:\adb\adb.exe`**。PATH 中可能有另一版 adb，混用会导致 `protocol fault` / server 冲突。
- NDK clang：

```text
E:\workspace\nex3s\work\toolchain\android-ndk-r29\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd
```

设备侧目录：`/data/local/tmp`

当前已推送文件（最后一次核对）：

```text
/data/local/tmp/gl12_nex         原版 GhostLock 二进制，SHA-256 04494c582bc2413ccb417c1fa5964973bd4be629a6baa90a4ba6fc691c7401f3
/data/local/tmp/h.so             -> ksu_handoff.so 的符号链接（runner 使用）
/data/local/tmp/ksu_handoff.so   当前接管库
/data/local/tmp/kernelsu.ko      当前诊断模块
/data/local/tmp/stop_at          数字；-1 表示不提前返回
/data/local/tmp/cve22555         路线一 ARM64 测试 exploit
/data/local/tmp/pwn_target       路线一 pipe-buffer 写测试目标文件
```

## 3. 关键本地产物

### 3.1 接管库与源码

- 源码：`E:\workspace\nex3s_ksu\repo\sukisu\ksu_handoff.c`
- 构建产物：`E:\workspace\nex3s_ksu\repo\build\ksu_handoff.so`
- 当前 SHA-256：`d282658ca452bcc40b8b8133300e79951e245b40b9f8a5b50b60bc8c35edc7aa`

当前源码状态：

- `N_HELPERS=30`、`POST_BASE=1`
- `run_injected_stages()`：只执行 **1 次 ACTUAL**，随后恢复 gl12 全局并发回原版 `fullroot`
- helper 0 为 manager（fork 后执行 stage 并 `_exit`）
- helper 1..8 为 direct persistent，用于 `SIGZERO` 尝试
- helper 9..29 为 direct persistent，用于 inode 覆写尝试
- inode 覆写当前采用 swapped collateral 形状：

```c
helper_stage_idx(hidx, (unsigned long)(X - 8UL), V, &h2);
```

即主写落 `*(V)=X-8`，collateral 落 `*(X)=V`。**注意**：这个 swapped 形状尚未验证过 inode 命中；此前验证过命中时用的是原形状 `stage(V, X)`。

- `pause()` 当前被改成：一旦原版 `fullroot` 取得 uid 0，直接

```c
execl("/data/local/tmp/cve22555", "cve22555", NULL);
```

这是路线一测试模式。**如果要恢复 SukiSU takeover 路径，必须把 pause() 改回 `takeover()`。**

### 3.2 内核模块

- 构建脚本：`E:\workspace\nex3s_ksu\work\build_lkm.py`
- 源树：`E:\workspace\nex3s_ksu\work\SukiSU-Nova`（v3.0.0）
- 当前产品：

```text
E:\workspace\nex3s_ksu\repo\lkm\sukisu\kernelsu-pd1950-v3.0.0.ko
size 389608
SHA-256 16ad06c3a0d30c94d945cc1b0c7b1e7cd2327770eb3c0efb94239f5f7da87766
```

当前模块是“诊断绕过版”：

- `overrides/selinux/rules.c` 中 `apply_kernelsu_rules()` 在 `RSTEP(100)` 后直接 `return;`
- `overrides/core/init.c` 插入了 `ksu_progress`、`stop_at` module_param 与 `KSTEP` 检查点
- module init 中还创建了 `/proc/ksu_progress`（只 root 可读；实际读权限受 SELinux 限制）

`build_lkm.py` 每次会删掉 `repo/lkm/sukisu/out` 重新复制 SukiSU-Nova 内核源，应用 `patches/*.patch`，再覆盖 `overrides/` 下文件。因此手工改 `out/tree` 不会持久，必须改 `overrides/` 或 `patches/`。

当前 overrides 文件：

```text
overrides/core/init.c
overrides/extension/cpu_spoof.c
overrides/feature/selinux_hide.c
overrides/infra/seccomp_cache.c
overrides/manager/pkg_observer.c
overrides/selinux/rules.c
overrides/selinux/selinux.c
```

构建命令：

```powershell
python -X utf8 E:\workspace\nex3s_ksu\work\build_lkm.py
```

### 3.3 自动运行器

- `E:\workspace\nex3s_ksu\work\handoff_runner.py`

调用：

```powershell
python -u -X utf8 E:\workspace\nex3s_ksu\work\handoff_runner.py ATTEMPTS PRE MON > log 2>&1
```

当前 runner 特性：

- 使用 `D:\adb\adb.exe`
- 首 boot 的强制 reboot 已临时关闭（`if False and a==1`）
- 监控 handoff 日志；遇到 `ROOTMISS`、`takeover finished`、`INJECT done outer globals restored` 等标记会结束当前 attempt 并自动重启下一个 attempt
- 输出 `module_loaded` 时 exit 0

### 3.4 路线一 PoC

已下载的公开 CVE-2021-22555 实现：

```text
work\cve22555\tukru\CVE-2021-22555-main\exploit.c
work\cve22555\xyjl-ly\CVE-2021-22555-Exploit-main\cve_2021_22555.c
work\cve22555\veritas501\CVE-2021-22555-PipeVersion-master\exploit.c
```

已修改的测试源：

```text
work\cve22555\exploit_test.c
```

修改内容：

- `init_unshare()` 开头直接 `return;`（绕过 `CONFIG_USER_NS=n`）
- `ATTACK_FILE` 改为 `/data/local/tmp/pwn_target`
- 内嵌 attack_data 仍是 x86_64 ELF，仅用于验证 pipe-buffer 写是否发生，不是最终 arm64 payload

ARM64 静态构建：

```powershell
$cc = 'E:\workspace\nex3s\work\toolchain\android-ndk-r29\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd'
& $cc -O2 -static -no-pie -Wno-gnu-variable-sized-type-not-at-end `
  E:\workspace\nex3s_ksu\work\cve22555\exploit_test.c `
  -o E:\workspace\nex3s_ksu\work\cve22555\exploit_test_arm64
```

产物 SHA-256：`4cbea69fb70161a230b9ecf24871d52763e0e4068d0d42788b117f81bc25105d`

已推送到 `/data/local/tmp/cve22555`。

**该 exploit 尚未在 root 窗口实际执行过**：最近几次原版 fullroot 都 `ROOTMISS uid=2000`，pause hook 没进入 uid0 分支。

## 4. 目标内核已确认事实

### 4.1 配置

```text
CONFIG_MODULE_SIG=y / FORCE=y / SHA512
CONFIG_MODVERSIONS=y
CONFIG_KPROBES 未设
CONFIG_KEXEC 未设
CONFIG_DEVMEM 未设
CONFIG_PROC_KCORE 未设
CONFIG_STRICT_KERNEL_RWX=y
CONFIG_STRICT_MODULE_RWX=y
CONFIG_TMPFS_XATTR=y
CONFIG_OVERLAY_FS=y
CONFIG_FTRACE=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_EVENTS=y
CONFIG_HAVE_EBPF_JIT=y
CONFIG_SECURITY_PERF_EVENTS_RESTRICT=y
# CONFIG_USER_NS is not set
# CONFIG_VSOCKETS is not set
CONFIG_SLAB_FREELIST_RANDOM=y
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_HARDENED_USERCOPY=y
CONFIG_ANDROID_BINDER_IPC=y
CONFIG_PACKET=y
CONFIG_NETFILTER_XTABLES=y
CONFIG_IP_NF_IPTABLES=y
```

### 4.2 符号偏移（相对 `g_text`）

```text
init_cred                    g_text + 0x23b6d30
init_stack                   g_text + 0x2380000
kallsyms_lookup_name         g_text + 0x16f490
sig_enforce                  g_text + 0x23ecc18  (.data，可写)
modules_disabled             g_text + 0x27fbe18  (实测已为 0)
sysctl_unprivileged_bpf_disabled g_text + 0x238e280
sysctl_perf_event_paranoid   g_text + 0x238e284（对齐注意）
selinux_state                名义 g_text + 0x1d32b68，位于 ro_after_init/只读页
```

KASLR：`g_text` 由 gl12 原版泄露；PD1950 runtime symbol = `g_text + offset`。

### 4.3 PD1950 `task_struct` 偏移

```text
comm            0x7a0
real_cred       0x7d0
cred            0x618
pid             0x5e8
tgid            0x5ec
real_parent     0x5f8
parent          0x600
group_leader    0x638
stack           0x58
fs              0x7e0
files           0x7e8
nsproxy         0x7f0
signal          0x7f8
sighand         0x800
mm              0x538
flags           0x64
```

cred 结构：

```text
security     cred + 0x78
user         cred + 0x80
user_ns      cred + 0x88
group_info   cred + 0x90
ucounts      cred + 0xa8
sizeof(cred) = 0xb0
```

### 4.4 `task_security_struct`

```c
struct task_security_struct {
    u32 osid;          // +0
    u32 sid;           // +4
    u32 exec_sid;      // +8
    u32 create_sid;    // +12
    u32 keycreate_sid;
    u32 sockcreate_sid;
}; // sizeof = 24
```

### 4.5 `inode_security_struct` 与相关偏移

目标反汇编确认：

```text
task_struct.files              task + 0x7e8
files_struct.fdt               files + 0x20
fdtable.max_fds                fdt + 0
fdtable.fd                     fdt + 8
struct file.f_inode            file + 0x20
struct file.f_security         file + 0xd0
struct file.private_data       file + 0xd8
struct inode.i_security        inode + 0x38
struct inode_security_struct.sid         isec + 0x1c
struct inode_security_struct.sclass      isec + 0x20 (u16)
struct inode_security_struct.initialized isec + 0x22 (u8，运行时为 1)
```

从实际 inode 读出的 qword `0x0001000700000051`：sid=0x51(tmpfs)、sclass=7、initialized=1。

### 4.6 SELinux 关键事实

- `selinux_state` 位于只读页，直接 GhostLock 写会 panic；
- 字段布局：disabled +0、enforcing +1、checkreqprot +2、initialized +3、policycap[6] +4..、avc +0x10、ss +0x18；
- 策略检查顺序：`init_module`/`finit_module` 先经过 SELinux `module_load`，之后才到模块签名；
- `init_module(NULL file)` 对任何域都无 `self module_load`，因此全部 EACCES；
- `finit_module` 需要 inode 标签为 `vendor_file` 且源域为 `ueventd`/`vendor_init`/`vendor_modprobe`；
- 整个策略不允许任何域对 `vendor_file` 执行 create/write/relabelto；
- 实测伪造 inode sid=`33` 后，`vendor_init` SID 316 通过 SELinux，进入签名检查；
- 模块签名强制 `sig_enforce=1` 时返回 `ENOKEY(126)`；
- GhostLock 零写把 `sig_enforce` 清 0 后，模块可进入 init。

### 4.7 模块加载成功证据

历史日志 `handoff_try64.log` / `try72.log` / `try75.log` / `try77.log` / `try95.log` 等曾记录：

```text
OVW confirmed X=... V=... sig_enforce=0
FK sid=33 update=0
FINALTRY src=316 sid=33 ret=-1 errno=126   （签名强制未关时）
```

清 signature 后：

```text
kernelsu 413696 0 - Live 0x0000000000000000 (OE)   # stop_at=20 时
kernelsu 466944 1 - Loading ...                     # 完整 init 时挂起
```

## 5. GhostLock 原语与写形状

原版二进制：`repo\bin\ghostlock-pd1950`，设备 `/data/local/tmp/gl12_nex`。

`run_stage(pc, right)` 位于原二进制内偏移 `0xb224`，语义：

```text
主写： *(uint64_t *)right = pc
附带： *(uint64_t *)(pc + 8) = right
```

注意：

- `stage_ret=0` 仅表示整个竞态流程跑完，**不保证写入命中**；
- 每个 stage 会在内核留下悬空 waiter 引用 W 线程内核栈；进程/线程退出会释放栈，可能导致延迟 panic；
- 同一进程连续运行很多 stage 会累积残留线程、降低后续命中率；
- 之前多次实测 `stage(x, right)` 与 `stage(S-8, 0)`（collateral 零写）可命中。

常用写形状：

```text
非零主写：        stage(V, X)            -> *(X)=V, *(V+8)=X
非零 collateral： stage(X-8, V)          -> *(V)=X-8, *(X)=V
零写 collateral： stage(S-8, 0)          -> *(S)=0
```

历史已验证：

- `ACTUAL`：`stage(F, init_cred+0x78)`，F=`g_cur+comm`，把 `init_cred.security` 指向伪造 tsec；
- 原版 root：`stage(init_cred, g_cur+0x7d0)`（real_cred）与 `stage(init_cred, g_cur+0x618)`（cred）；
- `SIGZERO`：`stage(gtext+OFF_SIG_ENFORCE-8, 0)`，qword 回读从 1 变 0；
- inode 覆写：历史上命中时使用 `stage(V, inode+0x38)`，其中 V 是 BPF map value 内核地址。

## 6. eBPF 任意内核读

`ksu_handoff.c` 已实现并实测成功：

- `bpf_open_map()`：创建 `BPF_MAP_TYPE_ARRAY`，key=4，value=64，max_entries=1；
- `bpf_install_read_prog()`：22 条 raw tracepoint eBPF 指令，helper `map_lookup_elem(1)`、`probe_read(4)`；
- `bpf_attach_sched()`：attach raw tracepoint `"sched_switch"`；
- `bpf_rd64(addr,&out)`：更新 map 的 addr，nanosleep 触发调度，再 lookup 结果。

验证读：

```text
task->files (task+0x7e8)
files->fdt (files+0x20)
fdt->fd (fdt+8)
fd[fd] -> struct file *
file->f_inode (file+0x20)
inode->i_security (inode+0x38)
i_security->sid (isec+0x1c)
```

均返回合理内核指针与 qword。

BPF 权限：需要切到 `bpfloader` SID（boot 间 SID 值可能 995~1000 漂移，靠扫描 `sethostname` / `delete_module` 找 admin SID）。`bpfloader` SID 为 `bpf_sid` 时 map create / prog load / attach 成功。

## 7. Fake inode_security_struct

位置：第二个 BPF array map `fakemap` 的 value。

步骤：

1. `fakemap = bpf_open_map()`（64 字节 value）；
2. 遍历父进程 fdtable 找到 `fakemap` 的 `struct file *`；
3. 读 `file->private_data`（file+0xd8）得到 `struct bpf_array *`；
4. 扫描 map 内存，找写入的 marker `0x4b53554d41505631`，value 偏移实测 `0xd0`；
5. 从真实 `tmpfs inode->i_security` 复制 64 字节到 `fk[8]`；
6. 修改 `fk[3]` 高 32 位为 `33`（vendor_file SID）；
7. `bpf_map_write_raw(fakemap, fk)` 写回；
8. `V = map_ptr + 0xd0` 即 fake struct 内核地址；
9. 用 GhostLock 把 `inode+0x38` 改为 `V`；
10. 回读 `Xnow == V` 即覆写成功。

注意 swapped 形状 `stage(X-8, V)` 会把 map value 首 8 字节写成 X-8；若采用它，完成后必须立刻用 `bpf_map_write_raw(fakemap, fk)` 恢复完整 fake struct 再 `finit_module`。

## 8. 当前接管流程（`ksu_handoff.c`）

### 8.1 constructor

- 打开 `/data/local/tmp/ksu_handoff.log`，ftruncate 16384，mmap MAP_SHARED 作为日志；
- 读取 `stop_at` 文件；
- 打开 ctxfd、`kofd=/data/local/tmp/kernelsu.ko` 并预读整个 ko 到匿名 mmap `ko_buf`；
- `main_base = getauxval(AT_PHDR) - 64`；
- 解析 `real_pch = dlsym(RTLD_NEXT,"pthread_create")`。

### 8.2 新策略（当前）

第一次 `pthread_create` 且 `*(main_base+OFF_G_PROBE)==45` 时：

1. `run_injected_stages(gtext)`：
   - `gcur = *(main_base+0x16318)`；
   - `F = gcur + 0x7a0`（comm 地址）；
   - `right = gtext + init_cred + 0x78`；
   - mmap 65536 MAP_SHARED 匿名页 `g_sh`；
   - fork `N_HELPERS=30` 个 helper 子进程；
   - `install_fake_sid(1)` 把 comm 编码为 fake tsec（sid 在 comm[4..7]）；
   - **只执行 1 次** `stage(F,right)`（带大量日志）；
   - 恢复 hook 前保存的 gl12 全局区（`OFF_STATE_SAVE=0x16360`，长度0xb4）；
   - 返回，让 `real_pch` 创建原版线程，原版 `fullroot` 继续。
2. 原版 `fullroot` 自己执行 real_cred / cred 阶段。
3. 成功后原版调用 `pause()`，命中 LD_PRELOAD 的 `pause()` 覆盖。
4. 当前 pause 覆盖：
   - 若 uid0/euid0：`execl("/data/local/tmp/cve22555",...)`（路线一模式）；
   - 否则记录 `ROOTMISS original pause uid=...` 并永久 nanosleep。

### 8.3 如果要恢复 SukiSU takeover

把 `pause()` 中路线一 `execl` 改回：

```c
int r = install_fake_sid(1);
takeover();
```

`takeover()` 现有流程：

1. POSTROOT ZEROTEST（仅诊断）；
2. SID 1..4096 扫描：
   - `install_fake_sid(sid)`；
   - `sethostname((void*)1,1)`：EFAULT 记为 ADMIN；
   - `delete_module("ksu_probe_missing")`：ENOENT 记为 CAP_SYS_MODULE candidate；
   - candidate 立即 `init_module(ko_buf,ko_len,params)`；
3. 典型映射（随 boot 漂移）：

```text
30 init
316 vendor_init
327 ueventd
330 vendor_modprobe
515 qti_init_shell
995~998 bpfloader
```

4. 打开 `/mnt/ksu0.ko`（由 init SID 30 挂载默认 tmpfs size=4194304,mode=0755 并写入完整 ko）；
5. 当前仅 vendor_init SID 316 能成功 open tmpfs 文件（327/330 在打开阶段 EACCES）；
6. BPF arbitrary read 找 inode；
7. fakemap 构造 fake inode_security；
8. helper zero workers 清 `sig_enforce`；
9. helper inode workers 覆写 `inode->i_security`；
10. `finit_module` 用 vendor_init SID 316 + fsec 匹配 + fake inode sid 33；
11. 成功后 `run_setup()`：clone + exec `/system/bin/sh /data/local/tmp/ksu-setup.sh`。

## 9. helper 机制

`helper_loop(idx)`：

- `idx == 0` manager：收到请求 `fork()` 子进程，子进程创建新 UDP socket 赋给 gl12 全局 `g_sock`（0x16310），调用 `main_base+0xb224` 的 stage，写回 s[4]/s[1]，`_exit(0)`；父 waitpid。
- `idx >= 1` direct persistent：本进程直接 `stage`，写回共享槽位后继续循环。

**曾在 helper_loop 中犯过 bug**：`s` 没加 `idx*64`，导致所有 direct worker 监听 slot0。已修为：

```c
volatile unsigned long *s = g_sh + (unsigned long)idx * 64UL;
```

修复后日志出现 `SIGZERO#0 h=1 hr=0 qword=0`、`HELPER#0 h=2 hr=0`，证明 worker 调度正常。

helper 数量/索引当前：

```text
N_HELPERS=30
idx 0: manager
idx 1..8: SIGZERO（最多 8 次）
idx 9..29: inode（最多 21 次）
```

## 10. 关键实验历史与日志

日志目录：`E:\workspace\nex3s_ksu\work\`

重要里程碑：

- `handoff_try17.log`：首次 fake tsec 成功、admin12/cap4
- `handoff_try20.log`：默认 tmpfs `/mnt` 挂载/写入成功
- `handoff_try28.log`：eBPF scratch 写第一次命中
- `handoff_try36/37/38/39/40/41`：BPF walk、fakemap、helper 写目标诊断
- `handoff_try64.log`：首次 `FINALTRY src=316 sid=33 ret=-1 errno=126`，模块进入加载
- `handoff_try72.log`：fresh-child 模式 SIGZERO + inode 双命中，模块加载成功记录
- `handoff_try75.log`：模块 Loaded
- `handoff_try77.log`：`stop_at=20` => `Live`，说明前 20 步正常返回
- `handoff_try82/84/85/86/87/88`：`stop_at=31/25` 等 => `Loading`，确认挂起在 `apply_kernelsu_rules`
- `handoff_try93.log`：fresh-child 模式下 root cred#4 成功，admin12/cap4，sigzero#0 命中
- `handoff_try95.log`：ACTUAL fresh-child + root + sigzero+inode 命中，`FINALTRY src=316` 加载成功（诊断日志）
- `handoff_try101..110`：策略挂起 bisect 与 worker 生命周期实验
- `handoff_try117..130`：新“单次 ACTUAL + 原版 fullroot + pause 接管”策略，多次到达 takeover；其中 `try122` ACTUAL+root+sigzero 成功、inode miss；`try128` 出现 ACTUAL 命中 admin12、原版 root、SIGZERO 命中、inode miss；`try130` 单次机会 ROOTMISS
- `handoff_try131/132`：路线一 pause execl 测试，两次均 ROOTMISS，未实际执行 `/data/local/tmp/cve22555`
- `handoff_try133.log`：最后一次自动重试，最后一次读到 `ROOTMISS uid=2000`；runner 在 11:21 后已停止

设备当前（写本文档时）：

- uptime 约 23 min
- load average 约 `18.11, 15.79, 12.08`（最后一次失败留下的残留线程，尚未硬重启清理）
- `/proc/modules` 中无 kernelsu
- 无持久 root；SELinux enforcing=1

## 11. 路线一：CVE-2021-22555 ARM64 移植状态

### 11.1 候选筛选

- `CVE-2020-14386`：排除。`CONFIG_USER_NS` 未开；`tpacket_rcv()` 已有 `macoff+snaplen` 溢出/下溢检查与 `snaplen<0` 修正。
- `CVE-2019-2215` binder：排除。目标 binder 代码已有 `wake_up_poll(&thread->wait, EPOLLHUP | POLLFREE)` 与 `BINDER_LOOPER_STATE_POLL` 下的 `synchronize_rcu()`。
- `CVE-2021-26708` vsock：排除。`CONFIG_VSOCKETS` 未开。
- `CVE-2021-22555` xtables：保留。`CONFIG_NETFILTER_XTABLES=y`、`CONFIG_IP_NF_IPTABLES=y`。

### 11.2 已做的修改与构建

- 源文件复制为 `work\cve22555\exploit_test.c`
- `init_unshare()` 直接 return（绕过 CONFIG_USER_NS=n，依赖已有 uid0 + CAP_NET_ADMIN）
- `ATTACK_FILE` 改为 `/data/local/tmp/pwn_target`
- NDK 编译为 ARM64 静态 ELF：`work\cve22555\exploit_test_arm64`
- 已推送 `/data/local/tmp/cve22555`，目标文件 `/data/local/tmp/pwn_target` 内容仍为 `TARGETTEST\n`（未被写）
- 当前 `/data/local/tmp/ksu_handoff.so` 的 pause hook 已改成 uid0 后 execl `/data/local/tmp/cve22555`，但最近两次 root 未成功，所以从未真正启动该 exploit

### 11.3 尚未完成的适配点

- exploit 内嵌 payload 是 x86_64 ELF 静态 shellcode（会 setuid(0)+execve("/bin/sh")），需要替换为 arm64 Android payload 或改成直接内核写 payload；
- PipeVersion 只提供页缓存写原语（通过 `pipe_buffer.flags |= PIPE_BUF_FLAG_CAN_MERGE`），不是直接内核任意写；需要进一步升级/武器化；
- 需验证目标 4.19 arm64 的 `msg_msg`/`msg_msgseg`/`pipe_buffer` 布局和 kmalloc 缓存对齐；
- 需要决定最终利用路径（例如改内核函数指针/工作队列回调、modprobe_path、或其他可写内核目标）并绕过 SELinux。

## 12. 常用命令

统一 adb：

```powershell
$adb='D:\adb\adb.exe'
& $adb devices -l
& $adb shell 'uptime; grep kernelsu /proc/modules'
```

编译 handoff：

```powershell
$cc='E:\workspace\nex3s\work\toolchain\android-ndk-r29\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd'
& $cc -shared -fPIC -O1 E:\workspace\nex3s_ksu\repo\sukisu\ksu_handoff.c -o E:\workspace\nex3s_ksu\repo\build\ksu_handoff.so -ldl
```

注意路径：NDK 在 `E:\workspace\nex3s\work\...`，不是 `E:\workspace\nex3s_work\...`。PowerShell 中误写会导致编译旧文件未更新，务必核对输出 hash。

推送并运行：

```powershell
& $adb push E:\workspace\nex3s_ksu\repo\build\ksu_handoff.so /data/local/tmp/ksu_handoff.so
& $adb shell 'chmod 755 /data/local/tmp/ksu_handoff.so; echo -1 > /data/local/tmp/stop_at'
python -u -X utf8 E:\workspace\nex3s_ksu\work\handoff_runner.py 20 12 120 *> E:\workspace\nex3s_ksu\work\handoff_new.log
```

## 13. 恢复与排障要点

- **adb 冲突**：只使用 `D:\adb\adb.exe`，不要混 PATH 的 adb；出现 protocol fault 就 kill-server/start-server。
- **设备高负载/掉线**：多是 GhostLock 残留线程造成，可 `adb reboot` 或长按电源 10–15s 硬复位。当前 load 18 是失败的 `gl12_nex` 残留线程，需重启清理。
- **每次 reboot 后**：`security.perf_harden` 恢复 1，runner 会设置 `setprop security.perf_harden 0`。
- **`kernelsu.ko` 必须 root 前预读**：handoff constructor 已读入 `ko_buf`，因为 root 后 SELinux 会拒绝读 shell_data_file。
- **`/mnt/ksu0.ko` 是模块加载的实际文件**：`finit_module` 使用它的 fd，其 inode 被 fakemap 覆盖；原始 `/data/local/tmp/kernelsu.ko` 只用于预读数据。
- **signature gate**：`sig_enforce=1` 时正确 sid=33 也返回 `ENOKEY(126)`，必须先把 `sig_enforce` 清 0；`errno=13` 表示 SELinux 未通过（可能是 fd 的 fsec->sid 不匹配、inode sid 不是 vendor_file、或源域不对）。
- **源域必须与 fd 打开时的 fsec->sid 相同**：当前只用 SID316 vendor_init 打开 `/mnt/ksu0.ko`，然后必须切回 SID316 调用 finit_module；327/330 对同一 fd 会因 FD__USE/文件读权限失败。
- **模块挂起**：若模块显示 `Loading`，可看 `stop_at`：
  - 21 => Live；24/31/104/107/108/109/110/148 => Loading；
  - `overrides/selinux/rules.c` 当前直接 bypass 整个 `apply_kernelsu_rules()`，但尚未成功把 bypass 版完整加载到 Live；
  - `/proc/ksu_progress` 仅 root 可读，且 SELinux 对监控子进程可能 EACCES；`ksu_progress` module_param 在 `/sys/module/kernelsu/parameters/` 权限也受限。
- **重编译模块后必须重新推送 `/data/local/tmp/kernelsu.ko`**，runner 每次 boot 会清 `gl12.out/log`，但不会删 `/data/local/tmp` 文件。
- **不要直接修改 `repo/lkm/sukisu/out/tree` 手工文件**，`build_lkm.py` 会删除重建；更新 `overrides/` 或 `patches/`。
- **`stop_at` 是文件 `/data/local/tmp/stop_at`**，写入整数；-1 全量 init，21 在 apply rules 前返回，20 在前 20 步后返回。

## 14. 建议的下一步

### 路线一优先

1. 清理设备 load（硬重启）。
2. 让 pause hook 在任意 uid0 窗口运行 `/data/local/tmp/cve22555`，确认：
   - `init_unshare` 跳过不失败；
   - `setsockopt(IPT_SO_SET_REPLACE)` 是否触发越界写；
   - 是否发生 kernel oops/panic/reboot，或能观察到 `pwn_target` 的 page-cache 变化（x86 payload 会覆盖前几十字节，可用于验证 pipe write）。
3. 将 exploit 的 ARM64 结构偏移/堆布局与目标 4.19.81 对齐。
4. 将最终目标从 `/usr/bin/mount` 改为直接内核写或 Android 可行提权路径，完成 `sig_enforce=0` 与 `inode->i_security->sid=33`，再 `finit_module`。

### 已跑通过的旧路线（备选）

- 用“1 次 ACTUAL + 原版 fullroot + pause 接管”重复 boot，直到 ACTUAL、root、SIGZERO、inode 同 boot 命中；
- inode 写历史原形状 `stage(V,X)` 曾命中；当前 swapped 形状尚未验证，必要时回退；
- helper 数量不要无限增大；每次失败留下 spinning 线程会升高 load；建议每 boot 限制总试图 1–4 次，否则直接重启。

## 15. 不要误报

- 当前没有 SukiSU 管理器可用，也没有 `su -c id` 成功；
- 当前设备不会自动获得 root；
- `/data/local/tmp` 下文件只是工作产物；
- 任何 `finit_module` 返回 `-1 errno=126` 仅说明通过了 SELinux 但未通过签名；
- 模块状态 `Live` 只在 `stop_at` 提前返回的验证中出现过；完整 init 仍然挂起或未验证的 bypass 版；
- 不要把 `run_stage()==0` 当成写入成功；必须以 BPF 回读或实际行为验证。

## 16. 2026-12-24 接替进展（实测结果）

### 16.1 当前已打通

- SukiSU 模块完整 init 到 `KSTEP(44)`，`/proc/modules` 显示  
  `kernelsu 417792 1 - Live ... (OE)`。
- 当前最终模块（已部署到设备 `/data/local/tmp/kernelsu.ko`）：
  - SHA-256 `19a646fd2f0cca38170cbfb1f7bbf80de024d3f15dffbc9566d93a22380cfb8c`
  - 大小 396312 bytes
  - 本地路径 `repo/lkm/sukisu/kernelsu-pd1950-v3.0.0.ko`
- `ksud` 3.0.0 通过已打通的 tracepoint 驱动 fd 可识别内核：
  - `/data/local/tmp/ksud debug version` -> `Kernel Version: 30000`
  - `/data/local/tmp/ksud debug info` -> `version: 30000`, `flags: 0x5`, `uapi_version: 6`, `features: 0x2714`, `lkm: true`, `late_load: true`, `runtime_mode: late-load`
- 驱动 `KSU_IOCTL_GRANT_ROOT` 已可用（`escape_with_root_profile` 不再挂起）。
- 已实测得到 uid 0：
  - `echo id | /data/local/tmp/ksud debug su` -> `uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0`
  - `exec -a su /data/local/tmp/sutool -c id` -> `uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0`
- 已用 init 域 roothelper 将 ksud 复制到 `/data/adb/ksud`（rootagent3），并创建 `/data/adb/ksu/bin/ksud` 等入口（权限受 SELinux 限制，普通 shell 不可遍历 `/data/adb`）。
- 最终验证记录：`work/final_verification.txt`。

### 16.2 根因与源码修复

1. **原 `apply_kernelsu_rules()` 挂起不是策略表本身的问题**
   - 用 `ksu_mark_progress()` 写 `stop_at`/`perf_event_paranoid` 逐步定位，完整 init 可达 `KSTEP(44)`。
   - 初始化日志中 `ksu_syscall_hook_init()` 原先卡在 `sys_call_table` 修补：PD1950 的 `phys_from_virt()` 走 `init_mm` 页表时失败，`stop_machine()` 返回 `-ENODEV`（progress 编码 832）。
   - 供应商 fixmap 布局与构建头不一致，直接改 `kimage_voffset` 计算物理地址后写 fixmap 会触发异常。
   - 最终在 `overrides/hook/arm64/syscall_hook.c` 保留 `sys_call_table` 解析但不安装 dispatcher，改为在 `sys_enter` tracepoint 内直接完成必要的 `KSU_INSTALL_MAGIC` reboot 请求处理：
     - `overrides/hook/syscall_hook_manager.c` 中 `ksu_try_direct_install_fd()` + `ksu_try_direct_install_tw_func()`；
     - 通过 `task_work_add()` 在返回用户态前调用 `ksu_install_fd()`，把驱动 fd 写到请求的 `int __user *`；
     - `ksud debug version` / `debug info` / `debug su` 由此可用。
2. **PD1950 `task_struct` 链表布局与构建头不一致**
   - 通用 `for_each_process_thread()` / `for_each_thread()` 会沿错误偏移遍历并挂死。
   - `overrides/hook/tp_marker.c` 改为仅标记 loader 当前任务以及 module 参数 `mark_pids=` 传入的 PID（adbd、zygote64、zygote、sh、ksud）；这些 PID 由 `ksu_handoff.c` 的 `scan_mark_pids()` 从 `/proc/*/comm` 与 `/proc/*/cmdline` 扫描后传入。
   - `overrides/policy/app_profile.c` 中 `escape_with_root_profile()` 的 `for_each_thread(p,t)` 改为只标记 `current`，解决 `ksud debug su` 在 commit creds 前自旋挂死。
   - `overrides/policy/allowlist.c` 中 `ksu_get_root_profile()` 对 `allow_shell && uid == SHELL_UID` 直接返回内置 `default_root_profile`，绕过当前模块在 PD1950 上会挂死的 `rcu_read_lock()` 路径。
   - 内置 root profile 的 SELinux 域改为 `u:r:shell:s0`（live policy 中尚无新建的 `ksu` 类型；`u:r:init:s0`/`vendor_init` 下 exec/写 stdout 受 vendor policy 限制）。因此当前 root 命令上下文为 `u:r:shell:s0`，不是完整 SukiSU 策略中的 `u:r:ksu:s0`。
3. **direct argv0=`su` 入口**
   - `overrides/hook/syscall_hook_manager.c` 新增 `ksu_try_direct_elevate_su()`：在 `sys_enter` 看到 `__NR_execve` 且用户 `argv[0] == "su"` 时调用 `escape_with_root_profile()`，随后原始 execve 继续。
   - 配套的轻量 su 客户端源文件 `work/su_client.c`，编译产物 `work/su`，设备上复制为 `/data/local/tmp/sutool`（路径名不能是 `su`，实测 `/data/local/tmp/su` 的 execve 被 vendor SELinux 拒绝 EPERM）。调用方式：

```sh
exec -a su /data/local/tmp/sutool -c id
```

   该命令实际经内核 hook 提权后由 `/system/bin/sh -c` 执行，结果是真实 uid/euid=0。
4. **其它诊断性改动**
   - 跳过 `ksu_observer_init()`（`overrides/core/init.c`），因为 vendor fsnotify 结构与构建头不一致。
   - 内核模块/`ksu_handoff.c`/`tp_marker.c`/`app_profile.c`/`allowlist.c` 仍保留 `ksu_mark_progress()` 与 `msleep()` 诊断/进度检查代码；它会在加载时改写 `perf_event_paranoid` 为进度码（当前最终态为 44/910 等），不是生产清理版。
   - `ksud debug su` 在 `u:r:shell:s0` 下可以正常输出并执行 stdin 命令；在 `u:r:init:s0` 下被 vendor SELinux 阻止向 shell 管道输出（旧实验），最终已改回 `shell` 域。

### 16.3 仍未完成 / 不要误报

- **标准 `su -c id` 仍不可用**：没有安装内核对 `/system/bin/su` → `/data/adb/ksud` 的 `sucompat` dispatcher（`sys_call_table` 修补未落地），`/system/bin/su` 也不存在；`/data/local/tmp/su` 路径被 vendor SELinux 拒绝执行（用 `exec -a notsu /data/local/tmp/su -c id` 仍返回 `Operation not permitted`，确认与 argv0 hook 无关；同一份二进制只要路径名为 `sutool` 就能执行）。
- 当前能返回 uid 0 的等价入口是：
  - `echo 'id' | /data/local/tmp/ksud debug su`
  - `exec -a su /data/local/tmp/sutool -c id`
  它们使用 KernelSU 驱动 `GRANT_ROOT` / 内核 `escape_with_root_profile()`，但不是完整 SukiSU sucompat 的 `/system/bin/su` 路径。
- **SukiSU 管理器 UI 启动仍 SIGABRT**（`Fatal signal 6`，进程在启动后立即 abort）；即使 `/data/adb/ksud` 已安装仍未解决。因此“管理器可识别内核”的 UI 部分未完成。
- `apply_kernelsu_rules()` 仍是 bypass，没有向 live SELinux policy 注入 `ksu`/`ksu_file` 类型和规则；当前 root shell 无法访问 `/data/adb`，且不具备 `u:r:ksu:s0` 域。
- 设备每次 reboot 后需要重新执行 exploit runner 装载模块；`/data/adb/ksud` 等文件不会持久化（重启会因系统机制重新初始化 /data/adb，且当前最终模块下 root 上下文为 shell 域，不能再次写入 /data/adb）。
- `sutool` 只存在于 `/data/local/tmp`，不是 `$PATH` 中的 `su`。

### 16.4 当前设备状态（最终验证时）

- `/proc/modules`: `kernelsu 417792 1 - Live 0x0000000000000000 (OE)`
- SELinux: Enforcing
- 模块：`repo/lkm/sukisu/kernelsu-pd1950-v3.0.0.ko` SHA-256 `19a646fd2f0cca38170cbfb1f7bbf80de024d3f15dffbc9566d93a22380cfb8c`
- 接管库：`repo/build/ksu_handoff.so` SHA-256 `bcc93b035160e9da6126bf3be5596c2c8aec40f850b2f0e1ce685045abeb18e4`
- 自动重试：`python -u -X utf8 work/probe_runner.py 6 300`
- `stop_at` 建议保持 44（完整 init 返回 0，进 Live）。

## 17. 2026-12-24 17:49–18:43 manager-appid / setresuid 路径尝试（重要否定结果）

本节记录按用户提出的“manager appid + setresuid + GRANT_ROOT 得到 ksu 域”短路径做的实测。结论：**该路径在当前 PD1950 镜像上无法按原样走通，且不是只在最后一步失败：manager appid 未设置、shell 域 root 无法 setresuid、live policy 无 ksu 类型，三个前置条件都不成立。**

### 17.1 manager appid 的运行时地址与值

为读取该变量，临时在 `overrides/core/init.c` 的 `KSTEP(44)` 后插入诊断代码：把 `&ksu_manager_appid` 的高 32 位、低 32 位、当前值先后写入 `perf_event_paranoid`（即 `ksu_mark_progress` 的 trace 地址），每段 `msleep(1800)`，由 `probe_runner.py` 轮询 `/proc/sys/kernel/perf_event_paranoid` 记录。

- 诊断模块：`work/kernelsu_appidtrace.ko`，SHA-256 `f475f2cb8b75c4345a837bcd3adab97d9f18159699e57129911017a48dd91eda`（396896 bytes；这是插桩构建，不是最终交付模块）
- 日志：`work/probe_appidtrace.log`
- 该 boot 的模块符号表显示：`ksu_manager_appid` 位于 `.data`，模块内符号偏移 `0xb0`（`llvm-nm -n`）。
- trace 实测原始值（18:01:24–18:01:30）：
  - 高 32 位：`PROGRESS=-111` → `0xffffff91`
  - 低 32 位：`PROGRESS=796205232` → `0x2f7520b0`
  - 当前值：`PROGRESS=-1`（`0xffffffff`，即 `KSU_INVALID_APPID`）
- 因此该 boot 运行时地址为 **`0xffffff912f7520b0`**，值为 **-1**。模块每次重新加载/重启后地址会随模块布局和 KASLR 变化，不应把该地址当成永久固定值；符号偏移 `0xb0`（相对 `.data`）和值 `-1` 才是关键。

后续在另一诊断构建中强制把未设置的 `ksu_manager_appid` 改成 manager 包 UID `10236`（`dumpsys package com.sukisu.nova` 实测 `userId=10236`），再次 trace 得到该构建 boot 的地址 `0xffffffa75d8270b0`、值 `10236`（日志 `work/probe_pathtest_su.log`，18:34:48–18:34:51）。这证明读取/回填链路本身有效，原值确实为 -1，而不是读取错误。

原值 -1 的含义：模块 init 中 `track_throne(false)` 没有把 `com.sukisu.nova` 的 UID 写入 `ksu_manager_appid`。这与 `ksu_cred`/`ksu` SELinux 类型缺失、以及当前 init 路径上 manager 跟踪不可用相一致。

### 17.2 shell 域 root 进程 setresuid：EPERM

测试程序：`work/ksu_grant_test.c`，设备上 `/data/local/tmp/ksu_grant_test`。它用当前已知可用模块的 `exec -a su /data/local/tmp/ksu_grant_test <uid>` 启动，启动后日志在 `/data/local/tmp/ksu_grant_test.log`。

- 启动后：`uid=0 euid=0 gid=0 egid=0 ctx=[u:r:shell:s0]`
- `setresuid(10236,10236,10236)` → `ret=-1 errno=1 (EPERM)`
- 紧接着 `getuid/euid` 仍为 `0`，上下文仍为 `u:r:shell:s0`
- 对照 `setresuid(2000,2000,2000)` 同样 `ret=-1 errno=1`
- 说明在当前 shell 域下，即使 `CapEff=0000003fffffffff`，`setresuid` 仍被拒绝；这不是我们预期的“能成功切到 manager uid”。最合理解释是 shell 域没有 `CAP_SETUID` 的 SELinux capability 许可（`security_capable` 走 `cred_has_capability`，policy 中未见 shell 域 capability setuid 允许）；未取得 avc denial 行，但两次 syscall 的 EPERM 是实测结果。

因此用户路径的第 2 步（确认 getuid 返回目标 appid）在当前模块 + shell 域下**未成功**，无法继续在同一进程用 manager uid 访问驱动。

### 17.3 尝试绕过 setresuid 前置条件的诊断（均未得到可用 ksu shell）

1. **把默认 root profile 临时改成 `u:r:init:s0` / `u:r:su:s0`**
   - 模块能加载到 Live，但 `/data/local/tmp/ksu_grant_test` 在这些域下通过 argv0=su 无法正常执行并产生新日志（`/data/local/tmp/su_init_test` 被创建为 0 字节）；无法用这些域完成 setresuid + reboot magic + ioctl 测试。
   - 这些诊断模块仅保存在 `work/`，最终交付模块已恢复原值。

2. **尝试临时 permissive（在 init tail 调用 `setenforce(false)`）**
   - 该诊断模块构建后在 KSTEP44 之后设备掉线/重启（`probe_pathtest_perm.log`），此方向不稳定，已放弃。**不要把这个改动留在最终模块。**

3. **尝试重新开启 `apply_kernelsu_rules()`，看能否产生 ksu 类型**
   - 去掉 `overrides/selinux/rules.c` 的 bypass 后，fine trace 停 `PROGRESS=152`：即已到 `db = &rcu_dereference(selinux_state.ss)->policydb;` 之后、`ksu_type(db, KERNEL_SU_DOMAIN, "domain")` 内，在 `RSTEP(101)` 之前不返回（`work/probe_rules_fine.log`）。
   - 进一步尝试把构建用 SELinux 头文件换成 `work/vivo-src/security/selinux` 的目标版本（`op8-src` 的 `struct selinux_ss`/`struct policydb` 与 vivo 目标头文件有差异：目标 `services.h` 的 `sidtab` 是指针、目标 policydb 多 `android_netlink_route`）后模块在 init 早期使设备掉线/重启（`work/probe_vivo_headers.log`）；该尝试已回滚，`work/op8-src/security/selinux` 已从 `work/op8-src-selinux-backup` 恢复。
   - 结论：live policy 仍然没有 `(type ksu)` / `(type ksu_file)`（对 `work/plat_sepolicy.cil`、`work/vendor_sepolicy.cil` 搜索无结果；仅存在既有的 `(type su)`）。因此 `setup_selinux("u:r:ksu:s0")` 的 `security_secctx_to_secid` 必然失败，当前任何 profile 都不可能把 `cred->security` 的 SID 变成 `u:r:ksu:s0`。

4. **强制 manager appid 的诊断构建**
   - `work/kernelsu_path_test.ko` / `work/kernelsu_pathtest_su.ko` 中临时把 `ksu_manager_appid` 设为 `10236`，并在 `escape_with_root_profile()` 里当 `cred->uid.val == 10236` 时把 profile 域设为 `u:r:ksu:s0`；这些改动只用于定位，已从源文件删除。
   - 由于 17.2 的 setresuid EPERM，未能让该进程以 manager uid 调用 `KSU_IOCTL_GRANT_ROOT`；因此没有观察到 `sid_is_ksu=1`，也没有进入“fork 子进程并驻留”的成功分支。这个分支代码在 `ksu_grant_test.c` 中已实现，只有 `strstr(ctx, "u:r:ksu:s0")` 成立才会 fork 并 exec `/system/bin/sh`；本次未触发。

### 17.4 当前恢复状态（18:43 验证）

- 已恢复 `overrides/selinux/rules.c` 的 bypass、`overrides/policy/allowlist.c` 默认域 `u:r:shell:s0`、`overrides/policy/app_profile.c` 非实验版本；删除 init 中强制 appid、setenforce、appid trace 调试段。
- 重建产物回到已知可用的最终模块：
  - `repo/lkm/sukisu/kernelsu-pd1950-v3.0.0.ko`
  - SHA-256 `19a646fd2f0cca38170cbfb1f7bbf80de024d3f15dffbc9566d93a22380cfb8c`
  - 396312 bytes
- 设备已通过 `probe_runner.py` 重新加载到 Live：`kernelsu 417792 1 - Live ... (OE)`；`stop_at=44`；`exec -a su /data/local/tmp/sutool -c id` 仍返回 `uid=0(root) ... context=u:r:shell:s0`。
- 相关实验模块/日志保存于 `work/`（`kernelsu_appidtrace.ko`、`kernelsu_path_test.ko`、`kernelsu_pathtest_su.ko`、`kernelsu_pathtest_perm.ko`、`probe_appidtrace.log`、`probe_pathtest.log`、`probe_pathtest_su.log`、`probe_pathtest_perm.log`、`probe_rules_fine.log` 等）。

### 17.5 对该路径的结论

按用户原步骤逐项对照：

1. 读 `ksu_manager_appid`：**可以读**，本次读到符号地址 `0xffffff912f7520b0`（该 boot）= `.data+0xb0`，值 **-1**（未设置）。模块重启后地址会变化。
2. shell 域 root 进程 `setresuid(10236)`：**失败**，`EPERM`，`getuid()` 仍为 `0`。
3. 因此无法以 manager uid 发起 `reboot(0xDEADBEEF,...)` + `KSU_IOCTL_GRANT_ROOT` 的 manager 路径（虽然 driver fd + GRANT_ROOT 在普通 shell 域 root 下之前可工作）。
4. `u:r:ksu:s0` **没有**成为当前 SID；live policy 中无 `ksu` 类型。故未 fork ksu 域子进程，也未得到非 shell 域的可执行 root shell。

要让此路径成立，至少需要先：让 `track_throne` 成功设置 `ksu_manager_appid=10236`（或等价动态 manager 注册），并让发起 `setresuid` 的 root 进程处于拥有 `CAP_SETUID` SELinux 许可的域，或者改用不依赖 SELinux capability 检查的内核 cred 切换方式；同时必须解决 `u:r:ksu:s0` 类型的策略注入，否则 `setup_selinux` 不会把 SID 切到 ksu。

## 18. 2026-12-24 18:45–18:58 进一步策略注入诊断（保持原最终模块）

为确认 `u:r:ksu:s0` 是否可能通过修复 `apply_kernelsu_rules()` 得到，做了两组额外诊断，均未成功，已回滚：

1. 仅选择性替换目标策略布局相关头文件：`ss/services.h`、`ss/policydb.h`、`ss/sidtab.h`、`ss/context.h`、`ss/mls.h`（保留原 `include/objsec.h`、`include/security.h` 等），仍保留 bypass 关闭后的规则代码与 `RSTEP(151/152)`：
   - 模块能加载到 `Loading`，但在进入 `apply_kernelsu_rules()` 后停在 `PROGRESS=100`（日志 `work/probe_sel_policy.log`）；此时仍带有 `rcu_read_lock()`，未到 `RSTEP(151)`。
   - 去掉 `rcu_read_lock()` 后（`work/probe_sel_policy_norcu.log`），模块在 KSTEP21 之后设备掉线并由 runner 重启（18:51:56 后设备消失，18:52:32 重新出现），未取得 `u:r:ksu:s0` 或 `ksu_file`。
   - 诊断模块：`work/kernelsu_sel_policy.ko`（SHA-256 `ec4fbb08d7b554184e03a1c2cf0062b905a4b28e49a1fc24147231fcaf0d12b4`）、`work/kernelsu_sel_policy_norcu.ko`（SHA-256 `052a25c91ddeb60378648e1911b746ef5b6787261c023f4eef912112044611ab`）。
2. 已将 `work/op8-src/security/selinux` 从 `work/op8-src-selinux-backup` 完整恢复，并恢复 `overrides/selinux/rules.c` 的 bypass 与 `rcu_read_lock/rcu_read_unlock`。重建得到与第 16 节一致的最终模块：
   - `repo/lkm/sukisu/kernelsu-pd1950-v3.0.0.ko`
   - SHA-256 `19a646fd2f0cca38170cbfb1f7bbf80de024d3f15dffbc9566d93a22380cfb8c`
   - 396312 bytes
3. 18:58 设备重新通过 runner 加载到 Live（`work/probe_restore_live2.log`）：`kernelsu 417792 1 - Live ... (OE)`，`Enforcing`，`exec -a su /data/local/tmp/sutool -c id` 返回 `uid=0(root) ... context=u:r:shell:s0`。

结论不变：**完整 SELinux 规则注入仍未解决，`u:r:ksu:s0` 类型仍未产生；当前只能保留已验证的 shell 域 root 路径。** 任何进一步的策略布局修复都需要重新确认目标内核实际的 `selinux_ss`/`policydb` 运行时布局，不能在当前证据下声称已解决。
