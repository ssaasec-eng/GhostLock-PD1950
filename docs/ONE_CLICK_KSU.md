# PD1950 SukiSU 一键实验：LKM + 真 ksu 域 root + App 授权

目标设备：vivo NEX 3S（PD1950，4.19.81-perf+，Android 10，SELinux Enforcing）。

一次 boot 内完成四件事：GhostLock 载入实验 LKM；把 `ksu` 类型写进 live policydb；Shell 与指定 App UID 获得真正的 `u:r:ksu:s0`；授权按内核格式写入 `/data/adb/ksu/.allowlist`。

不刷任何分区，不改 devinfo，不动 bootloader。重启即失效，需要重新执行。

## 物料清单

主机侧（一键脚本逐个校验 SHA-256，不一致立即中止）：

| 文件 | 设备路径 | 模式 | SHA-256 |
|---|---|---|---|
| `bin/ghostlock-pd1950` | `/data/local/tmp/gl12_nex` | 755 | `04494c582bc2413ccb417c1fa5964973bd4be629a6baa90a4ba6fc691c7401f3` |
| `bin/ksu_handoff.so` | `/data/local/tmp/ksu_handoff.so` | 755 | `bcc93b035160e9da6126bf3be5596c2c8aec40f850b2f0e1ce685045abeb18e4` |
| `bin/ksud` | `/data/local/tmp/ksud` | 755 | `726f2b42d4c092c3e0222ca9c484e91c0ba71f03690f2ffe5a2041d8f230e187` |
| `lkm/sukisu/kernelsu-pd1950-v3.0.0-ksu.ko` | `/data/local/tmp/kernelsu.ko` | 644 | `6f233837031abb6f6a10dcca801fda6ac74e9a6884612117bd78e12ac165b988` |
| `bin/ksu-su` | `/data/local/tmp/ksu-su` | 755 | `b34449b4e96e6257657e4fe4c7ed2500be1c2c4cdeae10983cd0cb5f2f958cf2` |
| `bin/execsu` | `/data/local/tmp/execsu` | 755 | `12679c02ec9233c6603e1e1c641073f58028cb246d502bde5c70f984b544477a` |
| `bin/ksu_appctl` | `/data/local/tmp/ksu_appctl` | 755 | `14be4b3a5deac7b7ed8f52d565be237d81558cf97b7cff9a16b1264d85595ef0` |
| `scripts/apply_ksu_policy.sh` | `/data/local/tmp/apply_ksu_policy.sh` | 755 | `46230cbf7565ffca22168616151f1ef6b22a54ba8238f6b1c500063515625a95` |
| `scripts/ksu_verify.sh` | `/data/local/tmp/ksu_verify.sh` | 755 | `6fe28e69e0e339fb27b12a8e1e25bfc1dcae565d4f33fd6ca9fe80384f5dd1f0` |

设备侧需先有一次 SukiSU 用户态安装（`/data/adb/ksu/bin/{bootctl,busybox,ksud,resetprop}` 与 `/data/adb/ksud`）。本仓库 `bin/ksud` 可直接执行 `ksud install` 生成这套文件。

工具：主机 `adb`（本工作区 `D:\adb\adb.exe`）；重建需要用 NDK `aarch64-linux-android29-clang`；设备端 `ksud`、`busybox`。

## 执行步骤

1. 主机执行（默认先干净重启，加载模块前不残留旧模块状态）：

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\run_oneclick_ksu.ps1
   ```

   已完成 boot、只想重载：加 `-SkipReboot`。授权别的 App：`-GrantUid 10227 -GrantKey me.weishu.kernelsu`。换未授权对照 UID：`-DeniedUid 10248`。

2. 脚本内固化的判据，每一步不达标即非零退出：

   1. 轮询 `get-state`=`device` 且 `getprop sys.boot_completed`=`1`；240 s 超时失败。轮询第 8/22/45/80 次会重启 adb server 以耐受 USB 抖动。
   2. 逐个 `adb push`，再 `chmod`，再用设备端 `sha256sum` 与本地哈希比对；任一步不一致中止，不继续加载模块。
   3. 设备准备：`/data/local/tmp/stop_at=44`、`security.perf_harden=0`、`h.so -> ksu_handoff.so` 软链、清旧日志。
   4. `LD_PRELOAD=/data/local/tmp/h.so ./gl12_nex fullroot`，轮询 `/proc/modules` 直到出现 `kernelsu ... Live`；120 s 超时失败。
   5. `echo <cmd> | ksud debug su` 提权执行 `apply_ksu_policy.sh`；输出必须同时含 `TYPE_RC=0` 与 `PERM_RC=0`。
   6. `ksu_appctl grant <uid> <key> /data/adb/ksu/.allowlist`；输出必须含 `ret=0` 与 `granted=1`；后者来自内核对 `UID_GRANTED_ROOT` 的回答，不是工具自报。
   7. `ksu_verify.sh <grant_uid> <denied_uid> <key>`；必须 `SUMMARY failures=0`。

3. 设备侧独立复核（每条都能单独判定）：

   ```sh
   /data/local/tmp/ksu-su -c id                    # 期望 context=u:r:ksu:s0
   /data/local/tmp/execsu id 10226                 # 授权 UID 期望 uid=0 root
   /data/local/tmp/execsu id 10248                 # 未授权 UID 期望 rc=127、不提权
   /data/local/tmp/ksu_appctl status 10226         # 期望 granted=1、allow_su=1
   od -An -tx1 -N4 /data/adb/ksu/.allowlist        # 期望 7f 4b 53 55
   ```

## 已实测结果

```text
kernelsu 417792 1 - Live 0x0000000000000000 (OE)
getenforce -> Enforcing

/data/local/tmp/ksu-su -c id
uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0
rc=0

CapPrm/CapEff/CapBnd = 0000003fffffffff   NoNewPrivs=0   Seccomp=0

/data/local/tmp/execsu id 10226      (已授权)
uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0

/data/local/tmp/execsu id 10248      (未授权)
execv: No such file or directory     rc=127

UID_GRANTED_ROOT uid=10226 ret=0 granted=1
GET_APP_PROFILE uid=10226 key=com.sukisu.nova allow_su=1 use_default=1
NEW_GET_ALLOW_LIST count=1 total=1 uids=[10226]
.allowlist = 792 字节：magic 7f4b5355，version 4，profile 784 字节
```

## 关键机制

- **同名 shim 自递归**：`compat/shims419.c` 的转发函数与内核符号同名时，`kallsyms_lookup_name` 解析回模块自身，形成尾调用死循环（内核栈里 `ebitmap_set_bit` / `__rcu_read_lock` 原地自旋，任务长跑不出）。改为 `ksu_shim_*` 唯一名，查找字符串仍用内核原名。
- **内核缺 `ebitmap_set_bit`**：PD1950 kallsyms 有 `ebitmap_get_bit`、`avtab_*`、`hashtab_*`，没有 `ebitmap_set_bit`；原 shim 返回 `-ENOSYS`，新类型写进 symtab 但属性位图/permissive 位图未置位，`security_secctx_to_secid("u:r:ksu:s0")` 直接失败。现按 Linux 4.19 算法在模块内实现，节点取自 `ebitmap_node_cachep`。
- **4.19 live policydb**：`handle_sepolicy` 在 `LINUX_VERSION_CODE < 5.7` 分支原地改 `selinux_state.ss->policydb`，失败不可回滚；`ksud sepolicy patch` 的 rc0 只说明 parser 接受，策略是否落地必须读 `ksu_appctl status`。
- **RCU**：`__rcu_read_unlock` 用内核导出实现；`__rcu_read_lock` 做 `current->rcu_read_lock_nesting++` + barrier。偏移 `0x488` 来自 `vivo-src` 布局 `rcu_read_lock_nesting=0x4a8` 减 pid/tgid/real_parent 的实测位移 `0x20`。
- **su 入口**：tracepoint 在 `execve` 识别 `argv[0]=="su"` 或以 `/su` 结尾，allowlist 通过后 `escape_with_root_profile()`；本机 `/system/bin/su` 不存在，命中该路径时把文件名寄存器指向用户栈备用区里的 `/data/adb/ksud`（与 `/system/bin/su` 等长，规避改写只读串）。`ksu-su` 用 `exec -a su` 走同一条链。

## 已知限制（本次未解决，勿用于生产）

- 加载本模块后，第三方 App 启动会 SIGABRT：干净 boot 未加载模块时，官方 SukiSU Nova 与旧版 KernelSU 管理器主进程都能存活；加载模块后两者启动即 `Fatal signal 6 (SIGABRT)`、`crash_dump helper failed to exec`，无 Java/native 栈。已逐个排除 permissive/allowlist、空 RCU、`sys_enter` tracepoint、整个 `ksu_syscall_hook_manager_init`、`ksu_syscall_hook_init`，仍未定位到具体初始化项 → 管理器无法识别内核。
- `ksu` 类型是 permissive，不是最小强制策略；域规则未收口。
- 授权由自研 `ksu_appctl` 完成，绕过管理器 UI 与 `ksud` 内置授权命令；实验构建的 `only_manager()` 额外接受 `uid==0`。
- 内核异步 `ksu_persistent_allow_list()` 本次未观察到落盘；`.allowlist` 由 `ksu_appctl` 按内核格式写出，未验证重启自动加载。
- 单 boot 有效：重启即失去模块、`ksu` 类型与内核 allowlist。

## 失败模式

| 现象 | 原因 | 处置 |
|---|---|---|
| `module did not reach Live` | GhostLock 未拿到所需 SID，或 `stop_at`/`perf_harden` 未设置 | 干净 reboot 后重跑，不加 `-SkipReboot` |
| `type ksu domain rejected` | live policydb 批次首条失败 | 查 `ksu_appctl status`，确认 `ebitmap_set_bit` 已生效 |
| 缺 `granted=1` | profile 校验失败（`selinux_domain` 为空会 EINVAL） | grant 必须带非空域 `u:r:ksu:s0` |
| `su` 落在 `u:r:shell:s0` | 策略未落地或 `setup_selinux` 失败 | 先单独 `ksud sepolicy patch 'type ksu domain'`，再读 `ksu_appctl status` |
| 加载模块后 App 崩溃 | 未定位的模块初始化缺陷 | 见“已知限制”，仅在实验设备使用 |
