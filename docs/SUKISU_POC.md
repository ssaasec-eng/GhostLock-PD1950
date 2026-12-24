# SukiSU PD1950 一键 PoC（当前已验证进度）

## 目标

在 vivo NEX 3S（PD1950 / V1950A，Android 10，内核 `4.19.81-perf+`）上，从普通 adb shell（`uid=2000`，`u:r:shell:s0`）出发，一键完成：

1. GhostLock 接管 + 内核模块加载；
2. SukiSU v3.0.0 模块完整 init 到 `Live`；
3. 通过已打通的 KernelSU 驱动 fd 执行 `ksud debug su`，得到 shell 域 root shell。

终点是：

```text
echo id | /data/local/tmp/ksud debug su
uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
```

## 一键运行

Windows PowerShell（需要 USB 调试已授权，设备为上述精确固件/内核）：

```powershell
cd E:\workspace\nex3s_ksu\repo
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_sukisu.ps1 -Adb D:\adb\adb.exe
```

或直接使用脚本默认 adb 查找：

```powershell
.\scripts\run_sukisu.ps1
```

可选参数：

```text
-Attempts <N>         最大尝试次数，默认 8
-MonitorSeconds <N>   单次尝试监控秒数，默认 240
-BootTimeoutSeconds   开机等待秒数，默认 240
-Serial <serial>      指定 adb 序列号
```

脚本不要求事先安装 SukiSU APK，也不修改 system 分区；每次失败后自动 reboot 重试。成功时退出码为 0，且只把 `ksud debug su` 实际返回 `uid=0(root) ... context=u:r:shell:s0` 视为成功；模块 `Live` 但验证失败仍会重试。

## 脚本做了什么

1. 校验并推送固定 payload 到 `/data/local/tmp`，逐个核对设备端 SHA-256：
   - `bin/ghostlock-pd1950` → `/data/local/tmp/gl12_nex`
   - `bin/ksu_handoff.so` → `/data/local/tmp/ksu_handoff.so`（并建 `/data/local/tmp/h.so` 软链接）
   - `bin/ksud` → `/data/local/tmp/ksud`
   - `lkm/sukisu/kernelsu-pd1950-v3.0.0.ko` → `/data/local/tmp/kernelsu.ko`
2. 写入 `/data/local/tmp/stop_at = 44`，设置 `security.perf_harden=0`。
3. 以 `LD_PRELOAD=/data/local/tmp/h.so ./gl12_nex fullroot` 启动 GhostLock，接管后由 handoff 在特权域下加载内核模块并执行内部 setup。
4. 轮询 `/proc/modules` 等到 `kernelsu ... - Live`。
5. 执行 `echo id | timeout 8 /data/local/tmp/ksud debug su`，同时验证 `uid=0(root)` 与 `context=u:r:shell:s0`。
6. 未成功或模块未到 Live 时，自动 `adb reboot` 并重试下一轮。

## 预期成功输出

实际已从干净 reboot 跑通的日志示例（`work/run_sukisu_test.log`）：

```text
[00:37:54] MODULE kernelsu 475136 1 - Loading 0x0000000000000000 (OE+)
[00:38:51] OUTCOME=live
[00:38:51] LIVE kernelsu 417792 1 - Live 0x0000000000000000 (OE)
[00:38:52] verification output: uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
[00:38:52] SUCCESS: ksud debug su reached uid=0 shell-domain root (u:r:shell:s0)
```

脚本退出码为 0。

## 固定 payload

| 文件 | SHA-256 |
|---|---|
| `bin/ghostlock-pd1950` | `04494c582bc2413ccb417c1fa5964973bd4be629a6baa90a4ba6fc691c7401f3` |
| `bin/ksu_handoff.so` | `bcc93b035160e9da6126bf3be5596c2c8aec40f850b2f0e1ce685045abeb18e4` |
| `bin/ksud` | `726f2b42d4c092c3e0222ca9c484e91c0ba71f03690f2ffe5a2041d8f230e187` |
| `lkm/sukisu/kernelsu-pd1950-v3.0.0.ko` | `19a646fd2f0cca38170cbfb1f7bbf80de024d3f15dffbc9566d93a22380cfb8c` |

`bin/ksud` 是从仓库内 `apk/SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk` 提取的 `lib/arm64-v8a/liblaapkjdiji.so`（Rust ksud 3.0.0，uapi 6）。

## 已知边界（不要误报）

- 终点是 **shell 域 root**：`uid=0 euid=0`，`context=u:r:shell:s0`，不是 `u:r:ksu:s0`。
- 标准 `/system/bin/su` 不存在；字面 `su -c id` 当前仍不可用。可在当前 shell 里临时用函数验证等价入口：
  ```sh
  su() { (exec -a su /data/local/tmp/sutool "$@"); }
  ```
  （`sutool` 不在本 PoC 的最小 payload 中。）
- SukiSU 管理器 UI 仍会在启动时 SIGABRT；本脚本不启动管理器。
- `apply_kernelsu_rules()` 仍是 bypass，live policy 中没有 `ksu` / `ksu_file` 类型。
- `/data/adb` 下安装的用户态文件不保证跨重启持久化；每次 reboot 后需重跑脚本。
- 模块保留 `ksu_mark_progress()` / `msleep()` 诊断进度标记，会改写 `/proc/sys/kernel/perf_event_paranoid` 为进度码（如 44/910），并让 init 多花几十秒。
- exploit 命中是概率性的（需要多次尝试）；失败尝试可能造成设备短暂掉线并自动重启，脚本会等待并重试。
- 本脚本与 devinfo 分区读写无关。
