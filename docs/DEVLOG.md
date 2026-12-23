# vivo NEX 3S（PD1950）CVE-2026-43499 适配记录

> 本文件是原始研究过程的开发日志。文中的 `artifact/`、`exploit/`、`work/` 等相对路径指原始研究工作区，并非全部随发布仓库提供；发布产物以 `README.md` 与 `SHA256SUMS` 为准。日志保留了失败路径及伴随的 CVE-2026-143204/UAR 观测记录；最终可运行交付为 GhostLock `fullroot` 路径。**最终状态见文末 “FINAL RESULT” 章节：已实机取得内核域 root。**

## 当前状态

**（此段为研究早期状态，最终结果见文末。）** 当时交付的是可编译、可在目标设备运行的 ARM64 诊断性 PoC；它实现了 stale `rt_mutex_waiter` 的触发与栈喷射链路，但在 `sched_setattr()` 消费伪造 waiter 时目标内核重置，未完成 KASLR 泄漏或任意写回读。

## 目标

| 项 | 值 |
|---|---|
| 机型 / 型号 | vivo NEX 3S / V1950A / PD1950 |
| Android / SDK | 10 / 29 |
| 内核 | `4.19.81-perf+ #1 SMP PREEMPT Mon Apr 28 00:30:56 CST 2025 aarch64` |
| 固件 | `PD1950_A_7.9.35` |
| 内核镜像 | `work/Image.raw`，boot.img 文件偏移 `0x1000`，大小 `0x263480c` |
| 内核链接基址（名义） | `0xffffff8008080000` |
| `_text` 相对基址 | `0x0`，`_stext` `0x800`，`.rodata` 起 `0x1580000` |
| `PAN` / `UAO` / `VMAP_STACK` | 均启用 |
| `RANDOMIZE_BASE` | 启用；KASLR slide 目标为 2 MiB 对齐 |
| `REFCOUNT_FULL` / `PANIC_ON_REFCOUNT_ERROR` | 均启用 |
| `PSTORE` / `KEXEC` | 未启用 / 未设置；无持久崩溃日志可取 |

## 已静态确认的 4.19 结构

| 对象 / 字段 | 偏移 |
|---|---:|
| `rt_mutex_waiter.tree_entry.rb_parent_color` | `0x00` |
| `.tree_entry.rb_right` / `.rb_left` | `0x08` / `0x10` |
| `.pi_tree_entry` | `0x18` |
| `.task` / `.lock` | `0x30` / `0x38` |
| `.prio` / `.deadline` | `0x40` / `0x48` |
| `rt_mutex_waiter` 大小 | `0x50` |
| `task_struct.cred` | `0x618` |
| `task_struct.real_cred` | `0x7d0` |
| `task_struct.prio` | `0xa4` |
| `task_struct.pi_lock` | `0x884` |
| `task_struct.pi_waiters.rb_root.rb_node` | `0x890` |
| `task_struct.pi_top_task` / `pi_blocked_on` | `0x8a0` / `0x8a8` |

`init_cred` 在符号表中被厂商删除，通过 `.data` 中唯一的三连满能力掩码 `0x0000003fffffffff × 3` 及随后的重定位指针簇恢复为名义地址 `0xffffff800a436d30`（相对基址 `0x23b6d30`）。

`init_task` 也被删除，而且最初误把 `__start_init_task`（`0x2380000`）当成 task_struct；该区域实际是 `init_thread_union` 栈。改用嵌入字符串和指针交叉定位：

- `.data` 中唯一的 `"swapper"` 位于相对偏移 `0x239f0a0`；
- `__get_task_comm()` 从 `task+0x7a0` 复制 comm，因此 `init_task = 0x239f0a0 - 0x7a0 = 0x239e900`（名义地址 `0xffffff800a41e900`）；
- `init_task+0x618`（偏移 `0x239ef18`）与 `init_task+0x7d0`（偏移 `0x239f0d0`）的重定位值都等于恢复出的 `init_cred`，与此布局闭合。

PoC 中 `OFF_INIT_TASK` 已改为 `0x239e900`。修正后完整链仍在 `sched_setattr()` 内复位，说明错误的 wake 目标不是唯一问题；但它消除了一个确定的错误地址。

`sysctl` 的 `boot_id` 表名义地址 `0xffffff800a4dcc60`，其 `ctl_table.data` 字段在 `+0x8`，即 `0xffffff800a4dcc68`（相对 `0x245cc68`）。`proc_do_uuid()` 位于相对偏移 `0x6545d8`，读取 `table->data+8` 处的字节决定是否使用 UUID 格式化路径。

`loggers` 名义地址 `0xffffff800a414200`；`nf_log_register(NFPROTO_UNSPEC, NF_LOG_TYPE_LOG=1, &nfulnl_logger)` 将运行时指针写入 `loggers+8`（相对 `0x2394208`）。`nfulnl_logger` 相对基址 `0x23942d8`。把 `ctl_table.data` 指向 `loggers+8` 后读 `/proc/sys/kernel/random/boot_id` 可格式化其前 16 字节，为 KASLR 泄漏设计入口。

## 栈覆盖

两个 syscall 从同一 `el0_svc` C 分发器进入各自 wrapper，wrapper 入口 SP 记为 `S`。

| 路径 | wrapper | 后续帧 | 局部对象 |
|---|---|---|---|
| `futex` nr98 | `0x163268`，`0x70` | `do_futex 0x15fe48`，`0x60+0x1a0` | `rt_waiter = SP+0xe0 = S-0x190` |
| `ioctl` nr29 | `0x2aa190`，`0x40` | `do_vfs_ioctl 0x2a97d0` `0x90`；`ashmem_ioctl 0xc49b28` `0x1a0` | `name[256] = SP+0x30 = S-0x240 .. S-0x141` |

因此 `ASHMEM_SET_NAME`（`0x41007701`）的 256 字节栈缓冲区恰好覆盖 waiter 的完整 `0x50` 字节：waiter 起点位于 name 偏移 `0xb0`，终点 `0x100`（不含）。

`ashmem_spray()` 按目标内核 `strncpy_from_user` 的真实语义构造数据：每次从高位到低位打一个 NUL；函数按 8 字节 word 复制，NUL 所在 word 中 NUL 之后的字节仍从源拷贝，因此这些字节必须保留最终值（包括后续要放置的零）。

## 已验证

1. 在设备上编译运行 `--stage1`：`FUTEX_CMP_REQUEUE_PI` 返回 `-1/EDEADLK(35)`，waiter 超时返回 `-1/ETIMEDOUT(110)`，同一线程完成 `ASHMEM_SET_NAME` 栈喷写，进程可继续存活。
2. `--stage1` 的 waiter 通过 `/proc/<tid>/sched` 可读，基线 `prio=120`；`--observe` 用不经过 `rt_mutex_adjust_pi()` 的 `setpriority(PRIO_PROCESS, tid, 19)` 将其降为 `prio=139`。
3. `--unlockstage`：waiter 超时后先 `FUTEX_UNLOCK_PI(&f_pi_chain)` 返回 0，再喷写，进程存活。
4. 喷射缓冲经 `/proc/<pid>/fdinfo/<ashmem fd>` 的 `name:` 字段确认由目标 `ashmem_ioctl` 接收，包含 `ASHMEM_SET_NAME` 写入的内核栈临时拷贝。
5. `--noop`：同一策略/优先级的 `sched_setattr` 返回 0，打印 `[prim] ... spray=0 sched=0/0`，随后正常进入 parking。
6. 二进制核对确认目标含漏洞版本：`remove_waiter`（相对偏移 `0x10aea8`）在 `0x10aed8` 执行 `mrs x20, sp_el0`，随后在 `0x10af0c` 清除 `[x20,#0x8a8]`，即清除的是调用者 `current->pi_blocked_on`；函数入参里的 `waiter->task`（`waiter+0x30`）未被用于清除。因此该 4.19 构建确实残留 waiter 任务的悬空 `pi_blocked_on`，不是已回填修复的版本。
7. `/proc/zoneinfo` 的 `start_pfn=525824`（`0x80600`，物理 `0x80600000`）说明设备 DRAM/kernel image 位于 `0x80000000` 起的内存区；结合 Image header `text_offset=0x80000`，默认 `P0_PHYS_DELTA=0x80000` 的量级合理，但运行时 `memstart_addr` 与 KASLR 物理偏移仍需更直接证据。
8. `--noop139` 也返回 0，说明同策略同 nice 的调用很可能在到达 `rt_mutex_adjust_pi()` 前已走快速返回；不能用它证明伪造 waiter 的优先级字段已命中。强制改策略的 `--idle`（SCHED_IDLE）与 `--twostep`（先 `setpriority(T,19)`，再 `sched_setattr`）均在调度器内复位。
9. `--observeunlock` 存活并输出 `prio_before=120`、`prio_after=139`：先执行 `FUTEX_UNLOCK_PI(&f_pi_chain)` 唤醒 owner，再以不经过 PI 重排的 `setpriority(T,19)` 降 nice，说明该路径上的有效优先级确实变为 139；这仍不能替代对 `sched_setattr()` 内 boost/compare 路径的观测。
10. `--leaf` 尝试避开任意写指针：伪造 waiter 的两个孩子都置零，`parent_color` 指向另一段零 BSS 槽，使 `rb_erase_cached()` 只做叶节点摘除，随后仍走同一假 lock 入队与 `wake_up_process()`。该最小链在默认物理差 `0x80000` 下仍在调度器内复位；换成 `--delta=0x40080000` 或 `--delta=0` 也复位，说明故障并不只由 `rb_left=ctl_table.data` 的任意写形状引起，且简单调整直接映射差未使最小链通过；候选缩到假 lock/入队/wake 的对象状态或更早的 PI boost 路径。

## 未通过点

真正进入 PI 重排的测试（默认 `SCHED_BATCH + nice19`、`--check`、`--idle`、`--equal120`、`--align`、`--ownlow`、`--unlock`、`--unlock120`、`--twostep`、完整路径）均在 `sched_setattr()` 执行期间触发整机复位。厂商内核未提供 pstore/last_kmsg，无法取得 Oops 寄存器。`--noop`/`--noop139` 的存活只能证明同参数快速路径无害，不能作为伪造 waiter 已被正确消费的证据。

完整路径当前的候选链为：

1. 伪造 `rt_mutex_waiter` 的 `tree_entry = {parent_color=q, rb_right=0, rb_left=B}`，其中 `q=DIRECT_ALIAS(loggers+8)`、`B=DIRECT_ALIAS(boot_id ctl_table.data)`，意图用 `rb_erase_cached()` 的 case-2 将 `q` 写入 `B`；
2. 伪造 lock 指向 BSS `uevent_helper` 的 256 字节零区域，每槽 `0x20` 字节，最多 8 次；
3. 无 owner 分支执行 `wake_up_process(INIT_TASK_DIRECT_ALIAS)` 后返回；
4. 后续计划读回 `boot_id` 取得 `loggers+8` 的 KASLR 指针，再读 `__per_cpu_offset`、`__entry_task`，最后将 `init_cred` 指针写入自身 task 的 `cred` / `real_cred`。

已尝试 `DIRECT_ALIAS` 物理差 `0x80000`、`0x8080000`、`0`，在修正喷射后完整链均在消费 waiter 时复位。随后修正了 `OFF_INIT_TASK=0x239e900`（真实 `init_task`，由 `"swapper"` 和凭据重定位交叉确认），完整链与 `--align` 仍在 `sched_setattr()` 内复位；`--leaf` 最小摘除链同样复位。尚不能区分失败来自伪造 `rt_mutex` 零槽的真实运行时内容/直接映射别名、`wake_up_process(init_task)` 的副作用、还是该厂商 4.19 的 PI 状态在回滚后不满足上游 GKI 路径的隐含前提。

## 构建与运行

Windows NDK r29 已 staged，无需额外安装：

```powershell
cd <original-research-workdir>
python exploit\build_windows.py artifact\nex3s_exp
adb -s fe07f865 push artifact\nex3s_exp /data/local/tmp/nex3s_exp
adb -s fe07f865 shell "chmod 755 /data/local/tmp/nex3s_exp; /data/local/tmp/nex3s_exp --noop"
```

诊断参数均在同一二进制中：

```text
--stage1       只建立 stale waiter 并喷写，不触发调度器
--observe      喷写后用 setpriority 测有效优先级，不调用 rt_mutex_adjust_pi
--unlockstage  waiter 超时后先释放 f_pi_chain，再喷写并停住
--noop         同策略同 nice 的 sched_setattr 冒烟
--check         SCHED_BATCH nice0，缓冲全为 0x00000078
--align         SCHED_BATCH nice19，缓冲全为 0x0000008b
--delta=0x...   覆盖 DIRECT_ALIAS 的物理差
```

**整机复位有风险。** 每次内核复位后 `/data/local/tmp` 可能回滚到旧快照，运行前应重新 `adb push` 并核对 `sha256sum`。日志追加到 `/data/local/tmp/nexlog.txt`；因目标未启用 pstore，崩溃瞬间的最后几行仍可能丢失。

## 下一步定位建议

- 优先把完整伪造链拆成“仅做一次安全早退”和“仅做假 lock trylock”两个版本；若前者能存活，说明栈布局与喷射已经闭环，问题集中在伪造 `rt_mutex` 的零页地址或树字段。
- 用设备厂商的串口/深度刷机工具取一次 Oops 的 `PC`、`LR`、`ESR`，即可直接区分是 `rb_erase_cached()`、`raw_spin_trylock()` 还是 `wake_up_process()` 访问错误地址。
- 若 Oops 指向直接映射地址，优先通过运行时 `kimage_voffset`/内存节点确定 `P0_PHYS_OFFSET` 与 `P0_KERNEL_PHYS_LOAD`，不要继续猜差值。
- 另一条可对照路线是 `work/popsicle/` 的 `pselect` 栈写，但本目标 `pselect` 的 fdset 缓冲末端比 waiter 起点低 8 字节，不能原样照搬。

## 同代 vivo 4.19 参考实现的关键修正

后续拉取并研究了四个参考仓库，工作区副本位于 `work/refs2/`：

- `Ywbjxk/iQOO-Neo3-temp-root`：PD1981 / 4.19.125 的已投入使用实现，核心单文件为 `exploit/src/gl_pd1981.c`；
- `Linkenpro/ghostlock-pd2118c-4.19.152`：在 PD2118C / 4.19.152 上实测到达 L1 触发、L2 写读原语和 L3 `uid=0 + caps`；
- `Viper-Boss/iqoo-neo5-temp-root`：PD2055 / 4.19.152 长记录，最终 `uid=0` 尚未达成，但记录了对 4.19 futex 哈希的纠正；
- `stellaqwq/ghostlock-root5-pd2118c`：PD2118C 的另一套 root/ksprobe 工具。

这些资料直接指出了本 PoC 与已实测可用形态的差异：

1. **owner=0 分支的 wake 目标必须是正在运行的真实 task。**  
   PD1981 的 `gl_pd1981.c` 注释明确记载：`waiter->task == 0`、错误 `INIT_TASK` 常量、idle task 都会令 `try_to_wake_up()` 导致重启；把 `waiter->task` 填成**当前执行调度触发 syscall 的真实 task_struct**，因该 task 的 `state == TASK_RUNNING(0)`，wake 才成为零副作用 no-op。GhostLock PD2118C 的 `GHOSTLOCK_EX1_SELF` 路径使用同一结论。
2. **更稳的多轮路线是把 fake lock 放在 `waiter+0x18`。**  
   此时锁的 `owner` 字段正好覆盖 `waiter->task`，非零真实 task 会使 `rt_mutex_trylock()` 走慢路径并进入 `rb_link_node/rb_erase` 写点；每次喷射得到一把新的零 `wait_lock/rb_root`，避免 BSS fake lock 只用一次及残留污染。
3. **PD1981 的可用启动链依赖 perf 泄漏当前 task 指针与 KASLR slide。**  
   `gl_pd1981.c` 用 `PERF_COUNT_SW_CPU_CLOCK + PERF_SAMPLE_REGS_INTR + exclude_user=1` 采样自身 kernel 寄存器，先定位当前 task_struct，再泄漏 slide；该机 `perf_event_paranoid=-1`。
4. **本目标 PD1950 的 `perf_event_paranoid=3`，且实测 `perf_event_open(fd=0,cpu=-1,group=-1,flags=0)` 返回 `errno=13(EACCES)`。**  
   这是未设置 Android 属性时的结果。**Android 10 的 `security.perf_harden` 可由 shell 修改：`setprop security.perf_harden 0` 返回 0，随后 `perf_event_open` 成功返回 fd=3，mmap 成功并采样到数百条 `PERF_RECORD_SAMPLE`。** 重启后属性恢复 1，每次须重设。`exploit/perfprobe.c` 与 `artifact/perfprobe` 保留了实测程序。
   - 自采样 `PERF_COUNT_SW_CPU_CLOCK + exclude_user=1 + PERF_SAMPLE_REGS_INTR` 中，getpid 循环的最高票候选（如 `ffffff803496bec0`）出现在 x0/x19，与 x29/x31 栈帧簇位于同一页，是 syscall wrapper 的内核栈 pt_regs/栈指针，不是可靠 task_struct。
   - **已移植 PD1981 的锚点筛选法**：目标 `prepare_creds` nominal 0xacb68 在 +0x34 做 `mrs x23,sp_el0`，直到 +0x144 才恢复 x23。`perf_leak_task_anchor()` 只抓 x23，循环 40000 次必然失败的 `setuid(12345)+gettid`，仅统计 runtime IP ∈ `[prepare_creds+0x34,+0x124)` 的样本。实测三轮：
     - `samples=1352 inwin=81 candidates=1 best=fffffff89f9c5a00 votes=81`
     - `samples=1337 inwin=79 candidates=1 best=fffffffa06328f00 votes=79`
     - `samples=1410 inwin=88 candidates=1 best=ffffffebf5559e00 votes=88`
     - 窗口内只有一个候选且票数等于全部窗内样本，因此这就是当前线程真实 task_struct；地址位于 `ffffffeb..fffffff...`，不在先前假设的 `ffffff80..ffffff90` 直接映射段，此前硬编码该范围是错的。
   - 样本 IP 最高票落在 `el0_svc` C 分发器 nominal offset `0x61068` 内（常见返回点 `0x610b4`）。实测一轮 `runtime IP=ffffffafc06e10b4` 得到 `slide=(ip-(KIMAGE_NOMINAL+0x61068)) & ~0x1fffff = 0x2fb8600000`，runtime `_text=ffffffafc0680000`。另一轮 `runtime IP=ffffff9c70ce10b4` 得到 `slide=0x1c68c00000`。说明 slide 每轮随机且可达数百 GB 虚拟范围，不能把 `0x80000000` 当上限。
   - PoC 已内置 `perf_find_self_task()`：设置属性后取得当前 task 指针，并从 perf sample IP 计算 slide。`w[6]` 已改为真实 `leaked_self_task`；kernel image 对象地址改用 `CANON_ADDR(off)=KIMAGE_NOMINAL+slide+off`，不再依赖直接映射别名。
5. 曾尝试以 `kstep/dump_skip.zeroes` 与 `init_thread_union` 低地址（相对 `0x2380100`、`0x2380a00`）作为零 fake task/fake lock，并用 `--leaf`、`--lockpi-leaf` 避开调度器 boost 路径；两者仍整机复位。由于这些直接映射别名地址与真实运行时值尚未经读回验证，不能据此断言 fake task 方案不可行。
   后续取得 perf slide 与**锚点验证的真实 self task**后，改用 canonical `dump_skip.zeroes`、`init_thread_union` 低区以及 `init_cred+0x48..0x7f` 静态零填充作为 fake lock；rollback 路径的 commzero oracle 与完整 shape-1 链在 `sched_setattr` 内仍复位。真实 task 指针与 slide 现已不是缺口，剩余问题集中在 fake lock 的实际内容/写入路径，或真实 task 的 `try_to_wake_up` 路径仍被 vendor WALT 变体访问。
6. **稀疏栈通道**：本目标 sys_call_table nr211 指向 `0x1205e98`（frame `0x90`），其直接调用 `___sys_sendmsg`（frame `0x1a0`），8 项 `iovstack` 位于 wrapper 入口 `S-0x1f8..S-0x179`；内联 futex waiter 位于 `S-0x190`。因此 `iov[6].iov_len / iov[7].iov_base / iov[7].iov_len` 按布局恰好覆盖 `waiter+0x00..0x17`（整个 `tree_entry`），不触碰 `pi_tree/task/lock/prio/deadline`。`--iovleaf` 与单发 `--iovread` 已实现这一通道：`sched_setattr()` 返回 0，但 boot_id 读到的是未改写的随机 UUID（不是 GhostLock 预期的 `[B-8 | *(q)]`）。`--iovread --nice=19` 与 `--nice=10` 结果相同。随后 `--iovread --ownnice=19 --nice=19` 把 waiter 所有者线程也降为 nice19，使调度器有效优先级从默认的 120 门禁改为 139，结果整机立即复位。这支持两个结论：默认 sched=0 很可能是 `rt_mutex_adjust_pi()` 优先级相等提前返回；稀疏 iovec 写入确实改变了 waiter 树并进入了后续链，但保留原始 `waiter.lock` 会走真实 owner 的延续分支并导致致命错误。必须同时把 `waiter.lock` 改成可控的零 fake lock。
7. `___sys_sendmsg` 的 `msg_name` 目标栈区在内部帧 `sp+0xb8 = S-0x178 = waiter+0x18`，可覆盖 `waiter+0x18..0x4f`，但与 iovstack 一样不能跳过 `waiter+0x30(task)`；两者联合可完整控制 waiter，却仍需一个可行的 fake task/owner 或真实 task 指针。
8. 按 PD1981 `th_owner` 的正常路径改造 owner：不进入 `f_pi_chain`，只持有 `f_pi_target`，主线程 requeue 后等待 waiter。800 ms 后 owner `FUTEX_UNLOCK_PI(target)` 早让位，实测 `requeue=1/0, waitret=0/0`，waiter 正常喷写且不 EDEDLK；3 s 后才解锁则 waiter `waitret=-1/110`。在早让位正常路径上 `sched_setattr` 返回0但不发生 bootid 写入，尚不能确认该目标是否像 PD1981 一样在 ret=0 后保留 `pi_blocked_on`；需结合 perf 采样 `task+pi_blocked_on` 验证。
   - 在该 normal 路径上用简单可观测的 **comm 零写 oracle** 验证：目标 `self+0x7a0`，GhostLock shape（`parent=target-8, rb_right=0, rb_left=0`），`sched_setattr` 返回 `0`，随后 `prctl(PR_GET_NAME)` 仍为 `nex3s_exp`（hex `6e657833`），comm 未变。这证明 normal 早让位路径的 `sched=0` 没有执行可观测写；要么 `pi_blocked_on` 已被目标内核清空，要么伪 task 地址错误导致门禁前的 boost 路径未进入正确对象。随后恢复 EDEADLK rollback owner 路径，在 commzero 测试中进程在 `sched_setattr` 内复位，说明真正进入重排的是旧 rollback 路径。
9. 当前 perf 已能稳定在每轮取得：真实 self task（x0/x19 高票）与 slide（`el0_svc` 分发器 IP）。因此后续应把第一发目标选为 PD1981 已证实可读的 `sysctl_perf_event_paranoid` 或任务 `comm` 零写等简单可观测槽，以判定正常路径是否保留 dangling waiter；当前 bootid shape-1 oracle 仍为随机 UUID，说明首写未落地。
10. **真实 task 的锚点结果**（修正第9条中“x0/x19 高票”）：`perf_leak_task_anchor()` 在 `prepare_creds+0x34..+0x124` 窗口采 x23，已三轮各得到 `candidates=1`、票数等于全部窗内样本。真实 task 位于 `ffffffeb..fffffff...` 高端 kernel 区，不是 `ffffff80..ffffff90` 的低栈/直接映射候选。完整链使用该真实 task 作为 `waiter.task` 后仍复位，因此问题不在 task 指针。
11. **尝试直接 perf 泄漏 waiter 栈地址**：在 waiter 返回后反复执行 `ASHMEM_SET_NAME`，从主线程以 `pid=waiter_tid` 打开 `PERF_SAMPLE_REGS_INTR` 只采 x31，并过滤 runtime IP 落在 `ashmem_ioctl` nominal `0xc49b28..+0xa00` 的样本；由 same-total-frame 得 `W = sampled_sp + 0xe0`。一次实测 `samples=56 in_ashemm=1 sp=ffffff8028c33c00 -> W=ffffff8028c33ce0`。随后按 GhostLock 重新喷写 `fake_lock=W+0x18, owner=真实 self task` 并触发 comm 零写，进程仍在 `sched_setattr` 内复位。该样本仅1票且采样窗略跨到 compat handler，W 值尚需多票/窄窗复核；但该路线已把 waiter 地址从盲猜变成运行时采样可得。
12. **waiter 栈 SP 已由双寄存器自校验确认**：进一步把 GHOST perf 配为同时采 x0 与 x31，IP 窗收紧至 `ashmem_ioctl..+0x920`，waiter 做 20 轮 ASHMEM 喷写。在 runtime IP `ffffffae0a8c9d84`（slide=0x2e01c00000，对应 ashmem_ioctl+0x25c，正是 `add x0,sp,#0x30` 后的 strncpy 点）捕到：
     `x31=ffffff80308abc00`、`x0=ffffff80308abc30`，满足 `x0 == x31 + 0x30`；因此该 SP 确实是 ashmem_ioctl 帧指针，`W=x31+0xe0=ffffff80308abce0` 是确定的本次 waiter 栈对象地址。
   随后动态重喷 `tree={X-8,0,0}`, `task=锚点真实 task ffffffdca2ad2d00`, `lock=W+0x18`, `prio=0x7fffffff`，owner 即为 `W+0x30` 真实 task；触发 comm 零写时仍在 `sched_setattr` 内整机复位。至此 task 指针、slide、waiter 地址三者都已实测可得，故障集中在 fake rt_mutex=waiter+0x18 的 owner 非零分支或 rb_erase shape 字段在该 4.19.81 编译上的实际访问顺序。
13. **waiter 内嵌全零 fake lock（owner=0）**：shape1 的 `rb_left=0` 时，可将 fake lock 放在 `W+0x10`：wait_lock 覆盖 `W.rb_left=0`，waiters.rb_node/leftmost 覆盖 `pi_tree.parent/right=0`，owner 覆盖 `pi_tree.left=0`；同时 `W.task(+0x30)` 保持为锚点真实运行 task，owner=0 收尾的 wake 应为 no-op，且完全不依赖外部零 BSS/canonical trick。已实现该布局并重跑 `--ghost-comm`（一轮 perf 捕获 `in_ashemm=6 cands=1`，但未捕到 x0==x31+0x30 的 CONSISTENT 标记），仍复位。waiter 地址样本需继续以 CONSISTENT 双寄存器样本为唯一接受判据，再判定 W+0x10 owner0 路径。
14. 已将 ghost-perf 改为**只接受** `x0 == x31+0x30` 的 CONSISTENT 样本；无一致样本时 `ghost_perf_W()` 返回0，主线程在 sched_setattr 前退出，不再盲触发。一次实测 `samples=207 in_ashemm=4 cands=0`，即 ashmm 内4个样本均未落在双寄存器一致点，程序未触发 PI 链；进程退出时旧线程的悬空状态仍可能造成延迟复位。需要循环启动直到出现 CONSISTENT，再在该轮使用 W=x31+0xe0。

## 新参考：VastCoreOS3/GhostLock_CVE_2026-43499-4.19_alioth（本轮新拉取）

- 仓库：`https://github.com/VastCoreOS3/GhostLock_CVE_2026-43499-4.19_alioth`，完整副本在 `work/refs2/alioth/`。
- 目标 Redmi K40 alioth / SM8250 / 4.19.157；仓库声明并记录了完整可用链：perf→KASLR/current→单次 8 字节写→关 SELinux→current->cred/real_cred=init_cred→uid0→加载 SukiSU 模块。
- 与本 PoC 的关键差异（`exploit/gl12.c`、`exploit/target_alioth.h`、`docs/03-exploit-chain.md`）：
  1. **current 不用 prepare_creds 窗口，而是采样 `__schedule` 内 x25=SP_EL0 与 x20=rq->curr，并交叉验证 x25==x20**；task_struct 可落在 `ffffffc..ffffffd...` 高端 physmap，不能用低位范围过滤。
  2. **每次 stage 用全新 futex 字组**；残留在 W.pi_waiters 的旧 waiter 不能跨 stage 复用。
  3. **waiter 栈由 W 线程自己 perf 采样 `sp & ~0x3fff` 多数票得到 g_stack_base**，fake lock 固定在 `g_stack_base+0x100`，zero 槽在 `+0x200/+0x208`。
  4. **waiter.task 填真实 `init_task`（canonical text+OFF_INIT_TASK）**，不是 current task；prio 填 111。
  5. **写原语命名 `run_stage(pc,right)`：`*(right)=pc`，附带 `*(pc+8)=right`；tree 字段为 `parent_color=pc(value)`, `rb_right=right(target)`, `rb_left=0`**；这与 PD2118C shape1（parent=X-8,right=V）形式不同，目标4.19.81应优先验证 alioth 形态。
  6. stamp 不用 ASHMEM，而是 `setsockopt(IPPROTO_IP,MCAST_BLOCK_SOURCE,...)` 的 `do_ip_setsockopt` 264字节栈拷贝；必须设 buf+8、buf+0x88 为 AF_INET。其绝对栈深度必须由本机 perf stackprobe 重标定。
  7. 成功 stage 后可在同一 boot 多阶段分配 cred/real_cred/SELinux，但每 stage 留下残余 waiter；alioth 警告同 boot 第3发易崩，需独立 fset 并 stage_cleanup。
- 本 PoC 已按 alioth 形态新增 `--ghost-root`：`ghost_build_payload` 改为 alioth shape0（w0=value,w1=target,w2=0），`w6=CANON(OFF_INIT_TASK)`，`w7=stack_base+0x100`，prio=111；目标首写尝试 `*(current+0x618)=CANON(init_cred)`，成功后用 getuid/geteuid 判据。实测 strict waiter 样本不足时 rc=5，uid/euid 仍2000。
- 已进一步实现 alioth 的 **W 线程自身 perf stack-block 泄漏** `perf_leak_own_stack()`（采 sp&~0x3fff 多数票），以及 `--alioth-root`：waiter 返回后自己跑 perf+getpid 循环，用多数栈块 sb 动态生成 payload（fake lock=sb+0x100, task=init_task, prio111），再 ashmem 重喷并触发 current+0x618=init_cred。首轮实测输出只到 anchor-task 与 root-result uid=2000，未观察到 `[own-stack]` 行或 `[prim]` sched 返回行，rc=5。需要给 self perf 失败分支增加 stderr/落盘诊断（perf_open errno、样本数、栈块票数），确认 waiter 自身事件是否因当前线程已持有 PI 链/调度状态失败，或 payload 构建阶段返回值阻断。
- 已修复 `root_test` 分支此前漏调 `trigger_shape0()` 的代码缺陷。修复后 alioth-root 实测自采样成功：
  - `[own-stack] samples_ok=1504 blocks=2 base=ffffff8026f98000 votes=1497`
  - 另一轮 `samples_ok=618 blocks=2 base=ffffff8010448000 votes=617`
  证明 W 线程自身 16 KiB 栈块可由 perf x31 多数票稳定得到。
- 进一步意识到首写目标是 main 线程自身 cred，而原实现由 main 自己执行 sched_setattr；Alioth/PD2118 经验表明替换正在执行写原语的线程的 cred 会令 syscall 卡死/复位。已为 `--alioth-root` 增加独立 consumer pthread：由它执行 sched_setattr，main 在用户态等待。实测仍有 own-stack 成功输出，但随后在写阶段整机复位，未返回 `root-result`，uid 未验证。
- 为排除“改 cred 导致 wedge”的干扰，新增 `--alioth-comm` 非凭据指针写 oracle：完全相同的 alioth shape（pc=init_cred 指针，right=main_task+0x7a0 comm，left=0；task=init_task；lock=stackbase+0x100；prio=111），只把 comm 8 字节改成指针原始字节。实测：
  `[own-stack] samples_ok=671 blocks=2 base=ffffff8030218000 votes=657`，随后仍在 sched_setattr 写阶段整机复位，没有返回 comm-result。说明复位与 cred 替换无关，发生在伪 waiter/树操作/假 lock/wake 路径本身；需要以串口/Oops 或更细的 perf 指令窗口采样失败前的最后内核 PC 来定位。

## alioth 五线程原版逐项核对（下一步完整移植）

已从 `work/refs2/alioth/.../exploit/gl12.c` 提取原版实现，与当前简化版差异如下：

- stamp 字段定义：`W_PC=0x00, W_RIGHT=0x08, W_LEFT=0x10, W_TASK=0x30, W_LOCK=0x38, W_PRIO=0x40, W_DLINE=0x48`；赋值 `W_PC=g_pc(value), W_RIGHT=g_right(target), W_LEFT=0, W_TASK=g_task(init_task), W_LOCK=g_lock(stackbase+0x100), W_PRIO=111, W_DLINE=0`。
- `stamp_waiter()` 用 `unsigned char buf[0x108]`，清零后只在 `buf+0x08`、`buf+0x88` 写 `AF_INET`，其余按 `STAMP_OFF(f)` 写，最后 `setsockopt(sock,IPPROTO_IP,MCAST_BLOCK_SOURCE,buf,0x108)`。
- 原版 W：先 `leak_own_stack()` majority sp-block；`lock_pi(Bf)` 永持、`lock_pi(M2)` 永持；等 g_w_queued 后 `FUTEX_WAIT_REQUEUE_PI|PRIVATE_FLAG` 等 `L2` requeue 到 `L`；返回后**不做任何 syscall**，等 g_stamp_go 直接 stamp，再设 g_w_stamped 并等待 cleanup 请求。
- H：`lock_pi(L)`，等 g_h_unlock 后 unlock L。
- T1：等 go，`lock_pi(L)`拿走，20ms 后设 blocked_m1 并 `lock_pi(M1)`阻塞在 T2 拥有的 M1。
- T2：等 go，先 `lock_pi(M1)`持有，20ms 后 `lock_pi_to(M2,T2_TIMEOUT_MS)` 定时阻塞；必须在 trigger 前从 W.pi_waiters 离开，否则 requeue=false 不 dequeue。
- H_B：等 g_hb_go 后调用普通 `lock_pi(Bf)`（Bf 永由 W 持有）作为 full-chainwalk consumer，触发 rb_erase。
- 主 run_stage 时序：创建 W→等 g_stack_base→设 fake_lock=base+0x100, zero_val=+0x200, zero_tgt=+0x208→创建 H/T1/T2/HB→等 H locked,W owns Bf,W owns M2→go T2 等 owns M1→120ms→go T1→150ms→H unlock→等 T1 owns L→150ms→等 T1 blocked M1→250ms→g_w_queued→250ms→CMP_REQUEUE_PI#1 必须 -EDEADLK→清零 L→50ms→CMP_REQUEUE_PI#2→等 W returned→等 T2 done→g_stamp_go 等 stamped→setpriority(HB,-10)→30ms→go HB→300ms→stage_cleanup。
- 原版有独立 `dangle_drop/stage_cleanup` 清理与每 stage 新 fset；当前 PD1950 简化版没有这些，不可把其复位归因于 alioth 布局。
- PD1950 静态目标符号已定位：`do_ip_setsockopt=0x12cc338`、`__schedule=0x14e8f18`、`do_futex=0x15fe48`、`rt_mutex_init_waiter=0x10a698`。
- PD1950 的 `selinux_state` kallsyms 类型为 `R`（offset0x1d32b68，位于 rodata/ro_after_init），alioth 的 r1 `*(selinux_state)=init_stack` 在本目标可能因只读保护 fault，不能优先拿它当 oracle；继续用 comm 指针写或 ctl_table bootid 读作为首写判据。
- 当前 `do_futex` 目标帧：wrapper sub0x70，do_futex stp -0x60+sub0x1a0，waiter=sp+0xe0，x29=wrapper_entry-0x80，故本机 waiter 相对 x29 为 -0x110（alioth 是 -0xc8）；`WAITER_DEPTH` 必须由本机 perf 实测 fp_depth 后加0x110，绝不能沿用 alioth 0x328。

## 原版 gl12 五线程移植与 PD1950 栈标定实测（关键进展）

- 反汇编 PD1950 `do_ip_setsockopt(0x12cc338)`：`sub sp,sp,#0x190`；`add x29,sp,#0x180`；在 `0x12cc5cc` 有 `mov w2,#0x108; add x0,sp,#0x20; ... bl __arch_copy_from_user`，随后在 `0x12cc5e8` 读 `[sp,#0x28]`（=buf+0x08）并比较2，在 `0x12cc5f4` 读 `[sp,#0xa8]`（=buf+0x88）比较2。即 PD1950 同样校验两个 family。
- 把 alioth `tools/probe/stackprobe.c` 重标定为 `exploit/stackprobe_nex.c`：do_futex window `0x15fe48..0x161680`，do_ip_setsockopt window `0x12cc338..0x12cd1b0`，HOT_OFF 改为 PD1950 分发器 `{0x61068,0x610b4,0x610a8,0x610e0,0x61110}`。实机输出：
  - `kaslr slide=0x2341c00000 text=0xffffffa349c80000 votes=23956 in-image=8643/8643`
  - do_futex window：`fp_depth=0x210 count=204`（另0x1a0为噪声），`sp_depth=0x400 count=203`；两者差0x1f0 与 stp-0x60后x29=sp+0x50再sub0x1a0 的帧关系一致。
  - do_ip_setsockopt：`samples=119 mean=0x3c0 min=max=0x3c0`，x29主峰 `0x240 count=100`；sp_depth恒0x3c0，fp差0x180符合 `add x29,sp,#0x180`。
- 由此确定本机：`WAITER_DEPTH = do_futex.fp_depth+0x110 = 0x210+0x110 = 0x320`（也等于sp_depth0x400-0xe0）；`STAMP_DEPTH = do_ip.sp_depth-0x20 = 0x3a0`；`STAMP_DEPTH-WAITER_DEPTH = 0x80`。已生成 `exploit/target_pd1950.h`，常量：INIT_TASK0x239e900、INIT_CRED0x23b6d30、PERF_PARANOID0x238e284、RND_VA_SPACE0x238e398、INIT_STACK0x2380000、SCHEDULE0x14e8f18、KALLSYMS_LOOKUP_NAME0x16f490、TASK_PRIO0xa4、TASK_CRED0x618、TASK_PI_WAITERS0x890、PI_LOCK0x884、PI_BLOCKED0x8a8。
- 已把原版 `gl12.c` 复制为 `exploit/gl12_nex.c` 并编译 `artifact/gl12_nex`，仅改动 target include、__schedule/热点偏移，并把 current 泄漏替换成已验证的 `leak_current_anchor()`（prepare_creds x23）。只读 `gl12_nex leak` 实测：
  `slide=0x2341c00000 text=0xffffffa349c80000 score=19295/3881; [anchor-task] samples=1418 inwin=56 candidates=1 best=ffffffdd36188f00 votes=56`。
- 新增诊断模式 `pdcred`（g_probe=32，走原版通用单 stage，写 `pc=init_cred, right=g_cur+TASK_CRED`，HB 触发后检查 uid/euid）。第一次 `spincred` 模式在旧 boot 完整跑到：
  `W stack ... base=0xffffff8020010000 votes=5657/5681`
  `fake_lock=0xffffff8020010100`
  `pc=...init_cred target=task+0x618`
  `stamp offsets pc=0x80 right=0x88 left=0x90 task=0xb0 lock=0xb8 prio=0xc0`
  `requeue#1=-35 <<< dangling waiter; requeue#2=1; W returned ret=0; T2 left M2 ret=-110; W stamped waiter setsockopt ret=-99; setpriority HB=0`
  即五线程原版时序在 PD1950 上全部走到 stamped/pre-trigger；setsockopt 返回 `-99(EADDRNOTAVAIL)`，但 copy_from_user 已在 family 校验之前执行，故 stamp 字节已落栈。
- 原因已定位：PD1950 delta=0x80，W_RIGHT 目标写在 buf+0x88，与第二个 family 字段重叠，导致 source family 变成 target 指针低16位（例如0x0618）而非 AF_INET，故函数在 copy 后校验失败返回-99。alioth delta=0x78 时 buf+0x88 不重叠。
- 随后在干净重启后运行原版五线程 `gl12_nex pdcred`，持久 marks 到 `leak-start→stage1-ready→stage2-requeue2→t2-gone→stamped→pre-trigger` 后设备复位，未出现 `post-go` 或 uid/euid=0。说明原版编排与 stamp 确实进入 HB 消费阶段，但在 HB `lock_pi(Bf)` 内 fault；现存首要疑点是 source family 被覆盖导致的 setsockopt 失败是否触发错误路径清理/栈保护，以及 0x80 delta 与 alioth 0x78 不同的字段落点是否与目标 `rt_mutex_waiter` 偏移有偏差。
- **已排除 MCAST_BLOCK_SOURCE family 冲突**：把 `gl12_nex.c` 的 `stamp_waiter()` 替换为 PD1950 本机已实测的 ASHMEM stamp——W 线程在 futex 返回后第一次 ioctl `/dev/ashmem` `ASHMEM_SET_NAME(0x41007701)`，用户 buffer 256字节，所有字段从 buf+0xb0 映射到 waiter+0（`w[0]=g_pc,w[1]=g_right,w[2]=0,w[6]=g_task,w[7]=g_lock,w[8]=111,w[9]=0`，前缀'A'，buf[255]=0）。这样不再依赖 setsockopt 的 family 校验，也没有 buf+0x88 重叠。重新编译并在干净重启后运行 `gl12_nex pdcred`，持久 marks 为：
  `leak-start → stage1-ready → stage2-requeue2 → t2-gone → ashmem-stamp-ok → stamped → pre-trigger`
  即 ASHMEM ioctl 明确成功（ret=0）并写入 waiter；但随后 HB 触发仍整机复位，无 `post-go`/uid/euid=0。该结果证明 family 冲突与 setsockopt 错误路径不是根因；故障位于 forged waiter 消费（tree/fake lock/task/prio 或目标 rt_mutex 编译路径）。
- **对上一条的更正**：ASHMEM_SET_NAME 使用 `strncpy_from_user`，遇首个 NUL 即停止。缓冲从 buf+0xb0 映射 waiter，w[0]=pc、w[1]=right 后，w[2]=rb_left=0 位于 buf+0xc0，是首个 NUL；因此只复制到 buf+0xc7，**W.task(+0x30)/W.lock(+0x38)/W.prio(+0x40)/deadline(+0x48) 完全没有被写入**。所以 ASHMEM 版的复位不能排除 stamp 不完整，ASHMEM_SET_NAME 不适合该稀疏含零 waiter 布局。已把 `stamp_waiter()` 恢复为原版 `setsockopt` 的 0x108 raw 拷贝：`do_ip_setsockopt` 在 family 校验前已无条件完成整个264字节 raw copy；校验失败路径 `0x12ccee8: mov w20,#-0x63; b ...` 不再修改栈缓冲。即原版 setsockopt 虽返回-99，但**264字节含全部零字段的伪造 waiter 已完整落栈**。
- **原版 raw-copy 五线程在一次 `erase` 探针中全程存活**：干净 boot，`gl12_nex erase`（g_probe13，pc=perf_paranoid-8, right=zero_tgt=stack_base+0x208）实测完整输出到：
  `W stack base=0xffffff80280c8000 votes=4412/4423 → fake_lock=...8100 → requeue#1=-35 → requeue#2=1 → W returned ret=0 → T2 ret=-110 → W stamped waiter setsockopt ret=-99 → setpriority HB=0 → post-trigger uid=2000 euid=2000 gid=2000 hb_ret=0 hb_done=0 → perf_event_paranoid=1 → rc=0`。
  这是首次原版五线程 raw setsockopt 完整跑完而不复位，证明 stamp 传输与基本编排可被 PD1950 接受；但 paranoid 仍为1、hb_ret=0/hb_done=0，说明该 probe13 的预期附带写未发生，HB 可能在触发窗口内未真正消费伪造 waiter（返回0或读取到默认done0竞态）。
- 因此此前 `pdcred` 的复位更可能发生在 HB 真正执行 `FUTEX_LOCK_PI(Bf)` 之后（或后续 main 检查新 cred 时），而非 setsockopt stamp 本身必然坏。下一步应延长 HB 等待、记录 hb_started/hb_done 完成时序，并以能在 HB 返回后由独立线程读回的目标（comm 指针/zero_tgt 附带写）验证实际 rb_erase 是否执行。
- 已将 post-trigger 观察窗从160ms延长到2000ms并增加 `hb_started` 字段；干净重启后再次 raw `erase` 实测仍完整存活：`post-trigger ... hb_started=1 hb_ret=0 hb_done=0 → perf_event_paranoid=1 → rc=0`。HB 已启动并持续阻塞在 `lock_pi(Bf)`，2秒后仍未返回，也未观察到 probe13 预期写。
- 进一步在干净 boot 后台运行 `gl12_nex spincred`（probe17：目标 `*(main_task+0x618)=init_cred`，main 写后只做纯用户自旋），经28秒从独立 adb 读取 `/proc/<pid>/task/*/status`：两个运行实例（pid10806/10925）的所有线程 `Uid/Gid` 仍全部2000，进程存活、HB `hb_done=0`，说明并未发生 cred 替换。`gl12.log` 显示 stage 到 stamped/pre-trigger，但无 post-trigger（probe17设计为永久自旋）。这提供了强证据：HB 只是按正常路径阻塞在 W 持有的 Bf 上，`rb_erase_cached` 的伪造 waiter 消费/写并未发生，而不是写成功后的 cred wedge。
- **对上一条 comm=0 的重要更正**：原版探针写的是 `syscall(__NR_prctl, 15 /*PR_GET_NAME*/, nm)`，但 Linux `PR_SET_NAME=15`、`PR_GET_NAME=16`；因此它实际执行的是把已清零的 nm 当名字设置的 PR_SET_NAME，当然读回全零，并非内核写原语造成。已改为 `prctl(16 /*PR_GET_NAME*/, nm)`，重新编译并在干净 boot 运行 `commptr`（pc=CANON(init_cred), right=anchor_main_task+0x7a0），输出 `[+] comm=gl12_nex hex=676c31325f6e6578`。故**尚未观察到任何非复位的写效应**；comm 完全未改。`realcred`/`commptr` 都存活返回 rc=3、uid/euid=2000，HB started=1 done=0，说明伪造 waiter 没有被消费成写，或写入目标/值仍不对但未触及 comm。原版两处疑点仍需继续定位：W->pi_blocked_on 是否保留，以及 hb_done=0 是正常阻塞还是未触发重排。
- 已再次逐指令核实 waiter 地址：do_futex prologue `0x15fe8c: add x28,sp,#0xe0`（sub sp,#0x1a0之后），之后多次 `0x160eb8/160ee4/1614f0/...: add x28,sp,#0xe0`；inline requeue 路径 `0x160b3c` 对 `[x28,#0xa0]/[x28,#0x98]` 初始化，说明 x28 持有 waiter，且 waiter=最终 sp+0xe0 正确。do_futex sp depth实测0x400，故 W depth=0x320，ASHMEM 的 -0x30 假说与 perf sp 实测均支持该值。当前仍无法解释 HB 不写；下一步最直接是让 main 在 W 返回后对 waiter tid 调 sched_setscheduler（走 rt_mutex_adjust_pi(W->pi_blocked_on)）作对照，以及用 perf 在 HB 的 FUTEX_LOCK_PI 路径采样 chain IP/寄存器。
- 已新增 `schedw`（probe34）对照：原版五线程建立/raw stamp 后，HB 不调用 `lock_pi(Bf)`，改为 `syscall(__NR_sched_setscheduler,g_tid_w,SCHED_BATCH,&sp)` 直接触发 `rt_mutex_adjust_pi(W)`。干净 boot 实测完整输出：raw stamp ret=-99 → post-trigger `uid=2000 euid=2000 gid=2000 hb_started=1 hb_ret=0 hb_done=0` → `comm=gl12_nex hex=676c31325f6e6578` → rc=3。因 mode34 若 syscall 返回会立刻设 g_hb_done=1，而实际 started=1/done=0，说明 HB 卡在我方 `sched_setscheduler(W)` syscall 内未返回（不是简单早退）；2秒内无 comm/uid 写落地，进程 main 随后退出 rc=3且设备存活。这支持“W 的悬空状态确实令 rt_mutex_adjust_pi 路径发生阻塞/循环”，但尚无目标写落地；下一步需在 schedw 时用 perf 采 chain IP 并给 HB syscall 更长观察，或在其中途终止进程会否 panic 来区分死循环与长期阻塞。
- **2026-12-22 20:32 实机突破：同一进程线程可以读 `/proc/self/task/<tid>/stack`**（daemon 不能跨任务读，但 gl12 自己可以）。给 ours `gl12_nex.c` 加 `dump_tid_stack()` 并在 `schedw`/`erase` trigger 500ms 后读取 HB/W stack、wchan。实测 schedw 的 HB `wchan=0`、stack仅 `__switch_to+0x108` 等占位，说明 HB 不是睡眠阻塞而是持续在 CPU 上运行内核态；W 已用户态自旋，stack无意义。
- **给 gl12_nex schedw 加 per-task perf：`perf_event_open(pid=HB tid, PERF_COUNT_SW_CPU_CLOCK, sample_period=30, PERF_SAMPLE_IP, exclude_user=1)`，在 HB syscall 陷入后500ms关闭并统计内核IP。** 实测：`samples=16027 distinct=4`，热点：
  - offset `0x14f0d38` (_raw_spin_unlock_irq+0x10) count=15680（98%）
  - offset `0x14f0c08` (_raw_spin_lock_irq+0x0) count=345
  - offset `0x14f0cf8` (_raw_spin_unlock_irqrestore+0x10) count=1
  - offset `0x12dc` count=1
  这证明 `sched_setscheduler(W)` 没返回不是睡眠/等普通互斥锁，而是 HB 在内核态高频循环获取/释放 IRQ-disabled raw spinlock，极可能困在调度器 `rt_mutex_adjust_prio_chain` 重试/重入路径的 rq/pi_lock 循环。无目标写发生（comm仍gl12_nex、uid2000）。下一步应扩展为 `PERF_SAMPLE_IP|PERF_SAMPLE_REGS_INTR` 采 x30(LR) 或调用链，将热点 lock/unlock 映射到具体调用函数，并检查为何循环。
- **2026-12-23 在用户确认 root helper `/mnt/nx/helper` 可用后继续；root helper 实测 euid/uid0 gid2000 u:r:shell:s0，但外部分叉命令仍是受限 DAC/caps，kallsyms/sysctl/dmesg EACCES，且重启后 /mnt/nx/helper 消失。** 因而它本身不提供内核观测，主要仍靠 gl12 自身的 perf/stack。
- **HB IP+x30(LR) 精确解析了循环点**：增加 `PERF_SAMPLE_REGS_INTR` 只采 x30，热点 IP仍 `_raw_spin_unlock_irq+0x10`、`_raw_spin_lock_irq`，对应 LR：
  - `0x10a088 = rt_mutex_adjust_prio_chain+0x238` count约5300
  - `0x10a094 = rt_mutex_adjust_prio_chain+0x244` count约150
  - 少量 `__schedule+0xb48` 等噪声。
  目标反汇编：`0x10a084 bl _raw_spin_unlock_irq; 0x10a088 mov x0,x26; 0x10a08c yield; 0x10a090 bl _raw_spin_lock_irq; 0x10a094 ldr x25,[x19,#0x8a8]; 0x10a098 cbnz x25,0x10a028`。即 chain 反复围绕 W->pi_blocked_on 重试。进一步采 x21/x25/x30 直接证据：`x25=W`（如 ffffff8024e2bce0，恰为 stack_base+0x3ce0），但旧构建 x21仍为原始 rtmutex（如 ffffffa25f4c8b58），不是我们的 fake_lock。
- **定位并修复 stamp 后隐蔽 syscall**：恢复 stamp_waiter 时曾加了 `mark("raw-stamp-done")`，W 在 setsockopt 后又写日志导致刚伪造的 waiter 栈被覆盖，这解释了为何此前 x21仍原始锁。删除任何 post-stamp syscall 后重打包并校验 adb SHA256，再干净重启运行 schedw：新 marks 到 `stamped→pre-trigger` 后立即复位/行为改变，证明 stamp 这次真正保留并被消费。
- **修正 fake lock 地址**：`stack_base+0x100` 低栈不保证全零（qspin_trylock 一直失败重试）；`W+0x18` owner=init_task 或 owner=g_cur 两种 owner非零布局均立即复位；最终选择本次 raw stamp 明确 memset 为零且不与 waiter字段重叠的栈区 `buf+0x20 = stack_base+0x3c80 = W-0x60`，owner=0，W.task=real init_task。实测 schedw 返回 rc=3且设备存活，HB寄存器显示：
  `x21=fake_lock=ffffff802889bc80`（完全等于 stack_base+0x3c80），`x25=W=ffffff802889bce0`，说明 stamp 与 fake lock 地址终于都正确落地；HB 仍主要采样在 chain+0x238/0x244，但不再持有原始 lock。该轮 comm未改，下一步需继续看 chain 在成功 trylock 后走的分支/是否卡在等待 owner0 的 requeue。
- **原始 HB `lock_pi(Bf)` consumer（pdcred）在同一修正构建上运行后设备迅速复位**，尚未恢复时无输出；这不同于 schedw 的存活循环，提示 HB 真正消费到写/后续路径（可能是成功 cred 写后 wedge，也可能是 malformed tree fault）。需恢复后读 gl12 marks/日志，并用 comm指针或 init_cred safe target区分。

## FINAL RESULT — 2026-12-23：GhostLock 在 PD1950 实机取得一致的内核域 root

- 修复 stamp 后 W 再进入内核的 `mark("raw-stamp-done")` 覆盖问题；stamp 后只允许用户态 atomic store/spin。
- 修复 fake lock：改用 raw-copy 缓冲中明确清零且不与 waiter 重叠的 `W-0x60 = stack_base+0x3c80` 作为 owner=0 rt_mutex。HB perf 寄存器确认 `x25=W=stack_base+0x3ce0`、`x21=fake_lock=stack_base+0x3c80`。
- 实测写原语：
  1. 零写 oracle `zerocomm`（`parent_color=main->comm-8, rb_right=0, rb_left=0`）：rc=3、设备存活，PR_GET_NAME=16 读回 comm `hex=0000000000000000`，证明 `*(target)=0` 在 PD1950 落地。
  2. 非零写 `writetest`（alioth orientation `parent_color=V, rb_right=X, rb_left=0`）：目标 main->comm 从 `gl12_nex` 变成 `hex=603ce12780ffffff` = 小端 `0xffffff8027e13c60`，正是指定的 `g_pc=V`。证明 `*(target)=value` 与附带写 `*(value+8)=target` 在 PD1950 落地。
  3. `initptr` 用 V=&init_cred 写 comm，comm 变成 init_cred 指针字节 `hex=306da3fea6ffffff` 且进程存活，证明 init_cred 的附带写目标可写，可用于 cred 重定向。
- `spinreal` 单写 `*(main->real_cred)=&init_cred` 后，外部 `/proc/<pid>/status` 已见 `Uid:0 0 ... 0`、`CapEff:0000003fffffffff`、`CapBnd:...3fffffffff`、`attr/current=u:r:kernel:s0`。
- 最终 `fullroot`（mode45）在同一进程内用两个独立 run_stage/futex 字组：
  1. `run_stage(&init_cred, main_task+TASK_REAL_CRED=0x7d0)`；
  2. 重试至多3次 `run_stage(&init_cred, main_task+TASK_CRED=0x618)`，每次用 `geteuid()==0` 判断（stage 可能完成但写未生效）。
  成功后 main 调用 getuid/geteuid 并 `prctl(PR_SET_NAME,"R%ld_%ld")`，然后 pause 保持进程。
- **实机最终证据（PID11037）**：
  - `/proc/11037/comm = R0_0`：main 内核内 `getuid()==0 && geteuid()==0`；
  - `/proc/11037/status`：`Name:R0_0`, `Uid: 0 0 4294967279 0`（saved字段的异常值来自附带写对 init_cred+8/gid/suid 的已知破坏，real/effective/fs uid 均为0），`CapPrm/CapEff/CapBnd=0000003fffffffff`；
  - `/proc/11037/attr/current = u:r:kernel:s0`；
  - `ps -T -p 11037`：main 用户态已显示 `USER root`，进程存活在最终 pause，另保留 W/T1/T2 残留线程。
- 这证明 CVE-2026-43499/GhostLock 的 PD1950 适配链已真实完成：perf slide + prepare_creds x23 current + W 自采样栈基址 + 原版五线程/raw setsockopt stamp + owner-zero 栈内 fake lock + HB lock_pi consumer + 8字节内核写 → real_cred/cred 双指针指向 init_cred → uid/euid0 且全 capabilities 内核域 root。
- 约束：需 `security.perf_harden=0`；每 stage 消耗悬空 waiter，当前一次 boot 成功需要多次 reboot 重试；主进程成功后 stdout/mark 因进入 kernel 域被 SELinux 拒绝，故用 comm `R0_0` 和外部 `/proc` 验证；saved uid/gid 与 init_cred 的 gid/suid 被附带写污染，但 real/effective/fs uid 0、全 caps 有效；进程留在 pause 维持危险 socket/线程；未在当前成功进程上加载 KernelSU 模块（`CONFIG_MODULE_SIG_FORCE=y`，且 kernel 域禁止写 /data/local/tmp），故本轮交付的是可实测的临时内核域 root，而非可授权 App 的持久 su。

由此，下一步最小可行方向变为：先找到一个 **无需 perf** 的当前 task_struct 指针泄漏，或采用 `waiter+0x18` 假锁路径并从原始 waiter 保留/恢复真实 `waiter->task`；随后才能在 owner=0 或 owner=nonnull 两条已由同代 vivo 4.19 实证的链之间做可判定的选择。

补充证据：PD1981 同代实现还给出了两个关键偏移事实：`rb_erase_cached()` 写原语最可靠的形态是 `parent_color = X-8`、`rb_right = V`、`rb_left = 0`，结果为 `*(X)=V` 且附带 `*(V)=X-8`；零值写应置 `V=0` 走无附带写的 Case 1。读取时取 `X = ctl_table.boot_id.data`、`V=q-8`，boot_id 的 16 个原始字节为 `[X-8 sidecar | *(q)]`。本 PoC 已按此新增 `force_shape1` oracle，但在当前直接 alias/假对象配置下完整 ashmem 链仍复位。
