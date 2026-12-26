#include "linux/printk.h"
#include <linux/spinlock.h>
#include <linux/kprobes.h>
#include <linux/tracepoint.h>
#include <asm/syscall.h>
#include <linux/ptrace.h>
#include <linux/slab.h>
#include <trace/events/syscalls.h>

#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/compat.h>

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "hook/syscall_hook_manager.h"
#include "hook/tp_marker.h"
#include "feature/sucompat.h"
#include "hook/setuid_hook.h"
#include "hook/syscall_hook.h"
#include "hook/syscall_event_bridge.h"
#include "supercall/supercall.h"
#include "util.h"
#include "policy/app_profile.h"
#include "policy/allowlist.h"
#include <linux/task_work.h>
#include <linux/delay.h>
extern void ksu_mark_progress(int n);
#if defined(__riscv)
#include "hook/riscv64/syscall_regs.h"
#endif

#ifdef CONFIG_KRETPROBES

static struct kretprobe *init_kretprobe(const char *name, kretprobe_handler_t handler)
{
    struct kretprobe *rp = kzalloc(sizeof(struct kretprobe), GFP_KERNEL);
    if (!rp)
        return NULL;
    rp->kp.symbol_name = name;
    rp->handler = handler;
    rp->data_size = 0;
    rp->maxactive = 0;

    int ret = register_kretprobe(rp);
    pr_info("hook_manager: register_%s kretprobe: %d\n", name, ret);
    if (ret) {
        kfree(rp);
        return NULL;
    }

    return rp;
}

static void destroy_kretprobe(struct kretprobe **rp_ptr)
{
    struct kretprobe *rp = *rp_ptr;
    if (!rp)
        return;
    unregister_kretprobe(rp);
    synchronize_rcu();
    kfree(rp);
    *rp_ptr = NULL;
}

static int syscall_regfunc_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long flags;
    ksu_tp_marker_lock(&flags);
    if (ksu_tp_marker_reg_count() < 1) {
        // while install our tracepoint, mark our processes
        ksu_mark_running_process_locked();
    } else if (ksu_tp_marker_reg_count() == 1) {
        // while other tracepoint first added, mark all processes
        ksu_mark_all_process();
    }
    ksu_tp_marker_inc_reg_count();
    ksu_tp_marker_unlock(&flags);
    return 0;
}

static int syscall_unregfunc_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long flags;
    ksu_tp_marker_lock(&flags);
    ksu_tp_marker_dec_reg_count();
    if (ksu_tp_marker_reg_count() <= 0) {
        // while no tracepoint left, unmark all processes
        ksu_unmark_all_process();
    } else if (ksu_tp_marker_reg_count() == 1) {
        // while just our tracepoint left, unmark disallowed processes
        ksu_mark_running_process_locked();
    }
    ksu_tp_marker_unlock(&flags);
    return 0;
}

static struct kretprobe *syscall_regfunc_rp = NULL;
static struct kretprobe *syscall_unregfunc_rp = NULL;
#endif

#ifdef CONFIG_HAVE_SYSCALL_TRACEPOINTS
struct ksu_direct_install_tw {
    struct callback_head cb;
    int __user *outp;
};

static void ksu_direct_install_tw_func(struct callback_head *cb)
{
    struct ksu_direct_install_tw *tw = container_of(cb, struct ksu_direct_install_tw, cb);
    int fd = ksu_install_fd();
    if (fd >= 0 && copy_to_user(tw->outp, &fd, sizeof(fd)))
        ksu_close_fd(fd);
    kfree(tw);
}

static void ksu_try_direct_install_fd(struct pt_regs *regs, long id)
{
    struct ksu_direct_install_tw *tw;
    if (id != __NR_reboot)
        return;
    if ((u32)PT_REGS_SYSCALL_PARM1(regs) != 0xDEADBEEFu ||
        (u32)PT_REGS_PARM2(regs) != 0xCAFEBABEu)
        return;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw)
        return;
    tw->outp = (int __user *)PT_REGS_SYSCALL_PARM4(regs);
    tw->cb.func = ksu_direct_install_tw_func;
    if (task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
}

static void ksu_try_direct_elevate_su(struct pt_regs *regs, long id)
{
    const char __user *const __user *argv;
    const char __user *a0 = NULL;
    const char __user *filename;
    static const char ksu_path[] = "/data/adb/ksud";
    char name[32];
    char fpath[32];
    size_t nlen;
    int by_arg0;

    if (id != __NR_execve)
        return;
    /* Only authorized UIDs may use the direct-elevate fallback. */
    if (!ksu_is_allow_uid_for_current(current_uid().val))
        return;
    argv = (const char __user *const __user *)PT_REGS_PARM2(regs);
    if (!argv)
        return;
    if (copy_from_user(&a0, argv, sizeof(a0)))
        return;
    memset(name, 0, sizeof(name));
    if (strncpy_from_user(name, a0, sizeof(name) - 1) <= 0)
        return;
    nlen = strlen(name);
    by_arg0 = strcmp(name, "su") == 0 ||
              (nlen >= 3 && strcmp(name + nlen - 3, "/su") == 0);

    /*
     * PD1950: sys_call_table dispatch is unavailable, so the normal
     * sucompat execve hook never runs.  "/system/bin/su" does not exist on
     * this system.  Redirect it to the installed ksud dispatcher before the
     * pathname lookup; the same tracepoint elevates the caller to the KSU
     * root profile so ksud and the launched shell stay in u:r:ksu:s0.
     * The replacement string has the same length as "/system/bin/su".
     */
    filename = (const char __user *)PT_REGS_SYSCALL_PARM1(regs);
    memset(fpath, 0, sizeof(fpath));
    if (filename && strncpy_from_user(fpath, filename, sizeof(fpath) - 1) <= 0)
        fpath[0] = 0;
    if (!by_arg0 && strcmp(fpath, "/system/bin/su") != 0)
        return;
    if (current_euid().val != 0)
        escape_with_root_profile();
    if (strcmp(fpath, "/system/bin/su") == 0 && current_euid().val == 0) {
        char __user *scratch = (char __user *)((PT_REGS_SP(regs) - 0x100UL) & ~0xfUL);
        if (copy_to_user(scratch, ksu_path, sizeof(ksu_path)))
            pr_warn("sucompat tracepoint: failed to rewrite su path\n");
        else
            PT_REGS_SYSCALL_PARM1(regs) = (unsigned long)scratch;
    }
}

// sys_enter handler: redirect hooked syscalls to the dispatcher
static void ksu_sys_enter_handler(void *data, struct pt_regs *regs, long id)
{
#if defined(__x86_64__)
    if (unlikely(in_compat_syscall()))
#elif defined(__aarch64__) || defined(__riscv)
    if (unlikely(is_compat_task()))
#endif
        return;

    ksu_try_direct_install_fd(regs, id);
    ksu_try_direct_elevate_su(regs, id);

    if (ksu_dispatcher_nr < 0)
        return;

    if (ksu_has_syscall_hook(id)) {
        struct pt_regs *current_regs = task_pt_regs(current);

#if defined(__x86_64__)
        // Stash the original syscall number in ax.
        // We use ax because it currently just holds -ENOSYS and is safe to overwrite.
        current_regs->ax = id;
        current_regs->orig_ax = ksu_dispatcher_nr;
#elif defined(__aarch64__)
        PT_REGS_ORIG_SYSCALL(current_regs) = id;
        current_regs->syscallno = ksu_dispatcher_nr;
#elif defined(__riscv)
        /* orig_a0 retains argument zero; a0 is the -ENOSYS return slot. */
        ksu_riscv_redirect_syscall(current_regs, id, ksu_dispatcher_nr);
#endif
    }
}
#endif

void __init ksu_syscall_hook_manager_init(void)
{
    int ret;
    pr_info("hook_manager: ksu_hook_manager_init called\n");
    ksu_mark_progress(701); msleep(500);

#ifdef CONFIG_KRETPROBES
    syscall_regfunc_rp = init_kretprobe("syscall_regfunc", syscall_regfunc_handler);
    syscall_unregfunc_rp = init_kretprobe("syscall_unregfunc", syscall_unregfunc_handler);
#endif

    // Register syscall hooks via dispatcher
    ksu_register_syscall_hook(__NR_setresuid, ksu_hook_setresuid);
    ksu_register_syscall_hook(__NR_execve, ksu_hook_execve);
    ksu_register_syscall_hook(__NR_execveat, ksu_hook_execveat);
    ksu_register_syscall_hook(__NR_newfstatat, ksu_hook_newfstatat);
    ksu_register_syscall_hook(__NR_faccessat, ksu_hook_faccessat);
#ifndef CONFIG_KPROBES
    /* the reboot magic is normally a kprobe in supercall/supercall.c, which is a
     * stub without CONFIG_KPROBES - carry it through the dispatcher instead */
    ksu_register_syscall_hook(__NR_reboot, ksu_hook_reboot);
#endif
    ksu_mark_progress(702); msleep(500);

#ifdef CONFIG_HAVE_SYSCALL_TRACEPOINTS
    /* 4.19: __tracepoint_sys_enter is not exported, resolve it by name */
    ksu_mark_progress(703); msleep(500);
    ret = ksu_register_sys_enter_tracepoint(ksu_sys_enter_handler, NULL, INT_MIN);
    ksu_mark_progress(704); msleep(500);
#ifndef CONFIG_KRETPROBES
    ksu_mark_running_process_locked();
    ksu_mark_progress(705); msleep(500);
#endif
    if (ret) {
        pr_err("hook_manager: failed to register sys_enter tracepoint: %d\n", ret);
    } else {
        pr_info("hook_manager: sys_enter tracepoint registered\n");
    }
#endif

    ksu_mark_progress(706); msleep(500);
    ksu_setuid_hook_init();
    ksu_mark_progress(707); msleep(500);
    ksu_sucompat_init();
    ksu_mark_progress(708); msleep(500);
}

void __exit ksu_syscall_hook_manager_exit(void)
{
    pr_info("hook_manager: ksu_hook_manager_exit called\n");
#ifdef CONFIG_HAVE_SYSCALL_TRACEPOINTS
    ksu_unregister_sys_enter_tracepoint(ksu_sys_enter_handler, NULL);
    ksu_tracepoint_synchronize_unregister();
    pr_info("hook_manager: sys_enter tracepoint unregistered\n");
#endif

#ifdef CONFIG_KRETPROBES
    destroy_kretprobe(&syscall_regfunc_rp);
    destroy_kretprobe(&syscall_unregfunc_rp);
#endif

    ksu_unregister_syscall_hook(__NR_setresuid);
    ksu_unregister_syscall_hook(__NR_execve);
    ksu_unregister_syscall_hook(__NR_execveat);
    ksu_unregister_syscall_hook(__NR_newfstatat);
    ksu_unregister_syscall_hook(__NR_faccessat);
#ifndef CONFIG_KPROBES
    ksu_unregister_syscall_hook(__NR_reboot);
#endif

    ksu_syscall_hook_exit();

    ksu_sucompat_exit();
    ksu_setuid_hook_exit();
}
