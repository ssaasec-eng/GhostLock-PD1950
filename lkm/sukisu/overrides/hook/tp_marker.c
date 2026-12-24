#include "hook/tp_marker.h"
#include <linux/moduleparam.h>

#include "linux/cred.h"
#include <linux/spinlock.h>
#include <linux/version.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>

#include "policy/allowlist.h"
#include "selinux/selinux.h"

// Tracepoint registration count management
// == 1: just us
// >  1: someone else is also using syscall tracepoint e.g. ftrace
static int tracepoint_reg_count = 0;
static DEFINE_SPINLOCK(tracepoint_reg_lock);
static int ksu_mark_pids[16];
static int ksu_mark_pid_count;
module_param_array(ksu_mark_pids, int, &ksu_mark_pid_count, 0);

int ksu_tp_marker_reg_count(void)
{
    return tracepoint_reg_count;
}

void ksu_tp_marker_lock(unsigned long *flags)
{
    spin_lock_irqsave(&tracepoint_reg_lock, *flags);
}

void ksu_tp_marker_unlock(unsigned long *flags)
{
    spin_unlock_irqrestore(&tracepoint_reg_lock, *flags);
}

void ksu_tp_marker_inc_reg_count(void)
{
    tracepoint_reg_count++;
}

void ksu_tp_marker_dec_reg_count(void)
{
    tracepoint_reg_count--;
}

void ksu_clear_task_tracepoint_flag_if_needed(struct task_struct *t)
{
    unsigned long flags;
    spin_lock_irqsave(&tracepoint_reg_lock, flags);
    if (tracepoint_reg_count <= 1) {
        ksu_clear_task_tracepoint_flag(t);
    }
    spin_unlock_irqrestore(&tracepoint_reg_lock, flags);
}

// Process marking management
/*
 * PD1950 moved task_struct's list links, so the generic
 * for_each_process_thread macro follows wrong offsets and faults. Walk the
 * pid namespace instead; TIDs are dense enough that scanning the pid space
 * is cheap and every live thread is found through find_task_by_vpid().
 */
static void handle_process_mark(bool mark)
{
    int nr;
    rcu_read_lock();
    for (nr = 1; nr < 65536; nr++) {
        struct task_struct *t = find_task_by_vpid(nr);
        if (!t)
            continue;
        if (mark)
            ksu_set_task_tracepoint_flag(t);
        else
            ksu_clear_task_tracepoint_flag(t);
    }
    rcu_read_unlock();
}

void ksu_mark_all_process(void)
{
    handle_process_mark(true);
}

void ksu_unmark_all_process(void)
{
    handle_process_mark(false);
}

void ksu_mark_running_process_locked(void)
{
    int i;
    /* Mark the loader and the userspace entry points supplied by handoff
     * (adbd, zygotes and current shells). Their future children inherit it. */
    ksu_set_task_tracepoint_flag(current);
    for (i = 0; i < ksu_mark_pid_count && i < (int)ARRAY_SIZE(ksu_mark_pids); i++) {
        struct task_struct *t;
        rcu_read_lock();
        t = find_task_by_vpid(ksu_mark_pids[i]);
        if (t)
            ksu_set_task_tracepoint_flag(t);
        rcu_read_unlock();
    }
}

void ksu_mark_running_process(void)
{
    unsigned long flags;
    spin_lock_irqsave(&tracepoint_reg_lock, flags);
    if (tracepoint_reg_count <= 1) {
        ksu_mark_running_process_locked();
    }
    spin_unlock_irqrestore(&tracepoint_reg_lock, flags);
}

// Get task mark status
// Returns: 1 if marked, 0 if not marked, -ESRCH if task not found
int ksu_get_task_mark(pid_t pid)
{
    struct task_struct *task;
    int marked = -ESRCH;

    rcu_read_lock();
    task = find_task_by_vpid(pid);
    if (task) {
        get_task_struct(task);
        rcu_read_unlock();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
        marked = test_task_syscall_work(task, SYSCALL_TRACEPOINT) ? 1 : 0;
#else
        marked = test_tsk_thread_flag(task, TIF_SYSCALL_TRACEPOINT) ? 1 : 0;
#endif
        put_task_struct(task);
    } else {
        rcu_read_unlock();
    }

    return marked;
}

// Set task mark status
// Returns: 0 on success, -ESRCH if task not found
int ksu_set_task_mark(pid_t pid, bool mark)
{
    struct task_struct *task;
    int ret = -ESRCH;

    rcu_read_lock();
    task = find_task_by_vpid(pid);
    if (task) {
        get_task_struct(task);
        rcu_read_unlock();
        if (mark) {
            ksu_set_task_tracepoint_flag(task);
        } else {
            ksu_clear_task_tracepoint_flag(task);
        }
        put_task_struct(task);
        ret = 0;
    } else {
        rcu_read_unlock();
    }

    return ret;
}
