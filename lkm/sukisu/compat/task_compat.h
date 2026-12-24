/* SPDX-License-Identifier: GPL-2.0 */
/*
 * PD1950 (vivo NEX 3S, 4.19.81-perf+) task_struct ABI overrides.
 *
 * The vendor kernel rearranged/removed fields inside task_struct; the offsets
 * below were recovered from the PD1950 Image.raw by disassembling target
 * functions (prepare_creds, __task_pid_nr_ns, get_task_mm, __lock_task_sighand,
 * exit_files, exit_fs, __secure_computing, sched_show_task, copy_process,
 * do_notify_parent). They are NOT the OnePlus/vivo-X60/upstream layouts.
 */
#ifndef KSU_TASK_COMPAT_H
#define KSU_TASK_COMPAT_H

#define KSU_TASK_STACK_OFF          0x58
#define KSU_TASK_USAGE_OFF          0x60
#define KSU_TASK_FLAGS_OFF          0x64
#define KSU_TASK_MM_OFF             0x538
#define KSU_TASK_PID_OFF            0x5e8
#define KSU_TASK_TGID_OFF           0x5ec
#define KSU_TASK_REAL_PARENT_OFF    0x5f8
#define KSU_TASK_CRED_OFF           0x618
#define KSU_TASK_GROUP_LEADER_OFF   0x638
#define KSU_TASK_THREAD_PID_OFF     0x668
#define KSU_TASK_COMM_OFF           0x7a0
#define KSU_TASK_REAL_CRED_OFF      0x7d0
#define KSU_TASK_FS_OFF             0x7e0
#define KSU_TASK_FILES_OFF          0x7e8
#define KSU_TASK_NSPROXY_OFF        0x7f0
#define KSU_TASK_SIGNAL_OFF         0x7f8
#define KSU_TASK_SIGHAND_OFF        0x800
#define KSU_TASK_SECCOMP_OFF        0x868
#define KSU_SIGHAND_SIGLOCK_OFF     0x808
#define KSU_SIGNAL_PIDS_OFF         0x160
#define KSU_CRED_SECURITY_OFF       0x78

static inline const struct cred *ksu_task_cred(const struct task_struct *t)
{
	return *(const struct cred * const *)((const char *)t + KSU_TASK_CRED_OFF);
}
static inline const struct cred *ksu_task_real_cred(const struct task_struct *t)
{
	return *(const struct cred * const *)((const char *)t + KSU_TASK_REAL_CRED_OFF);
}
static inline pid_t ksu_task_pid(const struct task_struct *t)
{
	return *(const pid_t *)((const char *)t + KSU_TASK_PID_OFF);
}
static inline pid_t ksu_task_tgid(const struct task_struct *t)
{
	return *(const pid_t *)((const char *)t + KSU_TASK_TGID_OFF);
}
static inline struct task_struct *ksu_task_real_parent(const struct task_struct *t)
{
	return *(struct task_struct * const *)((const char *)t + KSU_TASK_REAL_PARENT_OFF);
}
static inline struct task_struct *ksu_task_group_leader(const struct task_struct *t)
{
	return *(struct task_struct * const *)((const char *)t + KSU_TASK_GROUP_LEADER_OFF);
}
static inline unsigned int ksu_task_flags(const struct task_struct *t)
{
	return *(const unsigned int *)((const char *)t + KSU_TASK_FLAGS_OFF);
}
static inline void *ksu_task_stack(const struct task_struct *t)
{
	return *(void * const *)((const char *)t + KSU_TASK_STACK_OFF);
}
static inline char *ksu_task_comm(struct task_struct *t)
{
	return (char *)t + KSU_TASK_COMM_OFF;
}
static inline struct mm_struct *ksu_task_mm(const struct task_struct *t)
{
	return *(struct mm_struct * const *)((const char *)t + KSU_TASK_MM_OFF);
}
static inline struct fs_struct *ksu_task_fs(const struct task_struct *t)
{
	return *(struct fs_struct * const *)((const char *)t + KSU_TASK_FS_OFF);
}
static inline struct files_struct *ksu_task_files(const struct task_struct *t)
{
	return *(struct files_struct * const *)((const char *)t + KSU_TASK_FILES_OFF);
}
static inline struct sighand_struct *ksu_task_sighand(const struct task_struct *t)
{
	return *(struct sighand_struct * const *)((const char *)t + KSU_TASK_SIGHAND_OFF);
}
static inline struct signal_struct *ksu_task_signal(const struct task_struct *t)
{
	return *(struct signal_struct * const *)((const char *)t + KSU_TASK_SIGNAL_OFF);
}
static inline struct nsproxy *ksu_task_nsproxy(const struct task_struct *t)
{
	return *(struct nsproxy * const *)((const char *)t + KSU_TASK_NSPROXY_OFF);
}
static inline struct seccomp *ksu_task_seccomp(const struct task_struct *t)
{
	return (struct seccomp *)((char *)t + KSU_TASK_SECCOMP_OFF);
}
static inline spinlock_t *ksu_task_siglock(const struct task_struct *t)
{
	return (spinlock_t *)((char *)ksu_task_sighand(t) + KSU_SIGHAND_SIGLOCK_OFF);
}
static inline struct pid *ksu_task_signal_pid(const struct task_struct *t, int type)
{
	struct signal_struct *sig = ksu_task_signal(t);
	return ((struct pid **)((char *)sig + KSU_SIGNAL_PIDS_OFF))[type];
}

#undef current_cred
#define current_cred()		ksu_task_cred(current)
#undef current_real_cred
#define current_real_cred()	ksu_task_real_cred(current)
#undef __task_cred
#define __task_cred(task)	ksu_task_real_cred(task)
#undef task_uid
#define task_uid(task)		(ksu_task_real_cred(task)->uid)
#undef task_euid
#define task_euid(task)		(ksu_task_real_cred(task)->euid)
#undef task_pid_nr
#define task_pid_nr(tsk)	ksu_task_pid(tsk)
#undef task_tgid_nr
#define task_tgid_nr(tsk)	ksu_task_tgid(tsk)
#undef task_ppid_nr
#define task_ppid_nr(tsk)	(ksu_task_real_parent(tsk) ? ksu_task_pid(ksu_task_real_parent(tsk)) : 0)
#undef task_pgrp
#define task_pgrp(task)		ksu_task_signal_pid((task), PIDTYPE_PGID)
#undef task_session
#define task_session(task)	ksu_task_signal_pid((task), PIDTYPE_SID)

#endif /* KSU_TASK_COMPAT_H */
