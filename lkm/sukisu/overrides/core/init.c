#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/workqueue.h>
#include <linux/moduleparam.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/delay.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_observer.h"
#include "manager/throne_tracker.h"
#include "hook/syscall_hook_manager.h"
#include "hook/lsm_hook.h"
#include "runtime/ksud.h"
#include "runtime/ksud_boot.h"
#include "feature/sulog.h"
#include "supercall/supercall.h"
#include "ksu.h"
#include "infra/file_wrapper.h"
#include "selinux/selinux.h"
#include "hook/syscall_hook.h"
#include "feature/adb_root.h"
#include "feature/selinux_hide.h"
#include "feature/avc_spoof.h"
#include "feature/uts_spoof.h"
#include "feature/shell_su_adb_only.h"
#include "feature/module_blacklist.h"
#include "infra/symbol_resolver.h"
#include "preinit/preinit.h"
#include "extension/extension.h"

int ksu_progress = 1;
module_param(ksu_progress, int, 0444);
int stop_at = -1;
module_param(stop_at, int, 0444);
unsigned long ksu_trace_addr;
module_param(ksu_trace_addr, ulong, 0);
void ksu_mark_progress(int n)
{
    WRITE_ONCE(ksu_progress, n);
    if (ksu_trace_addr)
        WRITE_ONCE(*(volatile int *)(unsigned long)ksu_trace_addr, n);
}
#define KSTEP(n) do { ksu_mark_progress((n)); msleep(1200); if (stop_at == (n)) return 0; } while (0)
static int ksu_prog_show(struct seq_file *m, void *v) { seq_printf(m, "%d\n", READ_ONCE(ksu_progress)); return 0; }
static int ksu_prog_open(struct inode *inode, struct file *file) { return single_open(file, ksu_prog_show, NULL); }
static const struct file_operations ksu_prog_fops = { .owner = THIS_MODULE, .open = ksu_prog_open, .read = seq_read, .llseek = seq_lseek, .release = single_release };

#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
#include <asm/cpufeature.h>
#include <linux/version.h>
#ifndef X86_FEATURE_INDIRECT_SAFE
#error "FATAL: Your kernel is missing the indirect syscall bypass patches!"
#endif
#endif

// workaround for A12-5.10 kernel
// Some third-party kernel (e.g. linegaeOS) uses wrong toolchain, which supports
// CC_HAVE_STACKPROTECTOR_SYSREG while gki's toolchain doesn't.
// Therefore, ksu lkm, which uses gki toolchain, requires this __stack_chk_guard,
// while those third-party kernel can't provide.
// Thus, we manually provide it instead of using kernel's
#if defined(CONFIG_STACKPROTECTOR) &&                                                                                  \
    (defined(CONFIG_ARM64) && defined(MODULE) && !defined(CONFIG_STACKPROTECTOR_PER_TASK))
#include <linux/stackprotector.h>
#include <linux/random.h>
unsigned long __stack_chk_guard __ro_after_init __attribute__((visibility("hidden")));

__attribute__((no_stack_protector)) void __init ksu_setup_stack_chk_guard()
{
    unsigned long canary;

    /* Try to get a semi random initial value. */
    get_random_bytes(&canary, sizeof(canary));
    canary ^= LINUX_VERSION_CODE;
    canary &= CANARY_MASK;
    __stack_chk_guard = canary;
}

__attribute__((naked)) int __init kernelsu_init_early(void)
{
    asm("mov x19, x30;\n"
        "bl ksu_setup_stack_chk_guard;\n"
        "mov x30, x19;\n"
        "b kernelsu_init;\n");
}
#define NEED_OWN_STACKPROTECTOR 1
#else
#define NEED_OWN_STACKPROTECTOR 0
#endif

struct cred *ksu_cred;
bool ksu_late_loaded;

#ifdef CONFIG_KSU_DEBUG
bool allow_shell = true;
#else
bool allow_shell = false;
#endif
module_param(allow_shell, bool, 0);

bool ksu_no_custom_rc = false;
module_param_named(norc, ksu_no_custom_rc, bool, 0);

#ifdef MODULE
bool ksu_bundled = false;
module_param_named(bundled, ksu_bundled, bool, 0);
#endif

static char *spoof_release = NULL;
module_param(spoof_release, charp, 0);

static char *spoof_version = NULL;
module_param(spoof_version, charp, 0);

int __init kernelsu_init(void)
{
    int ret;
    proc_create("ksu_progress", 0444, NULL, &ksu_prog_fops);

    pr_info("welcome to KernelSU version " __stringify(KERNEL_SU_VERSION) ", package name " KSU_PACKAGE_NAME "\n");
#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
    // If the kernel has the hardening patch, X86_FEATURE_INDIRECT_SAFE must be set
    if (!boot_cpu_has(X86_FEATURE_INDIRECT_SAFE)) {
        pr_alert("*************************************************************");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("**                                                         **");
        pr_alert("**        X86_FEATURE_INDIRECT_SAFE is not enabled!        **");
        pr_alert("**      KernelSU will abort initialization to prevent      **");
        pr_alert("**                     kernel panic.                       **");
        pr_alert("**                                                         **");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("*************************************************************");
        return -ENOSYS;
    }
#endif

#ifdef MODULE
    ksu_late_loaded = (ksu_task_pid(current) != 1);
#else
    ksu_late_loaded = false;
#endif

#ifdef CONFIG_KSU_DEBUG
    pr_alert("*************************************************************");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("**                                                         **");
    pr_alert("**         You are running KernelSU in DEBUG mode          **");
    pr_alert("**                                                         **");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("*************************************************************");
#endif
    if (allow_shell) {
        pr_alert("shell is allowed at init!");
    }

    KSTEP(2);
    ksu_cred = prepare_creds();
    if (!ksu_cred) {
        pr_err("prepare cred failed!\n");
        return -ENOSYS;
    }

    pr_info("initializing symbol resolver\n");
    KSTEP(3);
    ksu_init_symbol_resolver();
    KSTEP(4);

    if (ksu_late_loaded) {
        /*
         * gl12 disabled SELinux with a single wide store over struct
         * selinux_state; its collateral bytes turn on the per-packet
         * SECMARK/peer-label checks (see ksu_selinux_state_repair()).
         * Put the policy's own values back before anything runs under
         * enforcing.
         */
        /* PD1950: r1 skipped; selinux_state was never corrupted */
    }

    KSTEP(5);
    ret = ksu_selinux_inode_init();
    KSTEP(6);
    if (ret) {
        put_cred(ksu_cred);
        ksu_cred = NULL;
        return ret;
    }

    if (spoof_release || spoof_version) {
        ksu_spoof_version(spoof_release, spoof_version);
    }

    KSTEP(7);
    ksu_syscall_hook_init();
    KSTEP(8);

    KSTEP(9);
    ksu_feature_init();
    KSTEP(10);
    ksu_sulog_init();
    KSTEP(11);
    ksu_adb_root_init();
    KSTEP(12);
    ksu_lsm_hook_init();
    KSTEP(13);
    ksu_selinux_hide_init();
    KSTEP(14);
    ksu_avc_spoof_init();
    KSTEP(15);
    ksu_shell_su_adb_only_init();
    KSTEP(16);

    ksu_supercalls_init();
    KSTEP(17);
    ksu_app_profile_init();
    KSTEP(18);
    ksu_extension_init();
    KSTEP(19);
    ksu_extension_register_all();
    KSTEP(20);

    if (ksu_late_loaded) {
        pr_info("late load mode, skipping kprobe hooks\n");

        KSTEP(21);
        apply_kernelsu_rules();
        KSTEP(22);
        cache_sid();
        KSTEP(23);
        setup_ksu_cred();
        KSTEP(24);

        // Grant current process (ksud late-load) root
        // with KSU SELinux domain before enforcing SELinux, so it
        // can continue to access /data/app etc. after enforcement.
        escape_to_root_for_init();
        KSTEP(25);

        KSTEP(26);
        ksu_allowlist_init();
        KSTEP(27);
        ksu_load_allow_list();
        KSTEP(28);
        ksu_dynamic_manager_load();
        KSTEP(29);

        KSTEP(30);
        ksu_syscall_hook_manager_init();
        KSTEP(31);

        ksu_throne_tracker_init();
        KSTEP(32);
        /* PD1950: fsnotify layout differs from the build headers; manager
         * tracking still works from the allowlist and ksud callbacks. */
        KSTEP(33);
        ksu_file_wrapper_init();
        KSTEP(34);

        KSTEP(35);
        ksu_boot_completed = true;
        KSTEP(36);
        track_throne(false);
        KSTEP(37);

        KSTEP(38);
        ksu_avc_spoof_late_init();
        KSTEP(39);
        ksu_feature_apply_forced();
        KSTEP(40);
        ksu_extension_apply_forced();
        KSTEP(41);

        if (!getenforce()) {
            pr_info("Permissive SELinux, enforcing\n");
            KSTEP(42);
            setenforce(true);
            KSTEP(43);
        }

    } else {
        ksu_syscall_hook_manager_init();

        ksu_allowlist_init();

        ksu_throne_tracker_init();

        ksu_ksud_init();

        ksu_preinit_init();

        ksu_file_wrapper_init();
    }

#ifdef MODULE
#if !defined(CONFIG_KSU_DEBUG) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
    /* Upstream deletes the module's sysfs node to hide it.  4.19's
     * free_module() calls sysfs_remove_group() on this kobject
     * unconditionally, and kobject_del() has already set kobj->sd = NULL, so
     * delete_module() panics in kernfs_find_ns().  The module name shows up
     * in /proc/modules either way, so keep the node and stay unloadable. */
    kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
#endif
    KSTEP(44);
    return 0;
}

void __exit kernelsu_exit(void)
{
    // Phase 1: Stop all hooks first to prevent new callbacks
    ksu_syscall_hook_manager_exit();

    ksu_supercalls_exit();

    if (!ksu_late_loaded) {
        ksu_ksud_exit();
        ksu_preinit_exit();
    }

    // Wait for any in-flight RCU readers (e.g. handler traversing allow_list)
    synchronize_rcu();

    // Phase 2: Now safe to release data structures
    ksu_observer_exit();

    ksu_throne_tracker_exit();

    ksu_allowlist_exit();

    ksu_shell_su_adb_only_exit();
    ksu_avc_spoof_exit();
    ksu_selinux_hide_exit();
    ksu_lsm_hook_exit();
    ksu_adb_root_exit();
    ksu_sulog_exit();
    ksu_feature_exit();
    ksu_module_blacklist_exit();
    ksu_extension_exit();

    put_cred(ksu_cred);
}

#if NEED_OWN_STACKPROTECTOR
module_init(kernelsu_init_early);
#else
module_init(kernelsu_init);
#endif
module_exit(kernelsu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("weishu");
MODULE_DESCRIPTION("Android KernelSU");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
