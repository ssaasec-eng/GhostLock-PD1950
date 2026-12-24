#pragma once
#define OFF_INIT_TASK             0x239e900ULL
#define OFF_INIT_CRED             0x23b6d30ULL
#define OFF_SIG_ENFORCE           0x23ecc18ULL  /* static bool sig_enforce = true */
#define OFF_PERF_PARANOID         0x238e284ULL
#define OFF_SELINUX_STATE         0x1d32b68ULL
#define OFF_RND_VA_SPACE          0x238e398ULL
#define OFF_INIT_STACK            0x2380000ULL
#define OFF_SCHED_SETSCHED        0xc1070ULL
#define OFF_KALLSYMS_LOOKUP_NAME  0x16f490ULL
#define OFF_SCHEDULE              0x14e8f18ULL
#define TASK_PRIO        0xa4
#define TASK_CRED        0x618
#define TASK_REAL_CRED   0x7d0
#define TASK_PI_WAITERS  0x890
#define TASK_PI_LOCK     0x884
#define TASK_PI_BLOCKED  0x8a8
#define WAITER_DEPTH 0x320
#define STAMP_DEPTH  0x3a0
#define STAMP_OFF(f) (STAMP_DEPTH - WAITER_DEPTH + (f))
