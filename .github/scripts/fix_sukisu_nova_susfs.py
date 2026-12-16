#!/usr/bin/env python3
"""Add the KernelSU-side SUSFS v2.4.0 integration to SukiSU Nova / KernelSU.

The OnePlus workflow applies the upstream susfs4ksu kernel patch
(50_add_susfs_in_gki-*.patch + fs/susfs.c + include/linux/susfs*.h) and then
calls this script on the root provider source tree before building the kernel.

The current SukiSU Nova provider (root-providers/sukisu, commit 4af4270) and
the Official KernelSU provider (root-providers/kernelsu, commit 64b6919) ship
without the KernelSU-side SUSFS hooks: the upstream 10_enable_susfs_for_ksu.patch
is based on an older KernelSU tree and does not apply to their manual-hook
layout.  This script adds the small compatibility surface (Kconfig menu,
SUSFS syscall hooks, SELinux SID helpers and exported selinux_hide globals)
that the upstream in-kernel SUSFS patch expects, while keeping the existing
KernelSU hook implementation intact.
"""

from __future__ import annotations

import sys
from pathlib import Path

SUSFS_KCONFIG_MENU = r'''menu "KernelSU - SUSFS"
config KSU_SUSFS
	bool "KernelSU addon - SUSFS"
	depends on KSU
	depends on THREAD_INFO_IN_TASK
	default y
	help
	  Patch and Enable SUSFS to kernel with KernelSU.

config KSU_SUSFS_SUS_PATH
	bool "Enable to hide suspicious path"
	depends on KSU_SUSFS
	default y
	help
	  Allow hiding user-defined paths and all their sub-paths.

config KSU_SUSFS_SUS_MOUNT
	bool "Enable to hide suspicious mounts"
	depends on KSU_SUSFS
	default y
	help
	  Hide mounts mounted by KSU processes from non-su processes.

config KSU_SUSFS_SUS_KSTAT
	bool "Enable to spoof suspicious kstat"
	depends on KSU_SUSFS
	default y
	help
	  Allow spoofing the kstat of user-defined files/directories.

config KSU_SUSFS_SPOOF_UNAME
	bool "Enable to spoof uname"
	depends on KSU_SUSFS
	default y
	help
	  Allow spoofing the string returned by uname.

config KSU_SUSFS_ENABLE_LOG
	bool "Enable logging susfs log to kernel"
	depends on KSU_SUSFS
	default y
	help
	  Allow logging susfs logs to the kernel log.

config KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
	bool "Enable to hide ksu and susfs symbols"
	depends on KSU_SUSFS
	default y
	help
	  Remove ksu and susfs symbols during compile time.

config KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	bool "Enable to spoof /proc/bootconfig or /proc/cmdline"
	depends on KSU_SUSFS
	default y
	help
	  Spoof cmdline/bootconfig with a user-defined file.

config KSU_SUSFS_OPEN_REDIRECT
	bool "Enable to redirect a path to be opened with another path"
	depends on KSU_SUSFS
	default y
	help
	  Allow redirecting a target path to another user-defined path.

config KSU_SUSFS_SUS_MAP
	bool "Enable to hide suspicious mmapped files from proc maps"
	depends on KSU_SUSFS
	default y
	help
	  Hide suspicious mmapped files from /proc/<pid>/maps interfaces.

config KSU_SUSFS_PRIORITY_UID_FILTER
	bool "Enable priority UID filter"
	depends on KSU_SUSFS
	default y
	help
	  Hide user-defined UIDs from getpriority/setpriority/ioprio syscalls.
endmenu
'''

SUSFS_COMPAT_C = r'''// SPDX-License-Identifier: GPL-2.0
/*
 * KernelSU side of the SUSFS v2.4.0 integration for the manual-hook
 * SukiSU Nova / KernelSU layout.
 *
 * The upstream in-kernel SUSFS patch calls the ksu_handle_* functions below
 * and expects the SELinux SID helpers from kernel/selinux/selinux.c.  The
 * normal KernelSU syscall hooks stay active; these handlers are the fallback
 * entry points used when the inline fs/exec.c, fs/open.c and fs/stat.c hooks
 * run (for example for the su->ksud redirect when the tracepoint path is not
 * taken).
 */
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/jump_label.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uidgid.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <linux/susfs.h>
#include <linux/susfs_def.h>

#include "feature/kernel_umount.h"
#include "klog.h"
#include "ksu.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "runtime/ksud.h"
#include "selinux/selinux.h"
#include "supercall/supercall.h"
#include "uapi/supercall.h"

#define ABK_SUSFS_SU_PATH "/system/bin/su"
#define ABK_SUSFS_SH_PATH "/system/bin/sh"

struct user_arg_ptr;

static const char abk_susfs_su_path[] = ABK_SUSFS_SU_PATH;
static const char abk_susfs_sh_path[] = ABK_SUSFS_SH_PATH;
static const char abk_susfs_ksud_path[] = KSUD_PATH;

int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr,
                                 void *argv_user, void *envp_user,
                                 int *flags)
{
    struct filename *filename;
    int ret;

    (void)fd;
    (void)argv_user;
    (void)envp_user;
    (void)flags;

    if (unlikely(!filename_ptr))
        return -EINVAL;

    filename = *filename_ptr;
    if (IS_ERR_OR_NULL(filename) || !filename->name)
        return -EINVAL;

    if (!ksu_is_allow_uid_for_current(current_uid().val))
        return -EINVAL;

    if (likely(memcmp(filename->name, abk_susfs_su_path, sizeof(abk_susfs_su_path))))
        return -EINVAL;

    pr_info("susfs-compat: su->ksud!\n");
    ret = escape_with_root_profile();
    if (ret) {
        pr_err("escape_with_root_profile() failed: %d\n", ret);
        return -EINVAL;
    }

    memcpy((void *)filename->name, abk_susfs_ksud_path, sizeof(abk_susfs_ksud_path));
    return 0;
}

int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,
                        void *envp, int *flags)
{
    return ksu_handle_execveat_sucompat(fd, filename_ptr, argv, envp, flags);
}

int ksu_handle_post_execveat_sucompat(int *fd, struct filename **filename_ptr,
                                      void *argv_user, void *envp_user,
                                      int *flags, int *retval)
{
    (void)fd;
    (void)filename_ptr;
    (void)argv_user;
    (void)envp_user;
    (void)flags;

    if (retval && *retval >= 0)
        (void)ksu_install_su_fd();
    return 0;
}

int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode,
                         int *__unused_flags)
{
    (void)dfd;
    (void)mode;
    (void)__unused_flags;

    if (unlikely(!filename || IS_ERR(*filename) || !(*filename)->name))
        return 0;

    if (likely(memcmp((*filename)->name, abk_susfs_su_path, sizeof(abk_susfs_su_path))))
        return 0;

    pr_info("susfs-compat: faccessat su->sh!\n");
    memcpy((void *)(*filename)->name, abk_susfs_sh_path, sizeof(abk_susfs_sh_path));
    return 0;
}

int ksu_handle_stat(int *dfd, struct filename **filename, int *flags)
{
    (void)dfd;
    (void)flags;

    if (unlikely(!filename || IS_ERR(*filename) || !(*filename)->name))
        return 0;

    if (likely(memcmp((*filename)->name, abk_susfs_su_path, sizeof(abk_susfs_su_path))))
        return 0;

    pr_info("susfs-compat: stat su->sh!\n");
    memcpy((void *)(*filename)->name, abk_susfs_sh_path, sizeof(abk_susfs_sh_path));
    return 0;
}

static void abk_susfs_mark_zygote_child(uid_t ruid, bool zygote_next)
{
    if (is_isolated_process(ruid) || (is_appuid(ruid) && ksu_uid_should_umount(ruid))) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        if (zygote_next)
            susfs_set_current_proc_umounted_for_zygote_next();
    } else if (ksu_is_allow_uid_for_current(ruid)) {
        /* root-allowed app: keep sucompat enabled */
    } else {
        susfs_set_current_proc_no_su();
    }
}

int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid)
{
    (void)euid;
    (void)suid;

    if (current_uid().val != 0)
        return 0;

    if (likely(ksu_is_manager_appid_valid()) && unlikely(is_uid_manager(ruid)))
        return 0;

    if (susfs_is_sid_equal(current_cred(), susfs_zygote_sid))
        abk_susfs_mark_zygote_child(ruid, false);
    else if (susfs_is_sid_equal(current_cred(), susfs_zygote_next_sid))
        abk_susfs_mark_zygote_child(ruid, true);

    return 0;
}

int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg)
{
    if ((u32)magic1 != KSU_INSTALL_MAGIC1)
        return -EINVAL;

    if ((u32)magic2 == SUSFS_MAGIC && current_uid().val == 0) {
        switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
        case CMD_SUSFS_ADD_SUS_PATH:
            susfs_add_sus_path(arg);
            return 0;
        case CMD_SUSFS_ADD_SUS_PATH_LOOP:
            susfs_add_sus_path_loop(arg);
            return 0;
        case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
            susfs_set_sus_path_uid_filter(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
        case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
            susfs_set_hide_sus_mnts_for_non_su_procs(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
        case CMD_SUSFS_ADD_SUS_KSTAT:
        case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
            susfs_add_sus_kstat(arg);
            return 0;
        case CMD_SUSFS_UPDATE_SUS_KSTAT:
            susfs_update_sus_kstat(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
        case CMD_SUSFS_SET_UNAME:
            susfs_set_uname(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
        case CMD_SUSFS_ENABLE_LOG:
            susfs_enable_log(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
        case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
            susfs_set_cmdline_or_bootconfig(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
        case CMD_SUSFS_ADD_OPEN_REDIRECT:
            susfs_add_open_redirect(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
        case CMD_SUSFS_ADD_SUS_MAP:
            susfs_add_sus_map(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
        case CMD_SUSFS_SET_PRIORITY_UID_FILTER:
            susfs_set_priority_uid_filter(arg);
            return 0;
#endif
        case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
            susfs_set_avc_log_spoofing(arg);
            return 0;
        case CMD_SUSFS_SHOW_ENABLED_FEATURES:
            susfs_get_enabled_features(arg);
            return 0;
        case CMD_SUSFS_SHOW_VARIANT:
            susfs_show_variant(arg);
            return 0;
        case CMD_SUSFS_SHOW_VERSION:
            susfs_show_version(arg);
            return 0;
        default:
            return -EINVAL;
        }
    }

    /* KSU_INSTALL_MAGIC2 is handled by the reboot kprobe in supercall.c. */
    if ((u32)magic2 == KSU_INSTALL_MAGIC2)
        return 0;

    return -EINVAL;
}

/* Preinit is disabled for this provider (KSU_NO_PREINIT); the upstream
 * SUSFS fs/exec.c references these symbols unconditionally when
 * CONFIG_KSU_SUSFS is enabled, so provide no-op fallbacks. */
int ksu_setup_preinit_file(struct filename **filename_ptr, struct user_arg_ptr *argv_user)
{
    (void)filename_ptr;
    (void)argv_user;
    return -EINVAL;
}

int ksu_preinit_handle_post_execveat(int *fd, struct filename **filename_ptr,
                                     void *argv_user, void *envp_user,
                                     int *flags, int *retval, int *preinit_fd)
{
    (void)fd;
    (void)filename_ptr;
    (void)argv_user;
    (void)envp_user;
    (void)flags;
    (void)retval;
    (void)preinit_fd;
    return 0;
}
'''

def fail(message: str) -> None:
    raise SystemExit(message)


def replace_once(path: Path, old: str, new: str, description: str, already: str | None = None) -> None:
    text = path.read_text(encoding="utf-8")
    if already is not None and already in text:
        print(f"[skip] {description} (already present)")
        return
    if old not in text:
        fail(f"anchor not found for {description} in {path}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    print(f"[ok] {description}")


def replace_all(path: Path, old: str, new: str, description: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        if new in text:
            print(f"[skip] {description} (already present)")
            return
        fail(f"anchor not found for {description} in {path}")
    path.write_text(text.replace(old, new), encoding="utf-8")
    print(f"[ok] {description}")


def patch_kconfig(ksu: Path) -> None:
    path = ksu / "Kconfig"
    text = path.read_text(encoding="utf-8")
    if "config KSU_SUSFS\n" in text:
        print("[skip] Kconfig SUSFS menu (already present)")
        return
    index = text.rfind("\nendmenu")
    if index < 0:
        fail(f"cannot find final endmenu in {path}")
    text = text[:index] + "\n" + SUSFS_KCONFIG_MENU + text[index:]
    path.write_text(text, encoding="utf-8")
    print("[ok] Kconfig SUSFS menu injected")


def patch_kbuild(ksu: Path) -> None:
    path = ksu / "Kbuild"
    text = path.read_text(encoding="utf-8")
    if "feature/susfs_compat.o" in text:
        print("[skip] Kbuild susfs_compat.o (already present)")
        return
    anchor = "kernelsu-objs += feature/sucompat.o\n"
    if anchor not in text:
        fail(f"anchor not found in {path}")
    block = (
        anchor
        + "\nifeq ($(CONFIG_KSU_SUSFS),y)\n"
        + "kernelsu-objs += feature/susfs_compat.o\n"
        + "endif\n"
    )
    path.write_text(text.replace(anchor, block, 1), encoding="utf-8")
    print("[ok] Kbuild susfs_compat.o added")


def patch_sucompat(ksu: Path) -> None:
    c_path = ksu / "feature/sucompat.c"
    h_path = ksu / "feature/sucompat.h"

    replace_once(
        c_path,
        "#include <linux/ptrace.h>\n",
        "#include <linux/jump_label.h>\n#include <linux/ptrace.h>\n#include <linux/static_key.h>\n",
        "sucompat.c includes",
    )
    replace_once(
        c_path,
        "bool ksu_su_compat_enabled __read_mostly = true;\n",
        "DEFINE_STATIC_KEY_TRUE(ksu_su_compat_enabled);\n",
        "sucompat.c ksu_su_compat_enabled static key",
    )
    replace_once(
        c_path,
        "    *value = ksu_su_compat_enabled ? 1 : 0;\n",
        "    *value = static_key_enabled(&ksu_su_compat_enabled) ? 1 : 0;\n",
        "sucompat.c feature get static key",
    )
    replace_once(
        c_path,
        "    ksu_su_compat_enabled = enable;\n",
        "    if (enable)\n"
        "        static_branch_enable(&ksu_su_compat_enabled);\n"
        "    else\n"
        "        static_branch_disable(&ksu_su_compat_enabled);\n",
        "sucompat.c feature set static key",
    )
    replace_once(
        c_path,
        "long ksu_handle_execveat_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs)\n",
        "long ksu_handle_execveat_sucompat_tracepoint(const char __user **filename_user, int orig_nr, struct pt_regs *regs)\n",
        "sucompat.c rename tracepoint execveat hook",
    )

    replace_once(
        h_path,
        "#include <linux/types.h>\n",
        "#include <linux/jump_label.h>\n#include <linux/types.h>\n",
        "sucompat.h jump_label include",
    )
    replace_once(
        h_path,
        "extern bool ksu_su_compat_enabled;\n",
        "extern struct static_key_true ksu_su_compat_enabled;\n",
        "sucompat.h static key declaration",
    )
    replace_once(
        h_path,
        "long ksu_handle_execveat_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs);\n",
        "long ksu_handle_execveat_sucompat_tracepoint(const char __user **filename_user, int orig_nr, struct pt_regs *regs);\n",
        "sucompat.h rename tracepoint execveat prototype",
    )


def patch_bridge(ksu: Path) -> None:
    path = ksu / "hook/syscall_event_bridge.c"
    replace_all(
        path,
        "if (!ksu_su_compat_enabled)\n",
        "if (!static_branch_likely(&ksu_su_compat_enabled))\n",
        "bridge.c su_compat_enabled checks",
    )
    replace_once(
        path,
        "} else if (ksu_su_compat_enabled) {\n",
        "} else if (static_branch_likely(&ksu_su_compat_enabled)) {\n",
        "bridge.c su_compat_enabled branch",
    )
    replace_once(
        path,
        "ksu_handle_execveat_sucompat(filename_user, orig_nr, (struct pt_regs *)regs)",
        "ksu_handle_execveat_sucompat_tracepoint(filename_user, orig_nr, (struct pt_regs *)regs)",
        "bridge.c rename tracepoint execveat call",
    )
    replace_once(
        path,
        "ksu_handle_setresuid(old_uid, current_uid().val);",
        "ksu_handle_setresuid_legacy(old_uid, current_uid().val);",
        "bridge.c legacy setresuid call",
    )


def patch_setuid_hook(ksu: Path) -> None:
    replace_once(
        ksu / "hook/setuid_hook.c",
        "int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)\n",
        "int ksu_handle_setresuid_legacy(uid_t old_uid, uid_t new_uid)\n",
        "setuid_hook.c rename legacy handler",
    )
    replace_once(
        ksu / "hook/setuid_hook.h",
        "int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid);\n",
        "int ksu_handle_setresuid_legacy(uid_t old_uid, uid_t new_uid);\n",
        "setuid_hook.h rename legacy handler",
    )


def patch_selinux_hide(ksu: Path) -> None:
    path = ksu / "feature/selinux_hide.c"
    replace_once(
        path,
        "static bool ksu_selinux_hide_enabled __read_mostly = false;\n",
        "bool ksu_selinux_hide_enabled __read_mostly = false;\n",
        "selinux_hide.c export ksu_selinux_hide_enabled",
        already="\nbool ksu_selinux_hide_enabled __read_mostly = false;\n",
    )
    replace_once(
        path,
        "static bool ksu_selinux_hide_running __read_mostly = false;\n",
        "bool ksu_selinux_hide_running __read_mostly = false;\n",
        "selinux_hide.c export ksu_selinux_hide_running",
        already="\nbool ksu_selinux_hide_running __read_mostly = false;\n",
    )
    replace_once(
        path,
        "static DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);\n",
        "DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);\n",
        "selinux_hide.c export fake_status_initialize_key",
        already="\nDEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);\n",
    )
    replace_once(
        path,
        "static struct page *fake_status = NULL;\n",
        "struct page *fake_status = NULL;\n",
        "selinux_hide.c export fake_status",
        already="\nstruct page *fake_status = NULL;\n",
    )
    replace_once(
        path,
        "static void initialize_fake_status()\n",
        "void initialize_fake_status(void)\n",
        "selinux_hide.c export initialize_fake_status",
        already="void initialize_fake_status(void)",
    )


def patch_selinux(ksu: Path) -> None:
    c_path = ksu / "selinux/selinux.c"
    h_path = ksu / "selinux/selinux.h"

    susfs_helpers = r'''
/*
 * ABK: SUSFS v2.4.0 SID helpers.  The upstream kernel patch and the SUSFS
 * compat handlers in feature/susfs_compat.c use cached SIDs for fast checks
 * from fs/* and security/selinux/*.
 */
#define ABK_SUSFS_INIT_DOMAIN "u:r:init:s0"
#define ABK_SUSFS_ZYGOTE_DOMAIN "u:r:zygote:s0"
#define ABK_SUSFS_ZYGOTE_NEXT_DOMAIN "u:r:zygote_next:s0"
#define ABK_SUSFS_PRIV_APP_DOMAIN "u:r:priv_app:s0:c512,c768"

u32 susfs_ksu_sid __read_mostly = 0;
u32 susfs_init_sid __read_mostly = 0;
u32 susfs_zygote_sid __read_mostly = 0;
u32 susfs_zygote_next_sid __read_mostly = 0;
u32 susfs_priv_app_sid __read_mostly = 0;

static inline void susfs_set_sid(const char *secctx_name, u32 *out_sid)
{
    int err;

    if (!secctx_name || !out_sid)
        return;

    err = security_secctx_to_secid(secctx_name, strlen(secctx_name), out_sid);
    if (err) {
        pr_warn("susfs: failed setting sid for '%s', err: %d\n", secctx_name, err);
        *out_sid = 0;
        return;
    }
    pr_info("susfs: sid '%u' set for '%s'\n", *out_sid, secctx_name);
}

bool susfs_is_sid_equal(const struct cred *cred, u32 sid2)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec = selinux_cred(cred);
#else
    const struct cred_security_struct *tsec = selinux_cred(cred);
#endif

    if (!tsec)
        return false;
    return tsec->sid == sid2;
}

u32 susfs_get_sid_from_name(const char *secctx_name)
{
    u32 out_sid = 0;

    if (!secctx_name)
        return 0;
    if (security_secctx_to_secid(secctx_name, strlen(secctx_name), &out_sid))
        return 0;
    return out_sid;
}

u32 susfs_get_current_sid(void)
{
    return current_sid();
}

bool susfs_is_current_zygote_domain(void)
{
    return unlikely(current_sid() == susfs_zygote_sid);
}

bool susfs_is_current_zygote_next_domain(void)
{
    return unlikely(current_sid() == susfs_zygote_next_sid);
}

bool susfs_is_current_ksu_domain(void)
{
    return unlikely(current_sid() == susfs_ksu_sid);
}

bool susfs_is_current_init_domain(void)
{
    return unlikely(current_sid() == susfs_init_sid);
}

void susfs_set_batch_sid(void)
{
    susfs_set_sid(ABK_SUSFS_ZYGOTE_DOMAIN, &susfs_zygote_sid);
    susfs_set_sid(ABK_SUSFS_ZYGOTE_NEXT_DOMAIN, &susfs_zygote_next_sid);
    susfs_set_sid(KERNEL_SU_CONTEXT, &susfs_ksu_sid);
    susfs_set_sid(ABK_SUSFS_INIT_DOMAIN, &susfs_init_sid);
    susfs_set_sid(ABK_SUSFS_PRIV_APP_DOMAIN, &susfs_priv_app_sid);
}
'''
    text = c_path.read_text(encoding="utf-8")
    if "u32 susfs_ksu_sid __read_mostly" not in text:
        c_path.write_text(text.rstrip() + "\n" + susfs_helpers, encoding="utf-8")
        print("[ok] selinux.c SUSFS SID helpers added")
    else:
        print("[skip] selinux.c SUSFS SID helpers (already present)")

    replace_once(
        c_path,
        "    err = security_secctx_to_secid(KSU_FILE_CONTEXT, strlen(KSU_FILE_CONTEXT), &ksu_file_sid);\n"
        "    if (err) {\n"
        "        pr_warn(\"Failed to cache ksu_file SID: %d\\n\", err);\n"
        "        ksu_file_sid = 0;\n"
        "    } else {\n"
        "        pr_info(\"Cached ksu_file SID: %u\\n\", ksu_file_sid);\n"
        "    }\n"
        "}\n",
        "    err = security_secctx_to_secid(KSU_FILE_CONTEXT, strlen(KSU_FILE_CONTEXT), &ksu_file_sid);\n"
        "    if (err) {\n"
        "        pr_warn(\"Failed to cache ksu_file SID: %d\\n\", err);\n"
        "        ksu_file_sid = 0;\n"
        "    } else {\n"
        "        pr_info(\"Cached ksu_file SID: %u\\n\", ksu_file_sid);\n"
        "    }\n"
        "\n"
        "    susfs_set_batch_sid();\n"
        "}\n",
        "selinux.c cache_sid refreshes SUSFS SIDs",
        already="\n    susfs_set_batch_sid();\n}",
    )

    header_add = r'''
bool susfs_is_sid_equal(const struct cred *cred, u32 sid2);
u32 susfs_get_sid_from_name(const char *secctx_name);
u32 susfs_get_current_sid(void);
void susfs_set_batch_sid(void);
bool susfs_is_current_zygote_domain(void);
bool susfs_is_current_zygote_next_domain(void);
bool susfs_is_current_ksu_domain(void);
bool susfs_is_current_init_domain(void);
extern u32 susfs_ksu_sid;
extern u32 susfs_init_sid;
extern u32 susfs_zygote_sid;
extern u32 susfs_zygote_next_sid;
extern u32 susfs_priv_app_sid;
'''
    text = h_path.read_text(encoding="utf-8")
    if "susfs_set_batch_sid" not in text:
        index = text.rfind("\n#endif")
        if index < 0:
            fail(f"cannot find final #endif in {h_path}")
        h_path.write_text(text[:index] + header_add + text[index:], encoding="utf-8")
        print("[ok] selinux.h SUSFS declarations added")
    else:
        print("[skip] selinux.h SUSFS declarations (already present)")


def patch_rules(ksu: Path) -> None:
    path = ksu / "selinux/rules.c"
    replace_all(
        path,
        "    reset_avc_cache(pol->latest_granting);\n",
        "    reset_avc_cache(pol->latest_granting);\n"
        "    susfs_set_batch_sid();\n",
        "rules.c refresh SUSFS SIDs after policy updates",
    )


def patch_sepolicy(ksu: Path) -> None:
    path = ksu / "selinux/sepolicy.c"
    replace_once(
        path,
        '#include "ss/symtab.h"\n',
        '#include "ss/symtab.h"\n'
        "\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "extern int susfs_add_sus_avd_allowed_by_type(u32 s_type, u32 t_type, u32 c_type, u32 orig_avd_allowed);\n"
        "extern int susfs_add_sus_type(const char *secctx, u32 type_value);\n"
        "#endif\n",
        "sepolicy.c SUSFS externs",
    )
    replace_once(
        path,
        "            node = get_avtab_node(db, &key, NULL);\n"
        "            if (!node)\n"
        "                return false;\n"
        "        }\n"
        "\n"
        "        if (invert) {\n",
        "            node = get_avtab_node(db, &key, NULL);\n"
        "            if (!node)\n"
        "                return false;\n"
        "        }\n"
        "\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "        susfs_add_sus_avd_allowed_by_type(src->value, tgt->value, cls->value, node->datum.u.data);\n"
        "#endif\n"
        "\n"
        "        if (invert) {\n",
        "sepolicy.c track SUSFS AV rules",
    )
    replace_once(
        path,
        "    int i;\n"
        "    for (i = 0; i < db->p_roles.nprim; ++i) {\n"
        "        ebitmap_set_bit(&db->role_val_to_struct[i]->types, value - 1, 1);\n"
        "    }\n"
        "\n"
        "    return true;\n"
        "}\n",
        "    int i;\n"
        "    for (i = 0; i < db->p_roles.nprim; ++i) {\n"
        "        ebitmap_set_bit(&db->role_val_to_struct[i]->types, value - 1, 1);\n"
        "    }\n"
        "\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "    susfs_add_sus_type(type_name, type->value);\n"
        "#endif\n"
        "    return true;\n"
        "}\n",
        "sepolicy.c track SUSFS types",
    )


def patch_core_init(ksu: Path) -> None:
    path = ksu / "core/init.c"
    replace_once(
        path,
        "#include <linux/moduleparam.h>\n",
        "#include <linux/moduleparam.h>\n#include <linux/susfs.h>\n",
        "core/init.c susfs.h include",
    )
    replace_once(
        path,
        "    ksu_syscall_hook_init();\n",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "    susfs_init();\n"
        "#endif\n"
        "\n"
        "    ksu_syscall_hook_init();\n",
        "core/init.c susfs_init call",
    )


def patch_ksud_integration(ksu: Path) -> None:
    path = ksu / "runtime/ksud_integration.c"

    replace_once(
        path,
        '#include "preinit/preinit.h"\n',
        '#include "preinit/preinit.h"\n'
        "#include <linux/jump_label.h>\n"
        "#include <linux/static_key.h>\n"
        "\n"
        "DEFINE_STATIC_KEY_TRUE(ksu_is_init_rc_hook_enabled);\n"
        "DEFINE_STATIC_KEY_TRUE(ksu_is_input_hook_enabled);\n",
        "ksud_integration.c static keys",
    )
    replace_once(
        path,
        "static void stop_init_rc_hook();\n",
        "static void __maybe_unused stop_init_rc_hook(void);\n",
        "ksud_integration.c stop_init_rc_hook forward declaration",
    )
    replace_once(
        path,
        "    rc_hooked = true;\n"
        "    stop_init_rc_hook();\n",
        "    rc_hooked = true;\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "    if (static_key_enabled(&ksu_is_init_rc_hook_enabled)) {\n"
        "        static_branch_disable(&ksu_is_init_rc_hook_enabled);\n"
        "        pr_info(\"ksu_init_rc_hook is disabled\\n\");\n"
        "    }\n"
        "#else\n"
        "    stop_init_rc_hook();\n"
        "#endif\n",
        "ksud_integration.c rc hook static key handling",
    )
    replace_once(
        path,
        "static void ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr)\n"
        "{\n"
        "    struct file *file = fget(fd);\n"
        "    if (!file) {\n"
        "        return;\n"
        "    }\n"
        "    ksu_install_rc_hook(file);\n"
        "    fput(file);\n"
        "}\n",
        "void ksu_handle_sys_read(unsigned int fd)\n"
        "{\n"
        "    struct file *file = fget(fd);\n"
        "    if (!file) {\n"
        "        return;\n"
        "    }\n"
        "    ksu_install_rc_hook(file);\n"
        "    fput(file);\n"
        "}\n"
        "\n"
        "void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr)\n"
        "{\n"
        "    loff_t orig_size = *kstat_size_ptr;\n"
        "    size_t extra = 0;\n"
        "    bool is_rc = false;\n"
        "    struct file *file = fget(fd);\n"
        "\n"
        "    if (file) {\n"
        "        if (is_init_rc(file)) {\n"
        "            pr_info(\"stat init.rc\\n\");\n"
        "            is_rc = true;\n"
        "            load_module_rc_once();\n"
        "        }\n"
        "        fput(file);\n"
        "    }\n"
        "\n"
        "    if (is_rc) {\n"
        "        extra = ksu_rc_len + module_rc_len;\n"
        "        *kstat_size_ptr = orig_size + extra;\n"
        "        pr_info(\"adding rc len: %lld -> %lld (static=%zu module=%zu)\\n\",\n"
        "                (long long)orig_size, (long long)*kstat_size_ptr, ksu_rc_len, module_rc_len);\n"
        "    }\n"
        "}\n",
        "ksud_integration.c global sys_read/vfs_fstat handlers",
    )
    replace_once(
        path,
        "    if (*type == EV_KEY && *code == KEY_VOLUMEDOWN) {\n"
        "        int val = *value;\n"
        "        if (val) {\n"
        "            // key pressed, count it\n"
        "            volumedown_pressed_count += 1;\n"
        "            if (is_volumedown_enough(volumedown_pressed_count)) {\n"
        "                ksu_stop_input_hook_runtime();\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "\n"
        "    if (*type == EV_KEY && *code == KEY_VOLUMEUP) {\n"
        "        int val = *value;\n"
        "        if (val) {\n"
        "            // key pressed, count it\n"
        "            volumeup_pressed_count += 1;\n"
        "            if (is_volumeup_enough(volumeup_pressed_count)) {\n"
        "                ksu_stop_input_hook_runtime();\n"
        "            }\n"
        "        }\n"
        "    }\n",
        "    if (*type == EV_KEY && *code == KEY_VOLUMEDOWN) {\n"
        "        int val = *value;\n"
        "        if (val) {\n"
        "            if (is_volumedown_enough(volumedown_pressed_count))\n"
        "                return 0;\n"
        "            volumedown_pressed_count += 1;\n"
        "        }\n"
        "    }\n"
        "\n"
        "    if (*type == EV_KEY && *code == KEY_VOLUMEUP) {\n"
        "        int val = *value;\n"
        "        if (val) {\n"
        "            if (is_volumeup_enough(volumeup_pressed_count))\n"
        "                return 0;\n"
        "            volumeup_pressed_count += 1;\n"
        "        }\n"
        "    }\n",
        "ksud_integration.c input hook static-key safe handling",
    )
    replace_once(
        path,
        "    // stop hook first!\n"
        "    ksu_stop_input_hook_runtime();\n",
        "    // stop hook first!\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "    if (static_key_enabled(&ksu_is_input_hook_enabled)) {\n"
        "        static_branch_disable(&ksu_is_input_hook_enabled);\n"
        "        pr_info(\"ksu_input_hook is disabled\\n\");\n"
        "    }\n"
        "#else\n"
        "    ksu_stop_input_hook_runtime();\n"
        "#endif\n",
        "ksud_integration.c safe mode static key handling",
    )
    replace_once(
        path,
        "static long (*orig_sys_read)(const struct pt_regs *regs);\n"
        "static long ksu_sys_read(const struct pt_regs *regs)\n"
        "{\n"
        "    unsigned int fd = PT_REGS_SYSCALL_PARM1(regs);\n"
        "    char __user **buf_ptr = (char __user **)&PT_REGS_PARM2(regs);\n"
        "    size_t *count_ptr = (size_t *)&PT_REGS_PARM3(regs);\n"
        "\n"
        "    ksu_handle_sys_read(fd, buf_ptr, count_ptr);\n"
        "    return orig_sys_read(regs);\n"
        "}\n",
        "static long (*orig_sys_read)(const struct pt_regs *regs);\n"
        "static long __maybe_unused ksu_sys_read(const struct pt_regs *regs)\n"
        "{\n"
        "    unsigned int fd = PT_REGS_SYSCALL_PARM1(regs);\n"
        "\n"
        "    ksu_handle_sys_read(fd);\n"
        "    return orig_sys_read(regs);\n"
        "}\n",
        "ksud_integration.c legacy ksu_sys_read signature",
    )
    replace_once(
        path,
        "static long (*orig_sys_fstat)(const struct pt_regs *regs);\n"
        "static long ksu_sys_fstat(const struct pt_regs *regs)\n",
        "static long (*orig_sys_fstat)(const struct pt_regs *regs);\n"
        "static long __maybe_unused ksu_sys_fstat(const struct pt_regs *regs)\n",
        "ksud_integration.c legacy ksu_sys_fstat unused marker",
    )
    replace_once(
        path,
        "static void stop_init_rc_hook()\n",
        "static void __maybe_unused stop_init_rc_hook(void)\n",
        "ksud_integration.c stop_init_rc_hook unused marker",
    )
    replace_once(
        path,
        "void ksu_stop_input_hook_runtime(void)\n"
        "{\n"
        "    static bool input_hook_stopped = false;\n"
        "    if (input_hook_stopped) {\n"
        "        return;\n"
        "    }\n"
        "    input_hook_stopped = true;\n"
        "    schedule_work(&stop_input_hook_work);\n"
        "}\n",
        "void ksu_stop_input_hook_runtime(void)\n"
        "{\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "    if (static_key_enabled(&ksu_is_input_hook_enabled)) {\n"
        "        static_branch_disable(&ksu_is_input_hook_enabled);\n"
        "        pr_info(\"ksu input inline hook disabled\\n\");\n"
        "    }\n"
        "#else\n"
        "    static bool input_hook_stopped = false;\n"
        "    if (input_hook_stopped) {\n"
        "        return;\n"
        "    }\n"
        "    input_hook_stopped = true;\n"
        "    schedule_work(&stop_input_hook_work);\n"
        "#endif\n"
        "}\n",
        "ksud_integration.c stop input hook static key",
    )
    replace_once(
        path,
        "void __init ksu_ksud_init()\n"
        "{\n"
        "    int ret;\n"
        "\n"
        "    ksu_syscall_table_hook(__NR_read, ksu_sys_read, &orig_sys_read);\n"
        "    ksu_syscall_table_hook(__NR_fstat, ksu_sys_fstat, &orig_sys_fstat);\n"
        "\n"
        "    ret = register_kprobe(&input_event_kp);\n"
        "    pr_info(\"ksud: input_event_kp: %d\\n\", ret);\n"
        "\n"
        "    INIT_WORK(&stop_input_hook_work, do_stop_input_hook);\n"
        "}\n",
        "void __init ksu_ksud_init()\n"
        "{\n"
        "#ifndef CONFIG_KSU_SUSFS\n"
        "    int ret;\n"
        "\n"
        "    ksu_syscall_table_hook(__NR_read, ksu_sys_read, &orig_sys_read);\n"
        "    ksu_syscall_table_hook(__NR_fstat, ksu_sys_fstat, &orig_sys_fstat);\n"
        "\n"
        "    ret = register_kprobe(&input_event_kp);\n"
        "    pr_info(\"ksud: input_event_kp: %d\\n\", ret);\n"
        "#else\n"
        "    pr_info(\"ksud: SUSFS inline hooks enabled; skipping legacy read/fstat/input hooks\\n\");\n"
        "#endif\n"
        "\n"
        "    INIT_WORK(&stop_input_hook_work, do_stop_input_hook);\n"
        "}\n",
        "ksud_integration.c SUSFS skips legacy syscall hooks",
    )
    replace_once(
        path,
        "    unregister_kprobe(&input_event_kp);\n"
        "\n"
        "    if (module_rc_buf) {\n",
        "#ifndef CONFIG_KSU_SUSFS\n"
        "    unregister_kprobe(&input_event_kp);\n"
        "#endif\n"
        "\n"
        "    if (module_rc_buf) {\n",
        "ksud_integration.c SUSFS exit skips legacy kprobe unregister",
    )


def main() -> None:
    if len(sys.argv) != 2:
        fail("usage: fix_sukisu_nova_susfs.py <KernelSU/kernel>")
    ksu = Path(sys.argv[1]).resolve()
    if not (ksu / "Kbuild").is_file() or not (ksu / "Kconfig").is_file():
        fail(f"not a KernelSU kernel source directory: {ksu}")

    patch_kconfig(ksu)
    patch_kbuild(ksu)
    compat = ksu / "feature/susfs_compat.c"
    compat.write_text(SUSFS_COMPAT_C, encoding="utf-8")
    print(f"[ok] wrote {compat}")
    patch_sucompat(ksu)
    patch_bridge(ksu)
    patch_setuid_hook(ksu)
    patch_selinux_hide(ksu)
    patch_selinux(ksu)
    patch_rules(ksu)
    patch_sepolicy(ksu)
    patch_core_init(ksu)
    patch_ksud_integration(ksu)
    print("SUSFS provider compatibility patch applied successfully.")


if __name__ == "__main__":
    main()
