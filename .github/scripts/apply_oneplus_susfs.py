#!/usr/bin/env python3
"""Apply the upstream susfs4ksu kernel patch to an OnePlus kernel tree.

The upstream 50_add_susfs_in_gki-android*.patch is written against the Google
GKI tree.  The OnePlus/OPPO (OKI) trees differ in a handful of include lines
and Makefile context, so git apply needs the hunk context adjusted before
applying.  Every adjustment below is a context-only rewrite of the upstream
patch (the added SUSFS code itself is unchanged); it is equivalent to the
manual reject resolution that would otherwise be needed after `git apply`.

Kernel branch mapping (susfs4ksu upstream branch names):
  android14/6.1 -> gki-android14-6.1 (50_add_susfs_in_gki-android14-6.1.patch)
  android15/6.6 -> gki-android15-6.6 (50_add_susfs_in_gki-android15-6.6.patch)
  android16/6.12 -> gki-android16-6.12 (50_add_susfs_in_gki-android16-6.12.patch)
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PATCH_MAP = {
    "6.1": "50_add_susfs_in_gki-android14-6.1.patch",
    "6.6": "50_add_susfs_in_gki-android15-6.6.patch",
    "6.12": "50_add_susfs_in_gki-android16-6.12.patch",
}


def fail(message: str) -> None:
    raise SystemExit(f"apply_oneplus_susfs: {message}")


def replace_hunk(context: str, old: str, new: str, label: str) -> str:
    if new in context and old not in context:
        print(f"[susfs] OKI fixup already present: {label}")
        return context
    if old not in context:
        fail(f"cannot find upstream hunk for OKI fixup: {label}")
    print(f"[susfs] OKI context fixup: {label}")
    return context.replace(old, new, 1)


def fix_6_1(context: str) -> str:
    # fs/namespace.c: OKI has no #include <trace/hooks/blk.h> after "internal.h".
    context = replace_hunk(
        context,
        '''@@ -32,11 +32,21 @@
 #include <linux/fs_context.h>
 #include <linux/shmem_fs.h>
 #include <linux/mnt_idmapping.h>
+#ifdef CONFIG_KSU_SUSFS
+#include <linux/susfs_def.h>
+#endif // #ifdef CONFIG_KSU_SUSFS
 
 #include "pnode.h"
 #include "internal.h"
 #include <trace/hooks/blk.h>
 
+#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT''',
        '''@@ -32,10 +32,20 @@
 #include <linux/fs_context.h>
 #include <linux/shmem_fs.h>
 #include <linux/mnt_idmapping.h>
+#ifdef CONFIG_KSU_SUSFS
+#include <linux/susfs_def.h>
+#endif // #ifdef CONFIG_KSU_SUSFS
 
 #include "pnode.h"
 #include "internal.h"
 
+#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT''',
        "fs/namespace.c include block",
    )
    # fs/Makefile: OKI has PGO_PROFILE_xattr.o := n between remap_range.o and
    # the CONFIG_BLOCK block.
    context = replace_hunk(
        context,
        '''@@ -17,6 +17,8 @@ obj-y :=\topen.o read_write.o file_table.o super.o \\
 \t\tfs_types.o fs_context.o fs_parser.o fsopen.o init.o \\
 \t\tkernel_read_file.o remap_range.o
 
+obj-$(CONFIG_KSU_SUSFS) += susfs.o
+
 ifeq ($(CONFIG_BLOCK),y)
 obj-y +=\tbuffer.o direct-io.o mpage.o
 else''',
        '''@@ -17,4 +17,6 @@ obj-y :=\topen.o read_write.o file_table.o super.o \\
 \t\tfs_types.o fs_context.o fs_parser.o fsopen.o init.o \\
 \t\tkernel_read_file.o remap_range.o
 
+obj-$(CONFIG_KSU_SUSFS) += susfs.o
+
 PGO_PROFILE_xattr.o := n''',
        "fs/Makefile susfs.o rule",
    )
    # fs/proc/task_mmu.c: OKI has CONFIG_CONT_PTE_HUGEPAGE declarations before
    # memset(&mss, 0, sizeof(mss)).
    context = replace_hunk(
        context,
        '''@@ -884,6 +922,13 @@ static int show_smap(struct seq_file *m, void *v)
 \tstruct vm_area_struct *vma = v;
 \tstruct mem_size_stats mss;
 
+#ifdef CONFIG_KSU_SUSFS_SUS_MAP
+\tif (vma->vm_file) {
+\t\tif (SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))
+\t\t\treturn 0;
+\t}
+#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP
+
 \tmemset(&mss, 0, sizeof(mss));
 
 \tif (!vma_pages(vma))''',
        '''@@ -931,10 +931,17 @@ static int show_smap(struct seq_file *m, void *v)
 \tstruct vm_area_struct *vma = v;
 \tstruct mem_size_stats mss;
 #if defined(CONFIG_CONT_PTE_HUGEPAGE) && defined(CONFIG_CONT_PTE_HUGEPAGE_DEBUG)
 \tchar buf[256];
 \tchar *p;
 #endif
 
+#ifdef CONFIG_KSU_SUSFS_SUS_MAP
+\tif (vma->vm_file) {
+\t\tif (SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))
+\t\t\treturn 0;
+\t}
+#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP
+
 \tmemset(&mss, 0, sizeof(mss));
 
 \tif (!vma_pages(vma))''',
        "fs/proc/task_mmu.c show_smap context",
    )
    return context


def fix_6_6(context: str) -> str:
    # fs/exec.c: OKI lacks the __GENKSYMS__ / dma-buf include block.
    context = replace_hunk(
        context,
        '''@@ -67,6 +67,9 @@
 #include <linux/time_namespace.h>
 #include <linux/user_events.h>
 #include <linux/page_size_compat.h>
+#ifdef CONFIG_KSU_SUSFS
+#include <linux/susfs_def.h>
+#endif
 
 #ifndef __GENKSYMS__
 #include <linux/dma-buf.h>''',
        '''@@ -67,6 +67,9 @@
 #include <linux/time_namespace.h>
 #include <linux/user_events.h>
 #include <linux/page_size_compat.h>
+#ifdef CONFIG_KSU_SUSFS
+#include <linux/susfs_def.h>
+#endif
 
 #include <linux/uaccess.h>
 #include <asm/mmu_context.h>''',
        "fs/exec.c include block",
    )
    # fs/proc/base.c: OKI has no linux/dma-buf.h here; the 6th context line is
    # #include "fd.h" in the OnePlus tree.
    context = replace_hunk(
        context,
        '''@@ -101,6 +101,10 @@
 #include <linux/ksm.h>
 #include <linux/cpufreq_times.h>
 #include <linux/dma-buf.h>
+#if defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)
+#include <linux/susfs_def.h>
+#endif // #if defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)
+
 #include <trace/events/oom.h>
 #include <trace/hooks/sched.h>
 #include "internal.h"''',
        '''@@ -101,6 +101,10 @@
 #include <linux/ksm.h>
 #include <linux/cpufreq_times.h>
+#if defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)
+#include <linux/susfs_def.h>
+#endif // #if defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)
+
 #include <trace/events/oom.h>
 #include <trace/hooks/sched.h>
 #include "internal.h"
 #include "fd.h"''',
        "fs/proc/base.c include block",
    )
    # fs/proc/task_mmu.c: OKI uses vma_pages(vma) instead of vma_data_pages().
    header = "@@ -1040,6 +1079,13 @@ static int show_smap(struct seq_file *m, void *v)\n"
    index = context.find(header)
    if index < 0:
        fail("cannot find fs/proc/task_mmu.c hunk header in 6.6 patch")
    end = context.find("\n@@ ", index + len(header))
    if end < 0:
        end = len(context)
    segment = context[index:end]
    if "if (!vma_data_pages(vma))" in segment:
        context = context[:index] + segment.replace(
            "if (!vma_data_pages(vma))", "if (!vma_pages(vma))", 1
        ) + context[end:]
        print("[susfs] OKI context fixup: fs/proc/task_mmu.c vma_pages")
    return context


def fix_6_12(context: str) -> str:
    # 6.12 mapping is present for completeness; no OnePlus 6.12 tree has been
    # validated for SUSFS with this workflow yet, so apply upstream as-is.
    print("[susfs] 6.12 mapping: applying upstream SUSFS patch without OKI context fixups")
    return context


FIXERS = {"6.1": fix_6_1, "6.6": fix_6_6, "6.12": fix_6_12}


def run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    print(f"[susfs] $ {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.returncode != 0:
        fail(f"command failed ({result.returncode}): {' '.join(cmd)}")
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True, choices=sorted(PATCH_MAP))
    parser.add_argument("--common", required=True, type=Path, help="OnePlus kernel_platform/common")
    parser.add_argument("--susfs", required=True, type=Path, help="susfs4ksu checkout")
    parser.add_argument("--fixed-patch", type=Path, default=None)
    args = parser.parse_args()

    common = args.common.resolve()
    susfs = args.susfs.resolve()
    if not common.is_dir():
        fail(f"kernel common tree not found: {common}")

    patch_file = susfs / "kernel_patches" / PATCH_MAP[args.version]
    if not patch_file.is_file():
        fail(f"upstream SUSFS patch not found: {patch_file}")

    header = susfs / "kernel_patches/include/linux/susfs.h"
    version_text = ""
    if header.is_file():
        for line in header.read_text(encoding="utf-8").splitlines():
            if "SUSFS_VERSION" in line:
                version_text = line.strip()
                break
    print(f"[susfs] {version_text or 'unknown SUSFS version'} patch={patch_file.name}")

    fixed_text = FIXERS[args.version](patch_file.read_text(encoding="utf-8"))
    fixed_path = args.fixed_patch or Path(tempfile.gettempdir()) / f"abk-susfs-{args.version}-fixed.patch"
    fixed_path.write_text(fixed_text, encoding="utf-8")
    print(f"[susfs] OKI-adjusted patch ready: {fixed_path}")

    # Install the SUSFS provider files the patch expects to find in the tree.
    (common / "include/linux").mkdir(parents=True, exist_ok=True)
    for src in sorted((susfs / "kernel_patches/fs").glob("*")):
        if src.is_file():
            shutil.copy2(src, common / "fs" / src.name)
            print(f"[susfs] copied fs/{src.name}")
    for src in sorted((susfs / "kernel_patches/include/linux").glob("*")):
        if src.is_file():
            shutil.copy2(src, common / "include/linux" / src.name)
            print(f"[susfs] copied include/linux/{src.name}")

    # Verify the patch applies cleanly before touching the worktree, then apply.
    run(["git", "apply", "--check", str(fixed_path)], cwd=common)
    run(["git", "apply", "--stat", str(fixed_path)], cwd=common)
    run(["git", "apply", "--verbose", str(fixed_path)], cwd=common)

    # Upstream kernel/reboot.c hunk returns non-zero for ordinary (non-KSU)
    # reboot magic numbers; reset ret at orig_flow so normal reboot commands
    # are not affected.
    reboot_c = common / "kernel/reboot.c"
    if reboot_c.is_file():
        text = reboot_c.read_text(encoding="utf-8")
        old = """#ifdef CONFIG_KSU_SUSFS
\tret = ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);
\tif (ret) {
\t\tgoto orig_flow;
\t}
\treturn ret;
orig_flow:
#endif
"""
        new = """#ifdef CONFIG_KSU_SUSFS
\tret = ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);
\tif (ret) {
\t\tgoto orig_flow;
\t}
\treturn ret;
orig_flow:
\t/* ABK: SUSFS hook returns non-zero for non-KSU magics; keep normal reboot. */
\tret = 0;
#endif
"""
        if old in text:
            reboot_c.write_text(text.replace(old, new, 1), encoding="utf-8")
            print("[susfs] fixed kernel/reboot.c orig_flow return handling")
        elif "orig_flow:\n\t/* ABK:" in text:
            print("[susfs] kernel/reboot.c orig_flow fixup already present")

    for required in ("fs/susfs.c", "include/linux/susfs.h", "include/linux/susfs_def.h"):
        if not (common / required).is_file():
            fail(f"missing expected SUSFS file after apply: {common / required}")
    result = subprocess.run(
        ["git", "apply", "--numstat", str(fixed_path)],
        cwd=common, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    changed = [line for line in result.stdout.splitlines() if line.strip()]
    print(f"[susfs] upstream patch applied cleanly to {common} ({len(changed)} files changed)")


if __name__ == "__main__":
    main()
