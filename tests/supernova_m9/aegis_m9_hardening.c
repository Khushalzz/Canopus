/* M9 WS4 AEGIS Hardening Test (x86-64 guest -> AOT ARM64 & RV64):
 * Verifies:
 *   1. openat2 (RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS) confinement
 *   2. Shared-OFD dup2 atomic replacement + shared offset + mmap lifetime across close
 *   3. Symlink-to-outside rejection, .. traversal rejection, cross-root rename rejection
 *   4. Host sentinel outside CHIMERA_SANDBOX_RW_ROOT remains untouched
 */
#include <stdint.h>
#include <stddef.h>

static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8  __asm__("r8")  = a4;
    register long r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static void put_str(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    (void)sys6(1, 1, (long)s, (long)n, 0, 0, 0);
}

void _start(void) {
    int fails = 0;
    const long AT_FDCWD = -100;
    const long O_RDWR = 2, O_CREAT = 64, O_TRUNC = 512;

    /* 1. Positive: create file inside scratch root, dup2, shared offset, mmap survives close */
    long fd1 = sys6(257 /* openat */, AT_FDCWD, (long)"data.bin", O_RDWR | O_CREAT | O_TRUNC, 0644, 0, 0);
    if (fd1 < 0) { put_str("FAIL open_rw\n"); fails++; }
    else {
        long w1 = sys6(1 /* write */, fd1, (long)"ABCD", 4, 0, 0, 0);
        long fd2 = sys6(33 /* dup2 */, fd1, 12, 0, 0, 0, 0);
        long w2 = sys6(1 /* write */, fd2, (long)"EFGH", 4, 0, 0, 0);
        long pos = sys6(8 /* lseek */, fd1, 0, 1 /* SEEK_CUR */, 0, 0, 0);
        /* mmap shared/private read of fd1 then close fd1 & fd2 */
        long mp = sys6(9 /* mmap */, 0, 4096, 1 /* PROT_READ */, 2 /* MAP_PRIVATE */, fd1, 0);
        (void)sys6(3 /* close */, fd1, 0, 0, 0, 0, 0);
        (void)sys6(3 /* close */, fd2, 0, 0, 0, 0, 0);
        int mmap_ok = 0;
        if (mp > 0) {
            const char *p = (const char *)mp;
            mmap_ok = (p[0]=='A' && p[1]=='B' && p[4]=='E' && p[7]=='H');
        }
        if (w1 == 4 && w2 == 4 && pos == 8 && mmap_ok) {
            put_str("PASS shared_ofd_dup2_mmap_lifetime\n");
        } else {
            put_str("FAIL shared_ofd_dup2_mmap_lifetime\n");
            fails++;
        }
    }

    /* 2. Negative: symlink to outside sentinel MUST fail closed */
    long fd_sym = sys6(257, AT_FDCWD, (long)"escape_link/sentinel.txt", 0 /* O_RDONLY */, 0, 0, 0);
    if (fd_sym < 0) put_str("PASS symlink_escape_rejected\n");
    else { put_str("FAIL symlink_escape_rejected\n"); fails++; }

    /* 3. Negative: .. traversal MUST fail closed */
    long fd_dot = sys6(257, AT_FDCWD, (long)"../sentinel.txt", O_RDWR, 0, 0, 0);
    if (fd_dot < 0) put_str("PASS dotdot_traversal_rejected\n");
    else { put_str("FAIL dotdot_traversal_rejected\n"); fails++; }

    /* 4. Negative: cross-root rename escape MUST fail closed */
    long rn = sys6(264 /* renameat */, AT_FDCWD, (long)"data.bin", AT_FDCWD, (long)"../escaped.bin", 0, 0);
    if (rn < 0) put_str("PASS cross_root_rename_rejected\n");
    else { put_str("FAIL cross_root_rename_rejected\n"); fails++; }

    /* 5. Negative: /proc/self/root magic link MUST fail closed */
    long fm = sys6(257, AT_FDCWD, (long)"/proc/self/root/etc/passwd", 0, 0, 0, 0);
    if (fm < 0) put_str("PASS magic_link_rejected\n");
    else { put_str("FAIL magic_link_rejected\n"); fails++; }

    sys6(231, fails == 0 ? 0 : 1, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
