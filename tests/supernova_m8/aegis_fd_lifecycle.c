#include <stdint.h>

static inline int64_t sc6(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5) {
    register int64_t rax __asm__("rax") = nr;
    register int64_t rdi __asm__("rdi") = a0;
    register int64_t rsi __asm__("rsi") = a1;
    register int64_t rdx __asm__("rdx") = a2;
    register int64_t r10 __asm__("r10") = a3;
    register int64_t r8  __asm__("r8")  = a4;
    register int64_t r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall" : "+a"(rax) : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return rax;
}

static void w_str(const char *s) {
    int64_t n = 0;
    while (s[n]) n++;
    sc6(1, 1, (int64_t)s, n, 0, 0, 0);
}

static void w_num(int64_t v) {
    char buf[32];
    int i = 0;
    if (v < 0) { w_str("-"); v = -v; }
    if (v == 0) { w_str("0"); return; }
    while (v > 0) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) { char c = buf[--i]; sc6(1, 1, (int64_t)&c, 1, 0, 0, 0); }
}

void _start(void) {
    /* 1. Open RW file, write ABCDEFGH, seek to 2 */
    int64_t fd1 = sc6(257, -100, (int64_t)"data.txt", 0100 | 01000 | 2, 0644, 0, 0);
    sc6(1, fd1, (int64_t)"ABCDEFGH", 8, 0, 0, 0);
    sc6(8, fd1, 2, 0, 0, 0, 0); /* lseek SEEK_SET 2 */

    /* 2. dup -> shared offset */
    int64_t fd2 = sc6(32, fd1, 0, 0, 0, 0, 0);
    char b2[3] = {0, 0, 0};
    sc6(0, fd2, (int64_t)b2, 2, 0, 0, 0);
    int64_t off_after = sc6(8, fd1, 0, 1, 0, 0, 0); /* SEEK_CUR */

    /* 3. Per-FD CLOEXEC independence */
    sc6(72, fd1, 2, 1, 0, 0, 0); /* F_SETFD(fd1, 1) */
    int64_t clx1 = sc6(72, fd1, 1, 0, 0, 0, 0);
    int64_t clx2 = sc6(72, fd2, 1, 0, 0, 0, 0);

    /* 4. dup2(fd1, 12), dup3(fd1, 13, O_CLOEXEC), dup3(13, 13, 0)==-EINVAL, F_DUPFD_CLOEXEC(>=20) */
    int64_t d2 = sc6(33, fd1, 12, 0, 0, 0, 0);
    int64_t d3 = sc6(292, fd1, 13, 02000000, 0, 0, 0);
    int64_t d3_same = sc6(292, 13, 13, 0, 0, 0, 0);
    int64_t clx12 = sc6(72, 12, 1, 0, 0, 0, 0);
    int64_t clx13 = sc6(72, 13, 1, 0, 0, 0, 0);
    int64_t fdup = sc6(72, fd1, 1030, 20, 0, 0, 0);
    int64_t clxf = sc6(72, fdup, 1, 0, 0, 0, 0);

    /* 5. Close fd1 & fd2 -> refcount survives on fd 12 */
    sc6(3, fd1, 0, 0, 0, 0, 0);
    sc6(3, fd2, 0, 0, 0, 0, 0);
    char b3[3] = {0, 0, 0};
    sc6(0, 12, (int64_t)b3, 2, 0, 0, 0);

    /* 6. pread64 / pwrite64 preserve offset; ftruncate works on RW OFD */
    char pb[3] = {0, 0, 0};
    sc6(17, 12, (int64_t)pb, 2, 0, 0, 0);
    sc6(18, 12, (int64_t)"XY", 2, 0, 0, 0);
    int64_t off_stay = sc6(8, 12, 0, 1, 0, 0, 0);
    int64_t ftr_rw = sc6(77, 12, 6, 0, 0, 0, 0);

    /* 7. RO sentinel capability enforcement */
    int64_t rofd = sc6(257, -100, (int64_t)"ro_sentinel.txt", 0, 0, 0, 0);
    int64_t ro_w = sc6(1, rofd, (int64_t)"Z", 1, 0, 0, 0);
    int64_t ro_pw = sc6(18, rofd, (int64_t)"Z", 1, 0, 0, 0);
    int64_t ro_tr = sc6(77, rofd, 0, 0, 0, 0, 0);
    int64_t ro_mm_shw = sc6(9, 0, 4096, 3, 1, rofd, 0); /* PROT_READ|PROT_WRITE, MAP_SHARED */
    int64_t ro_mm_pr = sc6(9, 0, 4096, 1, 2, rofd, 0);  /* PROT_READ, MAP_PRIVATE */
    char mm_c = (ro_mm_pr > 0) ? *(volatile char *)(uintptr_t)ro_mm_pr : '?';

    /* 8. VFS access / faccessat */
    int64_t acc_ok = sc6(21, (int64_t)"ro_sentinel.txt", 0, 0, 0, 0, 0);
    int64_t acc_miss = sc6(21, (int64_t)"no_such_file_m8", 0, 0, 0, 0, 0);
    int64_t acc_trav = sc6(21, (int64_t)"../etc/passwd", 0, 0, 0, 0, 0);
    int64_t acc_abs = sc6(269, -100, (int64_t)"/etc/passwd", 0, 0, 0, 0);

    w_str("SHARED="); w_str(b2); w_str(","); w_num(off_after);
    w_str(" CLX="); w_num(clx1); w_str(","); w_num(clx2); w_str(","); w_num(clx12); w_str(","); w_num(clx13); w_str(","); w_num(clxf);
    w_str(" DUP="); w_num(d2); w_str(","); w_num(d3); w_str(","); w_num(d3_same); w_str(","); w_num(fdup >= 20 ? 1 : 0);
    w_str(" SURV="); w_str(b3); w_str(" PREAD="); w_str(pb); w_str(" STAY="); w_num(off_stay); w_str(" FTR="); w_num(ftr_rw);
    w_str(" RO="); w_num(ro_w); w_str(","); w_num(ro_pw); w_str(","); w_num(ro_tr); w_str(","); w_num(ro_mm_shw);
    w_str(" MM="); sc6(1, 1, (int64_t)&mm_c, 1, 0, 0, 0);
    w_str(" ACC="); w_num(acc_ok); w_str(","); w_num(acc_miss); w_str(","); w_num(acc_trav); w_str(","); w_num(acc_abs);
    w_str("\n");

    sc6(3, 12, 0, 0, 0, 0, 0);
    sc6(3, 13, 0, 0, 0, 0, 0);
    sc6(3, fdup, 0, 0, 0, 0, 0);
    sc6(3, rofd, 0, 0, 0, 0, 0);
    sc6(60, 0, 0, 0, 0, 0, 0);
}
