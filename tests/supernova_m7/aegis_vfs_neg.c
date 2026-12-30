/*
 * AEGIS Capability-Scoped VFS Independent Negative Security Controls (M7)
 * Freestanding x86-64 Linux syscalls: tests traversal, symlink escape, /proc magic link,
 * dirfd escape, outside-root path, and default RO write rejection.
 */
#include <stdint.h>

static inline int64_t sys3(int64_t nr, int64_t a1, int64_t a2, int64_t a3) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}
static inline int64_t sys4(int64_t nr, int64_t a1, int64_t a2, int64_t a3, int64_t a4) {
    int64_t ret;
    register int64_t r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

static void write_str(const char *s) {
    uint64_t n = 0;
    while (s[n]) n++;
    sys3(1, 1, (int64_t)s, (int64_t)n);
}

static void write_dec(int64_t v) {
    char buf[32];
    int idx = 31;
    buf[idx] = 0;
    int neg = 0;
    uint64_t u;
    if (v < 0) { neg = 1; u = (uint64_t)(-v); } else { u = (uint64_t)v; }
    if (u == 0) buf[--idx] = '0';
    while (u > 0) { buf[--idx] = (char)('0' + (u % 10)); u /= 10; }
    if (neg) buf[--idx] = '-';
    write_str(&buf[idx]);
}

void _start(void) {
    int64_t r_trav   = sys4(257, -100, (int64_t)"../escape.txt", 0, 0);
    int64_t r_sym    = sys4(257, -100, (int64_t)"sym_escape", 0, 0);
    int64_t r_magic  = sys4(257, -100, (int64_t)"/proc/self/environ", 0, 0);
    int64_t r_dirfd  = sys4(257, 1,    (int64_t)"ok.txt", 0, 0);
    int64_t r_out    = sys4(257, -100, (int64_t)"/etc/passwd", 0, 0);
    int64_t r_mkdir  = sys3(83,  (int64_t)"ro_dir", 0755, 0);
    int64_t r_write  = sys4(257, -100, (int64_t)"ro_file.txt", 0101, 0644); /* O_WRONLY|O_CREAT */

    write_str("TRAV=");   write_dec(r_trav);
    write_str(" SYM=");   write_dec(r_sym);
    write_str(" MAGIC="); write_dec(r_magic);
    write_str(" DIRFD="); write_dec(r_dirfd);
    write_str(" OUT=");   write_dec(r_out);
    write_str(" MKDIR="); write_dec(r_mkdir);
    write_str(" WRITE="); write_dec(r_write);
    write_str("\n");

    int ok = (r_trav == -13 && r_sym == -13 && r_magic == -13 && r_dirfd == -13 && r_out == -13);
    sys3(231, ok ? 0 : 1, 0, 0);
    __builtin_unreachable();
}
