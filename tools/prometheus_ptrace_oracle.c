/* PROMETHEUS M8: Native x86-64 PTRACE_TRACEME + PTRACE_SINGLESTEP Oracle.
 * Traces an unmodified freestanding x86-64 ELF binary and records matched
 * guest-PC checkpoints with GPRs, arithmetic RFLAGS (CF|PF|AF|ZF|SF|OF),
 * normalized stack offset (rsp - entry_rsp), and FNV-1a digest of a watched
 * guest memory window.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static uint64_t hash_tracee_mem(pid_t pid, uint64_t addr, uint64_t len) {
    uint64_t h = 14695981039346656037ULL;
    if (!addr || !len) return h;
    for (uint64_t off = 0; off < len; off += 8) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(addr + off), NULL);
        if (errno != 0) break;
        uint64_t u = (uint64_t)word;
        uint64_t rem = len - off;
        if (rem > 8) rem = 8;
        for (uint64_t b = 0; b < rem; b++) {
            h ^= (u >> (b * 8)) & 0xffULL;
            h *= 1099511628211ULL;
        }
    }
    return h;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <elf_path> <pc1,pc2,...> <mem_va:mem_len> [out.jsonl]\n", argv[0]);
        return 2;
    }
    const char *elf_path = argv[1];
    uint64_t pcs[64];
    int pc_count = 0;
    {
        const char *p = argv[2];
        while (*p && pc_count < 64) {
            while (*p == ',' || *p == ' ') p++;
            if (!*p) break;
            char *end = NULL;
            uint64_t v = strtoull(p, &end, 0);
            if (end == p) break;
            pcs[pc_count++] = v;
            p = end;
        }
    }
    uint64_t mem_va = 0, mem_len = 0;
    {
        char *colon = strchr(argv[3], ':');
        if (colon) {
            mem_va = strtoull(argv[3], NULL, 0);
            mem_len = strtoull(colon + 1, NULL, 0);
        }
    }
    FILE *out = (argc >= 5) ? fopen(argv[4], "w") : stdout;
    if (!out) { perror("fopen"); return 3; }

    pid_t pid = fork();
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(120);
        char *child_argv[] = { (char *)elf_path, NULL };
        execv(elf_path, child_argv);
        _exit(121);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
        fprintf(stderr, "initial waitpid failed\n");
        return 4;
    }

    uint64_t entry_rsp = 0;
    int has_entry_rsp = 0;
    uint64_t seq = 0;
    uint64_t steps = 0;
    const uint64_t k_max_steps = 500000ULL;

    while (steps < k_max_steps) {
        struct user_regs_struct r;
        if (ptrace(PTRACE_GETREGS, pid, NULL, &r) != 0) break;
        uint64_t rip = (uint64_t)r.rip;
        int hit = 0;
        for (int i = 0; i < pc_count; i++) {
            if (pcs[i] == rip) { hit = 1; break; }
        }
        if (hit) {
            if (!has_entry_rsp) {
                entry_rsp = (uint64_t)r.rsp;
                has_entry_rsp = 1;
            }
            int64_t rsp_off = (int64_t)((uint64_t)r.rsp - entry_rsp);
            uint32_t rflags = (uint32_t)(r.eflags & 0x8d5ULL);
            uint64_t mem_fnv = hash_tracee_mem(pid, mem_va, mem_len);
            fprintf(out,
                "{\"seq\":%llu,\"pc\":\"0x%llx\",\"rsp_off\":%lld,\"rflags\":%u,\"flag_def\":2261,\"mem_fnv\":\"0x%016llx\","
                "\"regs\":{\"rax\":\"0x%016llx\",\"rbx\":\"0x%016llx\",\"rcx\":\"0x%016llx\",\"rdx\":\"0x%016llx\","
                "\"rsi\":\"0x%016llx\",\"rdi\":\"0x%016llx\",\"rbp\":\"0x%016llx\","
                "\"r8\":\"0x%016llx\",\"r9\":\"0x%016llx\",\"r10\":\"0x%016llx\",\"r11\":\"0x%016llx\","
                "\"r12\":\"0x%016llx\",\"r13\":\"0x%016llx\",\"r14\":\"0x%016llx\",\"r15\":\"0x%016llx\"}}\n",
                (unsigned long long)seq++, (unsigned long long)rip, (long long)rsp_off, rflags, (unsigned long long)mem_fnv,
                (unsigned long long)r.rax, (unsigned long long)r.rbx, (unsigned long long)r.rcx, (unsigned long long)r.rdx,
                (unsigned long long)r.rsi, (unsigned long long)r.rdi, (unsigned long long)r.rbp,
                (unsigned long long)r.r8, (unsigned long long)r.r9, (unsigned long long)r.r10, (unsigned long long)r.r11,
                (unsigned long long)r.r12, (unsigned long long)r.r13, (unsigned long long)r.r14, (unsigned long long)r.r15);
        }
        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) != 0) break;
        if (waitpid(pid, &status, 0) < 0) break;
        if (WIFEXITED(status) || WIFSIGNALED(status)) break;
        steps++;
    }
    if (out != stdout) fclose(out);
    int exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    fprintf(stderr, "PTRACE_ORACLE_DONE steps=%llu checkpoints=%llu exit_code=%d\n",
            (unsigned long long)steps, (unsigned long long)seq, exit_code);
    return 0;
}
