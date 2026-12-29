//! ARM64 implementations of the existing bounded virtual Linux policies.
//! These are guest-local models, not host TLS/VM/file-system passthrough.
pub fn arity(service: &str) -> Option<usize> {
    match service {
        "getpid" => Some(0),
        "set_tid_address" | "close" | "brk" => Some(1),
        "arch_prctl" | "munmap" | "fstat" | "clock_gettime" => Some(2),
        "sched_getaffinity" | "writev_stdio" | "poll_stdio" | "open_denied" | "open"
        | "ioctl_nontty" | "futex_wait_private" | "futex_wake_private" | "lseek" | "readv" => {
            Some(3)
        }
        "openat" | "rt_sigaction" | "rt_sigprocmask" => Some(4),
        "mmap_anon" => Some(6),
        // Raw Linux syscall bridge (legacy asm path): nr + 5 argument registers.
        "linux_raw" => Some(7),
        _ => None,
    }
}
pub const ARENA_BASE: u64 = 0x0000_6000_0000_0000;
pub const ARENA_SIZE: u64 = 16 * 1024 * 1024;

pub fn helpers() -> &'static str {
    r#"
.service_open_denied:
mov x0, #-13
ret
.service_ioctl_nontty:
cmp x0, #2
b.ls .ioctl_fd_ok
cmp x0, #18
b.hi .ioctl_badfd
sub x4, x0, #3
adrp x5, .guest_fds
add x5, x5, :lo12:.guest_fds
ldr w4, [x5, x4, lsl #2]
cbz w4, .ioctl_badfd
.ioctl_fd_ok:
mov x3, #0x5413
cmp x1, x3
b.ne .ioctl_invalid
mov x0, #-25
ret
.ioctl_badfd:
mov x0, #-9
ret
.ioctl_invalid:
mov x0, #-22
ret
.service_mmap_anon:
cbnz x5, .mmap_invalid
cmp x2, #3
b.ne .mmap_invalid
cmp x3, #0x22
b.ne .mmap_invalid
cmn x4, #1
b.ne .mmap_invalid
cbz x1, .mmap_invalid
mov x3, #0x1000000
cmp x1, x3
b.hi .mmap_invalid
add x1, x1, #4095
and x1, x1, #-4096
add x4, x28, x1
cmp x4, x3
b.hi .mmap_full
movz x0, #0x6000, lsl #32
add x0, x0, x28
adrp x5, .arena_ends
add x5, x5, :lo12:.arena_ends
lsr x6, x28, #12
lsr x7, x4, #12
.mmap_mark_page:
str w4, [x5, x6, lsl #2]
add x6, x6, #1
cmp x6, x7
b.lo .mmap_mark_page
mov x28, x4
ret
.mmap_invalid:
mov x0, #-22
ret
.mmap_full:
mov x0, #-12
ret
.service_munmap:
// Convert to arena offsets and validate before changing any page.
// Both operands are bounded by 16 MiB before rounding or addition.
movz x3, #0x6000, lsl #32
subs x0, x0, x3
b.lo .mmap_invalid
tst x0, #4095
b.ne .mmap_invalid
mov x3, #0x1000000
cmp x0, x3
b.hs .mmap_invalid
cbz x1, .mmap_invalid
cmp x1, x3
b.hi .mmap_invalid
add x1, x1, #4095
and x1, x1, #-4096
add x2, x0, x1
cmp x2, x3
b.hi .mmap_invalid
adrp x5, .arena_ends
add x5, x5, :lo12:.arena_ends
lsr x6, x0, #12
lsr x7, x2, #12
// Any left fragment must end at the new hole, including accesses
// starting several pages earlier. Stop at a gap or an older allocation.
mov x4, x6
.munmap_trim:
cbz x4, .munmap_clear
sub x4, x4, #1
ldr w3, [x5, x4, lsl #2]
cmp x3, x0
b.ls .munmap_clear
str w0, [x5, x4, lsl #2]
b .munmap_trim
// Holes are valid. Right fragments retain their old exclusive ends.
// Keep the allocation high-water mark x28 monotone.
.munmap_clear:
str wzr, [x5, x6, lsl #2]
add x6, x6, #1
cmp x6, x7
b.lo .munmap_clear
mov x0, #0
ret
.service_arch_prctl:
str x30, [sp, #-16]!
mov x12, x1
mov x3, #0x1002
cmp x0, x3
b.eq .tls_set
mov x3, #0x1003
cmp x0, x3
b.ne .tls_invalid
adds x3, x1, #7
b.cs .tls_fault
lsr x3, x3, #47
cbnz x3, .tls_fault
mov x0, x1
mov x1, #8
bl .map_probe_write
cbz x0, .tls_fault
mov x0, x12
mov x1, #8
bl .map_write
str x26, [x0]
mov x0, #0
b .tls_return
.tls_set:
lsr x3, x12, #47
cbnz x3, .tls_invalid
cbz x12, .tls_commit
mov x0, x12
mov x1, #1
bl .map_probe_read
cbz x0, .tls_fault
.tls_commit:
mov x26, x12
mov x0, #0
b .tls_return
.tls_invalid:
mov x0, #-22
b .tls_return
.tls_fault:
mov x0, #-14
.tls_return:
ldr x30, [sp], #16
ret
.service_set_tid_address:
str x30, [sp, #-16]!
mov x12, x0
adds x3, x0, #3
b.cs .tid_fault
lsr x3, x3, #47
cbnz x3, .tid_fault
cbz x0, .tid_commit
mov x1, #4
bl .map_probe_write
cbz x0, .tid_fault
.tid_commit:
mov x27, x12
mov x0, #1
b .tid_return
.tid_fault:
mov x0, #-14
.tid_return:
ldr x30, [sp], #16
ret
.service_sched_getaffinity:
// Single virtual CPU for the current guest task. The raw syscall returns
// the length of the mask written. Never inspect host scheduling state.
cbnz x0, .affinity_invalid
cmp x1, #8
b.lo .affinity_invalid
tst x1, #7
b.ne .affinity_invalid
str x30, [sp, #-16]!
mov x12, x2
mov x0, x12
mov x1, #8
bl .map_probe_write
cbz x0, .affinity_fault
mov x0, x12
mov x1, #8
bl .map_write
mov x1, #1
str x1, [x0]
mov x0, #8
b .affinity_return
.affinity_fault:
mov x0, #-14
.affinity_return:
ldr x30, [sp], #16
ret
.affinity_invalid:
mov x0, #-22
ret
.service_futex_wait_private:
// Linux argument order: address, FUTEX_WAIT_PRIVATE, expected.
// Only a nonblocking mismatch can complete in the single-thread model.
cmp x1, #128
b.ne .fault
tst x0, #3
b.ne .fault
str x30, [sp, #-16]!
mov w12, w2
mov x1, #4
bl .map_read
ldr w3, [x0]
cmp w3, w12
b.eq .fault
mov x0, #-11
ldr x30, [sp], #16
ret
.service_writev_stdio:
// Validate the whole request before a single host writev. 16 host iovecs
// occupy sp..sp+255. No guest pointer is ever forwarded to the kernel.
cmp x0, #1
b.lo .writev_bad_fd
cmp x0, #2
b.hi .writev_bad_fd
cmp x2, #16
b.hi .writev_bad_count
cbz x2, .writev_empty
sub sp, sp, #272
str x30, [sp, #256]
mov x12, x0
mov x13, x1
lsl x14, x2, #4
mov x0, x13
mov x1, x14
bl .map_probe_read
cbz x0, .writev_fault
mov x0, x13
mov x1, x14
bl .map_read
mov x13, x0
mov x15, #0
mov x16, #0
.writev_sum:
ldr x1, [x13, #8]
adds x15, x15, x1
b.cs .writev_invalid
cmp x15, #0x400000
b.hi .writev_invalid
add x13, x13, #16
add x16, x16, #16
cmp x16, x14
b.lo .writev_sum
sub x13, x13, x14
mov x16, #0
.writev_probe:
add x3, x13, x16
ldp x0, x1, [x3]
cbz x1, .writev_next
bl .map_probe_read
cbz x0, .writev_fault
.writev_next:
add x16, x16, #16
cmp x16, x14
b.lo .writev_probe
mov x16, #0
.writev_map:
add x3, x13, x16
ldp x0, x1, [x3]
cbnz x1, .writev_nonempty
mov x0, #0
b .writev_save
.writev_nonempty:
bl .map_read
.writev_save:
add x3, sp, x16
stp x0, x1, [x3]
add x16, x16, #16
cmp x16, x14
b.lo .writev_map
add x3, x23, x15
cmp x3, #0x400000
b.hi .writev_budget
mov x0, x12
mov x1, sp
lsr x2, x14, #4
mov x8, #66
svc #0
cmp x0, x15
b.ne .fault
add x23, x23, x0
b .writev_return
.writev_fault:
mov x0, #-14
b .writev_return
.writev_invalid:
mov x0, #-22
b .writev_return
.writev_budget:
mov x0, #-12
.writev_return:
ldr x30, [sp, #256]
add sp, sp, #272
ret
.writev_bad_fd:
mov x0, #-9
ret
.writev_bad_count:
mov x0, #-22
ret
.writev_empty:
mov x0, #0
ret
.service_readv:
// Bounded guest readv over stdin (fd 0) or checked --allow-dir guest fds (3..=18).
cbz x0, .readv_fd_ready
cmp x0, #3
b.lo .readv_bad_fd
cmp x0, #18
b.hi .readv_bad_fd
sub x4, x0, #3
adrp x5, .guest_fds
add x5, x5, :lo12:.guest_fds
ldr w0, [x5, x4, lsl #2]
cbz w0, .readv_bad_fd
sub x0, x0, #1
.readv_fd_ready:
cmp x2, #16
b.hi .readv_bad_count
cbz x2, .readv_empty
sub sp, sp, #272
str x30, [sp, #256]
mov x12, x0
mov x13, x1
lsl x14, x2, #4
mov x0, x13
mov x1, x14
bl .map_probe_read
cbz x0, .readv_fault
mov x0, x13
mov x1, x14
bl .map_read
mov x13, x0
mov x15, #0
mov x16, #0
.readv_sum:
ldr x1, [x13, #8]
adds x15, x15, x1
b.cs .readv_invalid
cmp x15, #0x400000
b.hi .readv_invalid
add x13, x13, #16
add x16, x16, #16
cmp x16, x14
b.lo .readv_sum
sub x13, x13, x14
mov x16, #0
.readv_probe:
add x3, x13, x16
ldp x0, x1, [x3]
cbnz x1, .readv_probe_nonempty
mov x0, #0
b .readv_save
.readv_probe_nonempty:
bl .map_probe_write
cbz x0, .readv_fault
.readv_save:
add x3, sp, x16
stp x0, x1, [x3]
add x16, x16, #16
cmp x16, x14
b.lo .readv_probe
mov x0, x12
mov x1, sp
lsr x2, x14, #4
mov x8, #65
svc #0
cmp x0, #0
b.le .readv_return
mov x17, x0
mov x15, x0
mov x16, #0
.readv_mark:
cbz x15, .readv_mark_done
add x3, x13, x16
ldp x0, x1, [x3]
cbz x1, .readv_mark_next
cmp x1, x15
csel x1, x1, x15, lo
sub x15, x15, x1
bl .map_write
.readv_mark_next:
add x16, x16, #16
cmp x16, x14
b.lo .readv_mark
.readv_mark_done:
mov x0, x17
b .readv_return
.readv_fault:
mov x0, #-14
b .readv_return
.readv_invalid:
mov x0, #-22
.readv_return:
ldr x30, [sp, #256]
add sp, sp, #272
ret
.readv_bad_fd:
mov x0, #-9
ret
.readv_bad_count:
mov x0, #-22
ret
.readv_empty:
mov x0, #0
ret
.service_poll_stdio:
str x30, [sp, #-16]!
cmp x1, #3
b.ne .poll_invalid
cbnz x2, .poll_invalid
mov x12, x0
mov x1, #24
bl .map_probe_write
cbz x0, .poll_fault
mov x13, x0
mov x14, #0
.poll_check:
add x0, x12, x14, lsl #3
mov x1, #6
bl .map_poll_read
cbz x0, .poll_fault
ldr w3, [x0]
cmp w3, w14
b.ne .poll_invalid
ldrh w3, [x0, #4]
cbnz w3, .poll_invalid
add x14, x14, #1
cmp x14, #3
b.lo .poll_check
// Validation is complete before any guest write.
mov x0, x12
mov x1, #24
bl .map_write
strh wzr, [x0, #6]
strh wzr, [x0, #14]
strh wzr, [x0, #22]
mov x0, #0
b .poll_return
.poll_fault:
mov x0, #-14
b .poll_return
.poll_invalid:
mov x0, #-22
.poll_return:
ldr x30, [sp], #16
ret
.service_close:
cmp x0, #2
b.ls .close_stdio_ok
cmp x0, #18
b.hi .close_badfd
sub x4, x0, #3
adrp x5, .guest_fds
add x5, x5, :lo12:.guest_fds
ldr w3, [x5, x4, lsl #2]
cbz w3, .close_badfd
str wzr, [x5, x4, lsl #2]
sub x0, x3, #1
mov x8, #57
svc #0
mov x0, #0
ret
.close_stdio_ok:
mov x0, #0
ret
.close_badfd:
mov x0, #-9
ret
.service_futex_wake_private:
cmp x1, #1
b.eq .futex_wake_ok
cmp x1, #129
b.ne .fault
.futex_wake_ok:
tst x0, #3
b.ne .fault
str x30, [sp, #-16]!
mov x1, #4
bl .map_read
mov x0, #0
ldr x30, [sp], #16
ret

.service_brk:
mov x0, #-12
ret
.service_linux_raw:
// x0 = guest (x86-64) syscall number, x1..x5 = a0..a4. Guest identities are
// translated here; the host kernel only ever sees AArch64 numbers.
cmp x0, #1
b.eq .lraw_write
cmp x0, #0
b.eq .lraw_read
cmp x0, #60
b.eq .lraw_exit
cmp x0, #231
b.eq .lraw_exit
mov x0, #-38
ret
.lraw_exit:
mov x0, x1
and x0, x0, #255
mov x8, #93
svc #0
brk #0
.lraw_write:
cmp x1, #1
b.lo .lraw_badfd
cmp x1, #2
b.hi .lraw_badfd
stp x30, x19, [sp, #-32]!
str x1, [sp, #16]
str x3, [sp, #24]
mov x0, x2
mov x1, x3
bl .map_read
mov x1, x0
ldr x0, [sp, #16]
ldr x2, [sp, #24]
mov x8, #64
svc #0
ldp x30, x19, [sp], #32
ret
.lraw_read:
cbnz x1, .lraw_badfd
stp x30, x19, [sp, #-32]!
str x3, [sp, #16]
mov x0, x2
mov x1, x3
bl .map_write
mov x1, x0
ldr x2, [sp, #16]
mov x0, xzr
mov x8, #63
svc #0
ldp x30, x19, [sp], #32
ret
.lraw_badfd:
mov x0, #-9
ret
.service_getpid:
mov x0, #1
ret
.service_rt_sigaction:
mov x0, #0
ret
.service_rt_sigprocmask:
mov x0, #0
ret
.service_clock_gettime:
// Allow CLOCK_REALTIME(0), CLOCK_MONOTONIC(1), CLOCK_PROCESS_CPUTIME_ID(2), CLOCK_THREAD_CPUTIME_ID(3)
cmp x0, #3
b.hi .clock_einval
str x30, [sp, #-32]!
str x0, [sp, #16]
mov x12, x1
mov x0, x12
mov x1, #16
bl .map_probe_write
cbz x0, .clock_efault
mov x0, x12
mov x1, #16
bl .map_write
mov x1, x0
ldr x0, [sp, #16]
mov x8, #113
svc #0
ldr x30, [sp], #32
ret
.clock_einval:
mov x0, #-22
ret
.clock_efault:
mov x0, #-14
ldr x30, [sp], #32
ret
.service_open:
// Wrapper: open(path, flags, mode) -> openat(AT_FDCWD=-100, path, flags, mode)
mov x3, x2
mov x2, x1
mov x1, x0
mov x0, #-100
b .service_openat
.service_openat:
// Checked read-only openat against compile-time .allowed_dirs_blob.
// x0=dirfd, x1=guest_path, x2=flags, x3=mode
cmn w0, #100
b.ne .openat_eacces
// Require O_RDONLY (flags & 3 == 0) and forbid O_CREAT(0x40)|O_TRUNC(0x200)|O_APPEND(0x400)
tst x2, #3
b.ne .openat_eacces
movz x4, #0x640
tst x2, x4
b.ne .openat_eacces
sub sp, sp, #544
str x30, [sp, #528]
mov x12, x1
mov x13, #0
.openat_copy:
cmp x13, #511
b.hs .openat_nametoolong
add x0, x12, x13
mov x1, #1
bl .map_probe_read
cbz x0, .openat_efault
ldrb w4, [x0]
strb w4, [sp, x13]
cbz w4, .openat_copied
add x13, x13, #1
b .openat_copy
.openat_copied:
// x13 = path_len; require non-empty absolute path starting with '/'
cbz x13, .openat_eacces_sp
ldrb w4, [sp]
cmp w4, #47
b.ne .openat_eacces_sp
// Reject any ".." path component
mov x14, #0
.openat_dotdot:
cmp x14, x13
b.hs .openat_check_dirs
ldrb w4, [sp, x14]
cmp w4, #46
b.ne .openat_dd_next
add x15, x14, #1
cmp x15, x13
b.hs .openat_dd_next
ldrb w5, [sp, x15]
cmp w5, #46
b.ne .openat_dd_next
// Check boundary before ".." (x14 == 0 or sp[x14-1] == '/')
cbz x14, .openat_dd_after
sub x16, x14, #1
ldrb w6, [sp, x16]
cmp w6, #47
b.ne .openat_dd_next
.openat_dd_after:
add x16, x14, #2
cmp x16, x13
b.eq .openat_eacces_sp
ldrb w6, [sp, x16]
cmp w6, #47
b.eq .openat_eacces_sp
.openat_dd_next:
add x14, x14, #1
b .openat_dotdot
.openat_check_dirs:
// Scan .allowed_dirs_blob: [u16 len][bytes...], terminated by len == 0
adrp x14, .allowed_dirs_blob
add x14, x14, :lo12:.allowed_dirs_blob
.openat_dir_loop:
ldrh w15, [x14], #2
cbz w15, .openat_eacces_sp
cmp x13, x15
b.lo .openat_dir_skip
mov x16, #0
.openat_dir_cmp:
cmp x16, x15
b.hs .openat_dir_prefix_ok
ldrb w4, [sp, x16]
ldrb w5, [x14, x16]
cmp w4, w5
b.ne .openat_dir_skip
add x16, x16, #1
b .openat_dir_cmp
.openat_dir_prefix_ok:
// Match if path_len == len, or path[len] == '/', or prefix is "/" (len == 1)
cmp x13, x15
b.eq .openat_dir_matched
cmp w15, #1
b.eq .openat_dir_matched
ldrb w4, [sp, x15]
cmp w4, #47
b.eq .openat_dir_matched
.openat_dir_skip:
add x14, x14, x15
b .openat_dir_loop
.openat_dir_matched:
// Allocate a free guest FD slot in 0..16
adrp x14, .guest_fds
add x14, x14, :lo12:.guest_fds
mov x15, #0
.openat_slot_loop:
cmp x15, #16
b.hs .openat_emfile
ldr w4, [x14, x15, lsl #2]
cbz w4, .openat_slot_found
add x15, x15, #1
b .openat_slot_loop
.openat_slot_found:
// Host openat(AT_FDCWD=-100, sp, O_RDONLY|O_CLOEXEC|O_NOFOLLOW=0xa0000, 0)
mov x0, #-100
mov x1, sp
movz x2, #0xa, lsl #16
mov x3, #0
mov x8, #56
svc #0
cmp x0, #0
b.lt .openat_done
add w4, w0, #1
str w4, [x14, x15, lsl #2]
add x0, x15, #3
b .openat_done
.openat_emfile:
mov x0, #-24
b .openat_done
.openat_nametoolong:
mov x0, #-36
b .openat_done
.openat_efault:
mov x0, #-14
b .openat_done
.openat_eacces_sp:
mov x0, #-13
.openat_done:
ldr x30, [sp, #528]
add sp, sp, #544
ret
.openat_eacces:
mov x0, #-13
ret
.service_lseek:
// x0=guest_fd, x1=offset, x2=whence
cmp x0, #2
b.ls .lseek_espipe
cmp x0, #18
b.hi .lseek_ebadf
cmp x2, #2
b.hi .lseek_einval
sub x4, x0, #3
adrp x5, .guest_fds
add x5, x5, :lo12:.guest_fds
ldr w3, [x5, x4, lsl #2]
cbz w3, .lseek_ebadf
sub x0, x3, #1
mov x8, #62
svc #0
ret
.lseek_espipe:
mov x0, #-29
ret
.lseek_ebadf:
mov x0, #-9
ret
.lseek_einval:
mov x0, #-22
ret
.service_fstat:
// x0=guest_fd, x1=guest_stat_buf (144 bytes x86-64 struct stat)
cmp x0, #2
b.ls .fstat_host_fd_ready
cmp x0, #18
b.hi .fstat_ebadf
sub x4, x0, #3
adrp x5, .guest_fds
add x5, x5, :lo12:.guest_fds
ldr w3, [x5, x4, lsl #2]
cbz w3, .fstat_ebadf
sub x0, x3, #1
.fstat_host_fd_ready:
sub sp, sp, #160
str x30, [sp, #144]
str x0, [sp, #136]
mov x12, x1
mov x0, x12
mov x1, #144
bl .map_probe_write
cbz x0, .fstat_efault
// Host aarch64 fstat(host_fd, sp) (syscall 80, 128-byte asm-generic struct stat)
ldr x0, [sp, #136]
mov x1, sp
mov x8, #80
svc #0
cmp x0, #0
b.lt .fstat_done
mov x0, x12
mov x1, #144
bl .map_write
mov x13, x0
// Zero 144 bytes first
mov x4, #0
.fstat_zero:
str xzr, [x13, x4]
add x4, x4, #8
cmp x4, #144
b.lo .fstat_zero
// Translate aarch64 struct stat (sp) -> x86-64 struct stat (x13)
ldr x4, [sp, #0]
str x4, [x13, #0]      // st_dev
ldr x4, [sp, #8]
str x4, [x13, #8]      // st_ino
ldr w4, [sp, #20]
str x4, [x13, #16]     // st_nlink (u32 -> u64)
ldr w4, [sp, #16]
str w4, [x13, #24]     // st_mode (u32)
ldr w4, [sp, #24]
str w4, [x13, #28]     // st_uid (u32)
ldr w4, [sp, #28]
str w4, [x13, #32]     // st_gid (u32)
ldr x4, [sp, #32]
str x4, [x13, #40]     // st_rdev (u64)
ldr x4, [sp, #48]
str x4, [x13, #48]     // st_size (i64)
ldrsw x4, [sp, #56]
str x4, [x13, #56]     // st_blksize (i32 -> i64)
ldr x4, [sp, #64]
str x4, [x13, #64]     // st_blocks (i64)
ldp x4, x5, [sp, #72]
stp x4, x5, [x13, #72] // st_atim
ldp x4, x5, [sp, #88]
stp x4, x5, [x13, #88] // st_mtim
ldp x4, x5, [sp, #104]
stp x4, x5, [x13, #104]// st_ctim
mov x0, #0
b .fstat_done
.fstat_efault:
mov x0, #-14
.fstat_done:
ldr x30, [sp, #144]
add sp, sp, #160
ret
.fstat_ebadf:
mov x0, #-9
ret
"#
}
