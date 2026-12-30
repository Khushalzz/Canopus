/* Genuine i386 PE32 (32-bit x86 Windows console executable) assembled with:
 *   x86_64-w64-mingw32-as --32 pe32_m6.s -o pe32_m6.o
 *   x86_64-w64-mingw32-ld -m i386pe -e _mainCRTStartup --subsystem console pe32_m6.o -o pe32_m6.exe
 *
 * Exercises 32-bit cdecl, stdcall (ret $8), fastcall (ecx/edx + stack, ret $4),
 * indirect function-pointer callback (call *%eax), stack frame/flags, and
 * deterministic exit status returned in %eax (expected: 77 = 0x4d).
 */
    .text
    .globl _mainCRTStartup

/* cdecl: int add_cdecl(int a, int b, int c) -> a + b*2 + c */
add_cdecl:
    pushl   %ebp
    movl    %esp, %ebp
    movl    8(%ebp), %eax       /* a */
    movl    12(%ebp), %edx      /* b */
    addl    %edx, %edx          /* b*2 */
    addl    %edx, %eax
    addl    16(%ebp), %eax      /* + c */
    popl    %ebp
    ret

/* stdcall: int mul_stdcall(int a, int b) -> (a * b) + 3, callee pops 8 bytes */
mul_stdcall:
    pushl   %ebp
    movl    %esp, %ebp
    movl    8(%ebp), %eax
    imull   12(%ebp), %eax
    addl    $3, %eax
    popl    %ebp
    ret     $8

/* fastcall: int mix_fastcall(ecx=a, edx=b, [esp+4]=c) -> (a ^ b) + c, callee pops 4 bytes */
mix_fastcall:
    movl    %ecx, %eax
    xorl    %edx, %eax
    addl    4(%esp), %eax
    ret     $4

/* indirect callback target (cdecl): int cb_adjust(int x) -> (x > 50) ? (x - 10) : (x + 10) */
cb_adjust:
    movl    4(%esp), %eax
    cmpl    $50, %eax
    jle     .L_small
    subl    $10, %eax
    ret
.L_small:
    addl    $10, %eax
    ret

_mainCRTStartup:
    pushl   %ebp
    movl    %esp, %ebp
    pushl   %ebx
    pushl   %esi

    /* 1. cdecl: add_cdecl(10, 12, 5) = 10 + 24 + 5 = 39 */
    pushl   $5
    pushl   $12
    pushl   $10
    call    add_cdecl
    addl    $12, %esp
    movl    %eax, %ebx          /* ebx = 39 */

    /* 2. stdcall: mul_stdcall(4, 7) = 28 + 3 = 31 */
    pushl   $7
    pushl   $4
    call    mul_stdcall
    addl    %eax, %ebx          /* ebx = 39 + 31 = 70 */

    /* 3. fastcall: mix_fastcall(ecx=15, edx=6, stack=8) = (15^6) + 8 = 9 + 8 = 17 */
    movl    $15, %ecx
    movl    $6, %edx
    pushl   $8
    call    mix_fastcall
    addl    %eax, %ebx          /* ebx = 70 + 17 = 87 */

    /* 4. indirect callback via function pointer table in .data: cb_adjust(87) = 77 */
    movl    cb_ptr, %eax
    pushl   %ebx
    call    *%eax
    addl    $4, %esp            /* eax = 77 (0x4d) */

    popl    %esi
    popl    %ebx
    popl    %ebp
    ret

    .data
    .align 4
cb_ptr:
    .long   cb_adjust
