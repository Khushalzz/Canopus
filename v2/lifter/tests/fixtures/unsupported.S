.text
.globl _start
_start:
    # Privileged MSR access remains outside the modeled guest profile.
    xor %ecx,%ecx
    rdmsr
    mov $60,%eax
    xor %edi,%edi
    syscall
