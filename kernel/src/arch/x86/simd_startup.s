.text
.code64
.globl kernel_pe_entry
kernel_pe_entry:
    lea r11, [rip + {bsp}]
    jmp .Lsimd_init
.globl ap_simd_entry
ap_simd_entry:
    lea r11, [rip + {ap}]
.Lsimd_init:
    cli
    cld
    mov r8, rcx
    mov r9, rbx
    mov eax, 0x80000000
    cpuid
    cmp eax, 0x80000001
    jb .Lunsupported
    mov eax, 0x80000001
    cpuid
    and ecx, {required_ext_ecx}
    cmp ecx, {required_ext_ecx}
    jne .Lunsupported
    .if {xstate_mask}
    xor eax, eax
    cpuid
    cmp eax, 0x0d
    jb .Lunsupported
    .endif
    mov eax, 1
    cpuid
    and ecx, {required_ecx}
    cmp ecx, {required_ecx}
    jne .Lunsupported
    .if {required_ebx}
    mov eax, 7
    xor ecx, ecx
    cpuid
    and ebx, {required_ebx}
    cmp ebx, {required_ebx}
    jne .Lunsupported
    .endif
    .if {xstate_mask}
    mov r10d, 576
    .macro check_component id, bytes
    mov eax, 0x0d
    mov ecx, \id
    cpuid
    cmp eax, \bytes
    jne .Lunsupported
    test ecx, 1
    jnz .Lunsupported
    cmp ebx, r10d
    jb .Lunsupported
    cmp ebx, {fpu_bytes} - \bytes
    ja .Lunsupported
    lea r10d, [rbx + \bytes]
    xor eax, eax
    lock cmpxchg dword ptr [rip + .Lxsave_offsets + 4 * \id], ebx
    je .Lmatched\@
    cmp eax, ebx
    jne .Lunsupported
.Lmatched\@:
    .endm
    check_component 2, 256
    .if {xstate_mask} & 0xe0
    check_component 5, 64
    check_component 6, 512
    check_component 7, 1024
    .endif
    .purgem check_component
    mov eax, 0x0d
    xor ecx, ecx
    cpuid
    and eax, {xstate_mask}
    cmp eax, {xstate_mask}
    jne .Lunsupported
    cmp ecx, r10d
    jb .Lunsupported
    .endif
    mov rax, cr0
    and rax, ~((1 << 2) | (1 << 3))
    or rax, (1 << 1) | (1 << 16)
    mov cr0, rax
    mov rax, cr4
    or rax, (1 << 9) | (1 << 10)
    .if {xstate_mask}
    or rax, (1 << 18)
    .endif
    mov cr4, rax
    .if {xstate_mask}
    xor ecx, ecx
    xor edx, edx
    mov eax, {xstate_mask}
    xsetbv
    xgetbv
    cmp eax, {xstate_mask}
    jne .Lunsupported
    test edx, edx
    jne .Lunsupported
    .endif
    mov rbx, r9
    mov rcx, r8
    jmp r11
.Lunsupported:
    lea rsi, [rip + .Lsimd_message]
    mov dx, 0x3f8
.Lprint:
    lodsb
    test al, al
    jz .Lhalt
    out dx, al
    jmp .Lprint
.Lhalt:
    hlt
    jmp .Lhalt
.Lsimd_message:
    .asciz "Leeward: CPU does not support the SIMD profile of this kernel.\r\n"
    .if {xstate_mask}
    .data
    .p2align 2
.Lxsave_offsets:
    .zero 32
    .text
    .endif
