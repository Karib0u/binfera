# Synthetic test input. The resolver searches three local strings and returns a fixture stub.
# clang -target x86_64-pc-windows-msvc -c ror13.s -o ror13.obj
# lld-link /entry:entry /subsystem:console /nodefaultlib /timestamp:0 /out:ror13.exe ror13.obj
.intel_syntax noprefix
.text
.globl entry
entry:
    sub rsp, 40
    mov ecx, 0x91afca54
    call resolve
    mov qword ptr [rip + alloc_slot], rax
    mov ecx, 0x7946c61b
    call resolve
    mov qword ptr [rip + protect_slot], rax
    mov ecx, 0x7c0dfcaa
    call resolve
    mov qword ptr [rip + proc_slot], rax
    lea rax, [rip + hashes]
    mov qword ptr [rip + table_slot], rax
    xor ecx, ecx
    mov edx, 0x2000
    mov r8d, 0x3000
    mov r9d, 0x40
    call qword ptr [rip + alloc_slot]
    add rsp, 40
    ret

resolve:
    lea r11, [rip + api_names]
    xor edx, edx
next_name:
    xor eax, eax
next_byte:
    movzx r8d, byte ptr [r11]
    inc r11
    test r8d, r8d
    jz end_name
    ror eax, 13
    add eax, r8d
    jmp next_byte
end_name:
    cmp eax, ecx
    je found
    inc edx
    cmp edx, 3
    jb next_name
    xor eax, eax
    ret
found:
    lea rax, [rip + stub]
    ret
stub:
    xor eax, eax
    ret

.section .rdata,"dr"
.p2align 3
hashes:
    .long 0x91afca54, 0x7946c61b, 0x7c0dfcaa
api_names:
    .asciz "VirtualAlloc"
    .asciz "VirtualProtect"
    .asciz "GetProcAddress"

.data
.p2align 3
alloc_slot: .quad 0
protect_slot: .quad 0
proc_slot: .quad 0
table_slot: .quad 0
