EXTERN g_orgGpHandler:QWORD
EXTERN g_gpInFlightCoresNum:QWORD
EXTERN HookedGpHandler:PROC

.CODE

; [rsp + 0x28]  SS
; [rsp + 0x20]  RSP
; [rsp + 0x18]  RFLAGS
; [rsp + 0x10]  CS
; [rsp + 0x08]  RIP
; [rsp + 0x00]  ErrorCode

; Extern asm function to C
PUBLIC GpHandlerAsm


GpHandlerAsm PROC

; Check if exception is from r0 or r3
test qword ptr [rsp + 10h], 3
jnz GotoOriginal

; Increase in flight core num, lock for atomic operation
; Need for sure g_gpInFlightCoresNum down to zero when DriverUnload
lock inc qword ptr [g_gpInFlightCoresNum]

push r15
push r14
push r13
push r12
push r11
push r10
push r9
push r8
push rdi
push rsi
push rbp
push rbx
push rdx
push rcx
push rax
; RSP-0x78, Manually 16 byte alignment
sub rsp, 8
; movdqa = Move Aligned Double Quadword
sub rsp, 60h
movdqa xmmword ptr [rsp + 00h], xmm0
movdqa xmmword ptr [rsp + 10h], xmm1
movdqa xmmword ptr [rsp + 20h], xmm2
movdqa xmmword ptr [rsp + 30h], xmm3
movdqa xmmword ptr [rsp + 40h], xmm4
movdqa xmmword ptr [rsp + 50h], xmm5

; Start HookedGpHandler parameters pass
lea rcx, [rsp + 60h]
sub rsp, 20h

; Clean DF
cld

; Call handler in c
call HookedGpHandler
add rsp, 20h

movdqa xmm0, xmmword ptr [rsp + 00h]
movdqa xmm1, xmmword ptr [rsp + 10h]
movdqa xmm2, xmmword ptr [rsp + 20h]
movdqa xmm3, xmmword ptr [rsp + 30h]
movdqa xmm4, xmmword ptr [rsp + 40h]
movdqa xmm5, xmmword ptr [rsp + 50h]
add    rsp, 60h

; Check if HookedGpHandler returned false
test al, al
jz GotoNotHandled

; HookedGpHandler returned true
add  rsp, 8 ; Manually 16 byte alignment
pop  rax
pop  rcx
pop  rdx
pop  rbx
pop  rbp
pop  rsi
pop  rdi
pop  r8
pop  r9
pop  r10
pop  r11
pop  r12
pop  r13
pop  r14
pop  r15

; Decrease in flight core num, lock for atomic operation
lock dec qword ptr [g_gpInFlightCoresNum]

; !!! MUST MANUALLY POP ErrorCode RSP !!!
add rsp, 8

; Hardware interrupt return, pop RIP, CS, RFLAGS, RSP, SS
iretq

GotoNotHandled:
add  rsp, 8 ; Manually 16 byte alignment
pop  rax
pop  rcx
pop  rdx
pop  rbx
pop  rbp
pop  rsi
pop  rdi
pop  r8
pop  r9
pop  r10
pop  r11
pop  r12
pop  r13
pop  r14
pop  r15

; Decrease in flight core num, lock for atomic operation
lock dec qword ptr [g_gpInFlightCoresNum]

GotoOriginal:
jmp qword ptr [g_orgGpHandler]

GpHandlerAsm ENDP

END