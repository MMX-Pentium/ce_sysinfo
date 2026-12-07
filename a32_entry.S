/* Same literal/BX entry pattern as Phase I; the C body is also ARMv4T A32.
 * pelauncher supplies the four WinMain arguments and an interworking LR.
 * Tail-call preserves that LR and the caller's 8-byte stack alignment.
 */
.syntax unified
.arm
.text
.p2align 2
.global WinMainCRTStartup
.global WinMainA32Entry
.type WinMainA32Entry,%function
WinMainCRTStartup:
WinMainA32Entry:
.long 0xE59FC000 /* ldr r12,[pc,#0] */
.long 0xE12FFF1C /* bx r12 */
.long WceWinMain
.size WinMainA32Entry, .-WinMainA32Entry

/* Compiler-generated EABI aggregate-copy helpers use the same argument
 * registers as memcpy. Zero-fill helpers adapt (dst,size) to memset(dst,0,size).
 * They are local code, never non-WinCE imports. No VFP or Thumb instructions.
 */
.p2align 2
.global __aeabi_memcpy
.global __aeabi_memcpy4
.global __aeabi_memcpy8
.type __aeabi_memcpy,%function
.type __aeabi_memcpy4,%function
.type __aeabi_memcpy8,%function
__aeabi_memcpy:
__aeabi_memcpy4:
__aeabi_memcpy8:
    b memcpy
.global __aeabi_memclr
.global __aeabi_memclr4
.global __aeabi_memclr8
.type __aeabi_memclr,%function
.type __aeabi_memclr4,%function
.type __aeabi_memclr8,%function
__aeabi_memclr:
__aeabi_memclr4:
__aeabi_memclr8:
    mov r2,r1
    mov r1,#0
    b memset
