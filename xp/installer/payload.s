# Patched binaries embedded verbatim into NT4Style.exe (paths are passed in by
# build-installer.ps1 via -I so .incbin finds them).
    .section .rdata,"dr"
    .p2align 4
    .globl _KernelData
_KernelData:
    .incbin "ntoskrnl-ntbsod.exe"
    .globl _KernelDataEnd
_KernelDataEnd:
    .p2align 4
    .globl _BootvidData
_BootvidData:
    .incbin "bootvid-text.dll"
    .globl _BootvidDataEnd
_BootvidDataEnd:
