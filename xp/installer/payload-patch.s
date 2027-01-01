# PreBoot-2000-XP.exe payload: the kernel-independent .ntbsod blob and one text-mode bootvid per OS.
    .section .rdata,"dr"
    .p2align 4
    .globl _BlobData
_BlobData:
    .incbin "ntbsod.bin"
    .globl _BlobDataEnd
_BlobDataEnd:
    .p2align 4
    .globl _BootvidXp
_BootvidXp:
    .incbin "bootvid-text.dll"
    .globl _BootvidXpEnd
_BootvidXpEnd:
    .p2align 4
    .globl _Bootvid2k
_Bootvid2k:
    .incbin "bootvid-2k.dll"
    .globl _Bootvid2kEnd
_Bootvid2kEnd:
