/*
 * x64 kernels have the boot video driver built in, and never load bootvid.dll. For them this driver is
 * linked without imports (build.cmd x64) and put into the patched kernel, whose own video functions then
 * jump to it. This file stands in for the import table.
 */
#include "precomp.h"

/* Filled in by the patcher: VidKSym[i] = RVA(symbol i) - RVA(VidKSym) */
__declspec(dllexport) volatile LONG VidKSym[3] = { 1, 1, 1 };
#define KADDR(i) ((PVOID)((PUCHAR)VidKSym + VidKSym[i]))

#undef MmMapIoSpace
#undef MmUnmapIoSpace

PVOID NTAPI KernMmMapIoSpace(PHYSICAL_ADDRESS Address, SIZE_T Size, MEMORY_CACHING_TYPE Type)
{
    return ((PVOID (NTAPI *)(PHYSICAL_ADDRESS, SIZE_T, MEMORY_CACHING_TYPE))KADDR(0))(Address, Size, Type);
}

VOID NTAPI KernMmUnmapIoSpace(PVOID Base, SIZE_T Size)
{
    ((VOID (NTAPI *)(PVOID, SIZE_T))KADDR(1))(Base, Size);
}

BV_HAL_PRIVATE_DISPATCH *KernHalPrivateDispatchTable(VOID)
{
    return (BV_HAL_PRIVATE_DISPATCH *)KADDR(2);
}

/* Written with the string instruction, so that the compiler cannot turn it into a call to itself */
void *__cdecl memcpy(void *Dest, const void *Source, size_t Count)
{
    __movsb((PUCHAR)Dest, (const UCHAR *)Source, Count);
    return Dest;
}
