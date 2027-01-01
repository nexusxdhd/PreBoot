/* Minimal replacement for the ReactOS NDK header, for building with the WDK. */
#pragma once

typedef BOOLEAN (NTAPI *pHalFindBusAddressTranslation)(
    PHYSICAL_ADDRESS BusAddress, PULONG AddressSpace,
    PPHYSICAL_ADDRESS TranslatedAddress, PULONG_PTR Context, BOOLEAN NextBus);
typedef BOOLEAN (NTAPI *pHalResetDisplay)(VOID);

/* Start of the table, which is the same in all versions from XP to 7 */
typedef struct _BV_HAL_PRIVATE_DISPATCH
{
    ULONG Version;
    PVOID Unused[9];
    pHalFindBusAddressTranslation HalFindBusAddressTranslation;
    pHalResetDisplay HalResetDisplay;
} BV_HAL_PRIVATE_DISPATCH;

#ifdef BOOTVID_IN_KERNEL
/* x64: part of the patched kernel, without imports (src\kernlink.c) */
PVOID NTAPI KernMmMapIoSpace(PHYSICAL_ADDRESS Address, SIZE_T Size, MEMORY_CACHING_TYPE Type);
VOID NTAPI KernMmUnmapIoSpace(PVOID Base, SIZE_T Size);
BV_HAL_PRIVATE_DISPATCH *KernHalPrivateDispatchTable(VOID);
#define MmMapIoSpace                    KernMmMapIoSpace
#define MmUnmapIoSpace                  KernMmUnmapIoSpace
#define HALPRIVATEDISPATCH              (KernHalPrivateDispatchTable())
#else
/* A driver importing this gets its address directly */
extern __declspec(dllimport) BV_HAL_PRIVATE_DISPATCH HalPrivateDispatchTable;
#define HALPRIVATEDISPATCH              (&HalPrivateDispatchTable)
#endif
#define HalFindBusAddressTranslation    HALPRIVATEDISPATCH->HalFindBusAddressTranslation
#define HalResetDisplay                 HALPRIVATEDISPATCH->HalResetDisplay

/* Annotations that the Windows 7 WDK doesn't know */
#ifndef _In_
#define _In_
#endif
#ifndef _Out_
#define _Out_
#endif
#ifndef _In_reads_
#define _In_reads_(n)
#endif
#ifndef _In_reads_bytes_
#define _In_reads_bytes_(n)
#endif
#ifndef _Out_writes_bytes_all_
#define _Out_writes_bytes_all_(n)
#endif
