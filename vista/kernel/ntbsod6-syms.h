/* Kernel symbols used by ntbsod6.c. NtKSym[i] = RVA(symbol i) - RVA(NtKSym), filled in by the patcher. */
#define K_InbvDisplayString             0
#define K_Sprintf                       1
#define K_MmIsAddressValid              2
#define K_IatKeGetCurrentIrql           3
#define K_NtBuildNumber                 4
#define K_KeLoaderBlock                 5
#define K_InitializationPhase           6
#define K_PsLoadedModuleList            7
#define K_IopDumpControlBlock           8
#define K_KiBugCheckData                9
#define K_BugCheckDisplayDone          10
#define K_InbvSetTextColor             11
#define K_PopShutdownIdle              12
#define K_InbvEnableDisplayString      13
#define K_InbvAcquireDisplayOwnership  14
#define K_InbvResetDisplay             15
#define K_InbvSolidColorFill           16
#define K_PopHiberDisplayDone          17
#define K_PopHiberPagesDone            18   /* Windows 7 only, 0 on Vista */
#define K_LoaderListOffset             19   /* a plain number: LoadOrderListHead's offset in the loader block */
#ifndef NT8
#define K_COUNT                        20
#else                                       /* Windows 8.1 and 10 only */
#define K_InbvInstallDisplayStringFilter 20
#define K_WriteCrashDump               18   /* Windows 11 only, in the slot of K_PopHiberPagesDone */
#define K_HiberPoll                    21   /* called on every turn of the hibernation loop */
#define K_HiberDumpInit                22   /* starts the driver that writes the hibernation file */
#define K_HiberInfo                    23   /* pointer; the total number of bytes to save is at +8 */
#define K_InitialStack                 24   /* plain numbers: offset in KTHREAD */
#define K_HiberCpus                    25   /* offset of the processor count in the hibernation context */
#define K_PoSetHiberRange              26
#define K_IatVidDisplayString          27   /* import slot; leads to the boot video driver */
#define K_NumberOfClearBits            28
#define K_HiberBootMap                 29   /* offset in the hibernation context: the pages of the second round */
#define K_InbvDriverTable              30   /* pointer to the current boot display driver's functions */
#define K_RtlUnicodeToOemN             31
#define K_COUNT                        32
#endif
