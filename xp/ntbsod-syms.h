/*
 * Kernel symbols used by ntbsod.c, filled in per kernel by the patcher.
 * NtKSym[i] = RVA(symbol i) - RVA(NtKSym); 0 means "not found" (optional entries only).
 * Shared by ntbsod.c, installer/ntpatch.h and patch-ntbsod.ps1 (which parses the K_ list).
 */
#define K_InbvDisplayString            0
#define K_Sprintf                      1
#define K_MmIsAddressValid             2
#define K_KeGetBugMessageText          3
#define K_IatKeGetCurrentIrql          4
#define K_NtBuildNumber                5
#define K_KeLoaderBlock                6
#define K_PsLoadedModuleList           7
#define K_IopDumpControlBlock          8   /* optional: footer shows when absent */
#define K_KiBugCheckData               9
#define K_BugCheckDisplayDone         10
#define K_InbvSetTextColor            11
#define K_PopShutdownIdle             12
#define K_InbvEnableDisplayString     13
#define K_InbvAcquireDisplayOwnership 14
#define K_InbvResetDisplay            15
#define K_InbvSolidColorFill          16
#define K_PopHiberDisplayDone         17
#define K_COUNT                       18
