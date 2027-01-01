/*
 * Windows 8.0 (build 9200), 8.1 (9600) and Windows 10 (10240, 19041-19045) kernels, 32-bit. Included by ntpatch6.h.
 * These have one kernel (ntoskrnl.exe) and still use bootvid.dll when the boot loader passes no graphics screen.
 * The STOP, dump progress and hibernation hooks replace whole calls, so nothing in between has to be skipped.
 */
#undef  K_COUNT
#define NT8
#include "ntbsod6-syms.h"
#include "nt8/ntbsod-layout.h"

extern const BYTE Blob8Data[], Blob8DataEnd[];

static BYTE *PatchKernel8(const BYTE *in, DWORD size, DWORD *osize, DWORD build)
{
    static const struct { int k; const CHAR *name; } ex[] = {
        { K_InbvDisplayString, "InbvDisplayString" }, { K_Sprintf, "sprintf" }, { K_MmIsAddressValid, "MmIsAddressValid" },
        { K_NtBuildNumber, "NtBuildNumber" }, { K_KiBugCheckData, "KiBugCheckData" }, { K_InbvSetTextColor, "InbvSetTextColor" },
        { K_InbvEnableDisplayString, "InbvEnableDisplayString" }, { K_InbvAcquireDisplayOwnership, "InbvAcquireDisplayOwnership" },
        { K_InbvResetDisplay, "InbvResetDisplay" }, { K_InbvSolidColorFill, "InbvSolidColorFill" },
        { K_InbvInstallDisplayStringFilter, "InbvInstallDisplayStringFilter" }, { K_PoSetHiberRange, "PoSetHiberRange" },
        { K_NumberOfClearBits, "RtlNumberOfClearBits" }, { K_RtlUnicodeToOemN, "RtlUnicodeToOemN" } };
    static const BYTE need[] = { K_IatKeGetCurrentIrql, K_KeLoaderBlock, K_InitializationPhase, K_PsLoadedModuleList,
        K_IopDumpControlBlock, K_PopShutdownIdle, K_LoaderListOffset, K_HiberPoll, K_HiberDumpInit, K_HiberInfo, K_InitialStack, K_HiberCpus, K_HiberBootMap };
    DWORD S[K_COUNT], blob = (DWORD)(Blob8DataEnd - Blob8Data), i, k, n, o, w, stop, dump, shut, hib, poll, poll2, sel, logo, gui, own, dsp, drw, str, rva, raw, w80 = build == 9200, w10 = build >= 19041;
    PE pe, *p = &pe; BYTE *b;

    memset(S, 0, sizeof(S));
    if (!(b = Alloc(size + blob + 0x1000))) FAIL("out of memory");
    memcpy(b, in, size);
    if (!OpenPe(p, b, size)) FAIL("not a Windows kernel");
    for (i = 0; i < sizeof(ex) / sizeof(ex[0]); i++) if (!(S[ex[i].k] = Export(p, ex[i].name))) FAIL("a kernel export is missing");
    if (!(S[K_IatKeGetCurrentIrql] = HalImport(p, "KeGetCurrentIrql"))) FAIL("KeGetCurrentIrql import not found");

    if (!(S[K_IatVidDisplayString] = Import(p, "bootvid.dll", "VidDisplayString"))) FAIL("the kernel does not use bootvid.dll");

    /* KiDisplayBlueScreen: the function with this frame that takes the display; it is called once */
    for (w = 0, stop = BAD;; w = o + 1) {
        o = Find(p, w80 ? "8B FF 55 8B EC 81 EC A8 01 00 00 A1" : "8B FF 55 8B EC 81 EC AC 01 00 00 A1", w, size, &n);
        if (!n) break;
        for (i = o; i < o + 0x200 && i < size - 8; i++)
            if (b[i] == 0xE8 && Call(p, i) == S[K_InbvAcquireDisplayOwnership]) { if (stop != BAD) FAIL("more than one STOP screen"); stop = CallTo(p, ToRva(p, o)); if (stop == BAD) FAIL("STOP screen call not found"); break; }
    }
    if (stop == BAD) FAIL("STOP screen not found");
    if (w80 && (b[stop - 1] != 0x50 || b[stop + 5] != 0xE8)) FAIL("STOP screen call not recognised");       /* push eax: its argument */

    /* the function that shows the percentage of the dump */
    if ((o = FindOne(p, "6A 08 58 66 89 45 EE")) == BAD) FAIL("dump progress not found");
    dump = Find(p, "8B FF 55 8B EC 83 EC 24", o - 0x40, o, &n);
    if (n != 1) FAIL("dump progress not recognised");

    /* module lists */
    if (w80) {
        if ((o = FindOne(p, "83 3D ?? ?? ?? ?? 02 53 56 57 73 0B 8B 3D ?? ?? ?? ?? 83 C7 10 EB 05 BF")) == BAD) FAIL("module list not found");
        o -= 6;                                     /* 8.1 has two more instructions in between */
    } else if ((o = FindOne(p, "83 3D ?? ?? ?? ?? 02 53 56 57 89 55 F0 89 4D F8 73 0B 8B 3D ?? ?? ?? ?? 83 C7 10 EB 05 BF")) == BAD) FAIL("module list not found");
    S[K_InitializationPhase] = PTR(o + (w80 ? 8 : 2)); S[K_KeLoaderBlock] = PTR(o + 20); S[K_PsLoadedModuleList] = PTR(o + 30); S[K_LoaderListOffset] = 0x10;

    /* the crash dump control block: tested first thing in IoWriteCrashDump */
    if ((o = FindOne(p, build >= 10240 ? "A1 ?? ?? ?? ?? 85 C0 0F 84 ?? ?? ?? ?? F6 80 14 03 00 00 01" :
                                 w80 ? "A1 ?? ?? ?? ?? 85 C0 0F 84 ?? ?? ?? ?? 38 5D CF 74" : "A1 ?? ?? ?? ?? 85 C0 0F 84 ?? ?? ?? ?? 38 5D D3 74")) == BAD) FAIL("dump control block not found");
    S[K_IopDumpControlBlock] = PTR(o + 1);

    /* KTHREAD.InitialStack */
    o = ToFile(p, Export(p, "IoGetInitialStack"));
    if (o == BAD || Find(p, "64 A1 24 01 00 00 8B 40 ?? C3", o, o + 10, &n) != o) FAIL("thread layout not recognised");
    S[K_InitialStack] = b[o + 8];

    /* shutdown screen, and the idle loop behind it */
    if (w10) {
        if ((shut = FindOne(p, "75 0A E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? EB F8")) == BAD || Call(p, shut + 2) != S[K_InbvAcquireDisplayOwnership]) FAIL("shutdown screen not found");
        shut += 2; o = shut + 10;
    } else if (w80) {
        if ((shut = FindOne(p, "6A 03 E8 ?? ?? ?? ?? 6A 05 8B F8 E8 ?? ?? ?? ?? 8B F0 85 FF 74 ??")) == BAD) FAIL("shutdown screen not found");
        o = shut + 22 + b[shut + 21];
    } else {
        if ((shut = FindOne(p, "6A 03 59 E8 ?? ?? ?? ?? 6A 05 59 8B F8 E8 ?? ?? ?? ?? 8B F0 85 FF 74 ??")) == BAD) FAIL("shutdown screen not found");
        o = shut + 24 + b[shut + 23];
    }
    if (b[o] != 0xFF || b[o + 1] != 0x15 || b[o + 6] != 0xEB || b[o + 7] != 0xF8) FAIL("shutdown idle loop not recognised");
    S[K_PopShutdownIdle] = ToRva(p, o);

    /* hibernation: the start of the dump driver, and the first processor's loops for the two rounds */
    if (w10) {
        if ((hib = FindOne(p, "8B 4E 74 0F 31 8B F8 8B DA E8")) == BAD) FAIL("hibernation start not found");
        hib += 9;
        if ((poll = FindOne(p, "E8 ?? ?? ?? ?? 8B 54 24 14 8B CE 6A 01 E8 ?? ?? ?? ?? 88 44 24 0F 8B 44 24 10 85 C0 75")) == BAD ||
            (poll2 = FindOne(p, "E8 ?? ?? ?? ?? 8B 54 24 14 8B CE 6A 01 E8 ?? ?? ?? ?? 88 44 24 0F 8B 44 24 18 85 C0 75")) == BAD) FAIL("hibernation loops not found");
        if (Find(p, "8D 46 20 C7 05 ?? ?? ?? ?? 00 00 00 00", poll2 - 0x140, poll2, &k) == BAD) FAIL("hibernation page map not recognised");
        o = Find(p, "A1 ?? ?? ?? ?? 83 C4 0C 8B BE A8 00 00 00 33 DB", poll - 0x40, poll, &n);
        if (n != 1 || Find(p, "3B 9E A4 00 00 00 0F 83", poll - 0x600, poll, &k) == BAD) FAIL("hibernation counters not recognised");
        S[K_HiberCpus] = 0xA4; S[K_HiberBootMap] = 0x20;
    } else if (w80) {
        /* one function with one loop for both rounds: context in edi, its argument is 1 in the first round */
        if ((hib = FindOne(p, "8B 4E 6C 0F 31 51 8B F8 8B DA E8")) == BAD) FAIL("hibernation start not found");
        hib += 10;
        if ((o = FindOne(p, "A1 ?? ?? ?? ?? 53 89 85 40 FF FF FF 8B 87 A4 00 00 00 56 33 DB 89 85 4C FF FF FF 33 F6 E8 ?? ?? ?? ?? 6A 01 FF B5 40 FF FF FF 57 E8")) == BAD ||
            Find(p, "8B FF 55 8B EC 81 EC C4 00 00 00", o - 30, o, &n) != o - 30 || Find(p, "8A 45 08", o - 9, o, &n) != o - 9) FAIL("hibernation loop not found");
        poll = poll2 = o + 29;
        if (Find(p, "8D 46 18 50 E8 ?? ?? ?? ?? C7 46 74 06 00 00 00", hib - 0x40, hib, &k) == BAD) FAIL("hibernation page map not recognised");
        if (Find(p, "3B 9E A0 00 00 00 0F 83", hib - 0x200, hib, &k) == BAD) FAIL("hibernation counters not recognised");
        S[K_HiberCpus] = 0xA0; S[K_HiberBootMap] = 0x18;
    } else {
        if ((hib = FindOne(p, build == 9600 ? "8B 4C 24 20 0F 31 8B F8 8B DA 8B 49 6C E8" : "8B 4C 24 20 0F 31 8B F8 8B DA 8B 49 74 E8")) == BAD) FAIL("hibernation start not found");
        hib += 13;
        if ((o = FindOne(p, build == 9600 ? "A1 ?? ?? ?? ?? 8B 9F A4 00 00 00 89 44 24 1C E8 ?? ?? ?? ?? 8B 54 24 1C 8B CF 6A 01 E8"
                                          : "A1 ?? ?? ?? ?? 8B 9F AC 00 00 00 89 44 24 1C E8 ?? ?? ?? ?? 8B 54 24 1C 8B CF 6A 01 E8")) == BAD) FAIL("hibernation loop not found");
        poll = o + 15;
        if ((poll2 = FindOne(p, "A1 ?? ?? ?? ?? 89 44 24 1C E8 ?? ?? ?? ?? 8B 54 24 1C 8B CB 6A 01 E8")) == BAD) FAIL("hibernation loops not found");
        poll2 += 9;
        if (Find(p, build == 9600 ? "8D 47 18 89 35 ?? ?? ?? ?? 89 35" : "8D 47 20 89 35 ?? ?? ?? ?? 89 35", poll2 - 0x140, poll2, &k) == BAD) FAIL("hibernation page map not recognised");
        if (Find(p, build == 9600 ? "3B B3 A0 00 00 00 0F 83" : "3B B3 A8 00 00 00 0F 83", poll - 0x600, poll, &k) == BAD) FAIL("hibernation counters not recognised");
        S[K_HiberCpus] = build == 9600 ? 0xA0 : 0xA8; S[K_HiberBootMap] = build == 9600 ? 0x18 : 0x20;
    }
    if (!w80 && (hib > poll || poll - hib > 0x600)) FAIL("hibernation code not recognised");
    S[K_HiberInfo] = PTR(o + 1); S[K_HiberDumpInit] = Call(p, hib); S[K_HiberPoll] = Call(p, poll);
    if (Call(p, poll2) != S[K_HiberPoll]) FAIL("hibernation loops do not match");
    /* the page counter in each processor's 70h byte entry */
    if (Find(p, w10 ? "01 5F 28 8D 44 24 28 68" : w80 ? "8B 85 4C FF FF FF 01 58 28" : "01 43 28 8B D3 68", poll, poll + 0x60, &n) == BAD) FAIL("hibernation page counter not recognised");

    /* boot: the kernel picks bootvid by itself when the loader has no graphics screen for it */
    sel = FindOne(p, w10 ? "83 B8 DC 00 00 00 00 0F 84 ?? ?? ?? ?? B8 ?? ?? ?? ?? 84 DB 74" :
                     w80 ? "83 78 78 00 74 ?? 84 DB 0F 84 ?? ?? ?? ?? 6A 03 59 C7 05" : "83 78 78 00 74 ?? 84 DB 0F 84 ?? ?? ?? ?? 6A 03 5A C7 05");
    if (sel == BAD) FAIL("boot display selection not found");
    /* quiet boot: strstr(options, "BOOTLOGO") tells the driver to leave the screen mode alone */
    if ((logo = FindOne(p, w80 ? "F7 D8 1A C0 59 FE C0 59 88 45 FC" : "F7 D8 59 1A C0 FE C0 59 88 45 FC")) == BAD || b[logo - 11] != 0x68 || (str = ToFile(p, PTR(logo - 10))) == BAD ||
        !SameStr((const CHAR *)b + str, "BOOTLOGO")) FAIL("BOOTLOGO test not recognised");
    /* strstr(options, "NOGUIBOOT"); then text off, and DisplayBootBitmap(FALSE) */
    gui = FindOne(p, w80 ? "53 E8 ?? ?? ?? ?? 59 59 85 C0 75 ?? 33 C0 40 80 3D ?? ?? ?? ?? 00 C6 05 ?? ?? ?? ?? 00 74" :
                     build == 10240 ? "57 E8 ?? ?? ?? ?? 59 59 85 C0 75 ?? 6A 00 E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 6A 07 33 C0 C7 05 ?? ?? ?? ?? ?? ?? ?? ?? 56 40 50 E8 ?? ?? ?? ?? 32 C9 E8" :
                     w10 ? "53 E8 ?? ?? ?? ?? 59 59 85 C0 75 ?? 6A 00 E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 6A 07 33 C0 56 40 50 E8 ?? ?? ?? ?? 32 C9 E8"
                         : "56 E8 ?? ?? ?? ?? 59 59 85 C0 75 ?? C6 05 ?? ?? ?? ?? 00 E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 6A 07 33 C0 C7 05 ?? ?? ?? ?? ?? ?? ?? ?? 57 40 50 E8 ?? ?? ?? ?? 32 C9 E8");
    if (gui == BAD || Call(p, gui + 1) != Export(p, "strstr") || b[gui - 5] != 0x68 || (str = ToFile(p, PTR(gui - 4))) == BAD ||
        !SameStr((const CHAR *)b + str, "NOGUIBOOT")) FAIL("NOGUIBOOT test not recognised");

    /* the function through which WDDM drivers register; see NtOwnershipChange */
    own = ToFile(p, Export(p, "InbvNotifyDisplayOwnershipChange"));
    if (own == BAD || Find(p, "8B FF 55 8B EC A1 ?? ?? ?? ?? 85 C0 74 ?? 8B 40 08 85 C0", own, own + 0x20, &n) != own) FAIL("display ownership function not recognised");
    S[K_InbvDriverTable] = PTR(own + 6);

    /* the text services for native programs: where NtDisplayString and NtDrawText hand the text to the graphics console */
    dsp = w80 ? TextCall(p, "33 C9 66 89 0C 47 57 E8 ?? ?? ?? ?? 8A D8", 7) : TextCall(p, "8B CF E8 ?? ?? ?? ?? 8A D8", 2);
    drw = w80 ? TextCall(p, "FF 70 04 E8 ?? ?? ?? ?? 8B F8 85 F6", 3) : TextCall(p, "8B 49 04 E8 ?? ?? ?? ?? 8B F8 85 F6", 3);
    if (dsp == BAD || drw == BAD || dsp == drw) FAIL("text services for native programs not found");

    for (i = 0; i < sizeof(need); i++) if (!S[need[i]]) FAIL("a kernel address is missing");
    if (!AddSection(p, Blob8Data, blob, 0xE8000020, &rva, &raw, osize)) return 0;
    for (i = 0; i < K_COUNT; i++) {
        k = i == K_LoaderListOffset || i == K_InitialStack || i == K_HiberCpus || i == K_HiberBootMap;     /* plain numbers */
        P32(raw + BLOB8_OFF_KSYM + 4 * i) = k || !S[i] ? S[i] : S[i] - (rva + BLOB8_OFF_KSYM);
    }

    Redirect(p, stop, rva + BLOB8_OFF_STOP);
    Jump(p, dump, rva + BLOB8_OFF_DUMP, 5);
    Jump(p, shut, rva + BLOB8_OFF_SHUTDOWN, 5);
    Jump(p, own, rva + BLOB8_OFF_OWNER, 5);
    Redirect(p, dsp, rva + BLOB8_OFF_DISPLAYTEXT);
    Redirect(p, drw, rva + BLOB8_OFF_DRAWTEXT);
    Redirect(p, hib, rva + BLOB8_OFF_HIBER);
    Redirect(p, poll, rva + (w10 ? BLOB8_OFF_POLL10 : w80 ? BLOB8_OFF_POLL80 : BLOB8_OFF_POLL81));
    if (!w80) Redirect(p, poll2, rva + (w10 ? BLOB8_OFF_POLL10B : BLOB8_OFF_POLL81B));
    if (w80) {
        /* these calls get their argument on the stack in 8.0, and ours take it in ecx (or not at all) */
        b[stop - 1] = 0x90;
        memcpy(b + dsp - 7, "\x66\x83\x24\x47\x00\x8B\xCF", 7);      /* and word [edi+eax*2], 0 / mov ecx, edi */
        memcpy(b + drw - 3, "\x8B\x48\x04", 3);                      /* mov ecx, [eax+4] */
    }
    if (w10) { b[sel + 7] = 0x90; b[sel + 8] = 0xE9; } else b[sel + 4] = 0xEB;      /* always "no graphics screen" */
    b[logo + 5] = 0xB0; b[logo + 6] = 1;                                            /* mov al, 1: set the mode */
    b[gui + 10] = b[gui + 11] = 0x90;                                               /* NOGUIBOOT changes nothing */
    b[gui + (w80 ? 28 : build >= 10240 ? 13 : 18)] = 1;                              /* text on */
    if (w80) {
        o = Find(p, "6A 07 56 50 C7 05 ?? ?? ?? ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? 6A 00 E8 ?? ?? ?? ?? 85 DB 74", gui, gui + 0xA0, &n);
        if (n != 1) FAIL("boot screen call not recognised");
        b[o + 20] = 1;                                                              /* push 1: text mode */
    } else {
    o = gui + 51; if (b[o] != 0x32 || b[o + 1] != 0xC9) FAIL("boot screen call not recognised");
    b[o] = 0xB1; b[o + 1] = 1;                                                      /* mov cl, 1: text mode */
    }
    Checksum(p, *osize);
    return b;
}

#undef  NT8
#undef  K_COUNT
#define K_COUNT 20