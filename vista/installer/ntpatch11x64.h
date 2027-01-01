/*
 * Windows 11 kernels of the 26100 family (24H2, 25H2 and 26H2: builds 26100, 26200 and 26300 share one kernel), 64-bit only.
 * Included by ntpatch8x64.h. Same changes as for Windows 10; its own copy of the screen code, because the per-processor
 * records of the hibernation are larger.
 */
#include "x64nt11/ntbsod-layout.h"

extern const BYTE Blob11Data[], Blob11DataEnd[];
#define BLOB11_LEN ((DWORD)(Blob11DataEnd - Blob11Data))

static BYTE *PatchKernel11(PE *p, DWORD *osize)
{
    static const struct { int k; const CHAR *name; } ex[] = {
        { K_InbvDisplayString, "InbvDisplayString" }, { K_Sprintf, "sprintf" }, { K_MmIsAddressValid, "MmIsAddressValid" },
        { K_NtBuildNumber, "NtBuildNumber" }, { K_KiBugCheckData, "KiBugCheckData" }, { K_InbvSetTextColor, "InbvSetTextColor" },
        { K_InbvEnableDisplayString, "InbvEnableDisplayString" }, { K_InbvAcquireDisplayOwnership, "InbvAcquireDisplayOwnership" },
        { K_InbvResetDisplay, "InbvResetDisplay" }, { K_InbvSolidColorFill, "InbvSolidColorFill" },
        { K_InbvInstallDisplayStringFilter, "InbvInstallDisplayStringFilter" }, { K_PoSetHiberRange, "PoSetHiberRange" },
        { K_NumberOfClearBits, "RtlNumberOfClearBits" }, { K_RtlUnicodeToOemN, "RtlUnicodeToOemN" } };
    static const BYTE need[] = { K_KeLoaderBlock, K_InitializationPhase, K_PsLoadedModuleList, K_IopDumpControlBlock,
        K_PopShutdownIdle, K_LoaderListOffset, K_HiberPoll, K_HiberDumpInit, K_HiberInfo, K_InitialStack, K_HiberCpus, K_HiberBootMap };
    static const CHAR shutdown[] = "FA 65 48 8B 04 25 20 00 00 00 83 78 24 00";
    DWORD S[K_COUNT], i, k, n, o, w, e, t, sec, stop, dump, wr, shut, hib, poll, sel, logo, gui, txt, boot, own, dsp, drw, strstr_, rva, raw;
    BYTE *b = p->b;

    memset(S, 0, sizeof(S));
    for (i = 0; i < sizeof(ex) / sizeof(ex[0]); i++) if (!(S[ex[i].k] = Export(p, ex[i].name))) FAIL("a kernel export is missing");
    if (!(strstr_ = Export(p, "strstr"))) FAIL("strstr not found");
    if (!(S[K_IatVidDisplayString] = Import64(p, "bootvid.dll", "VidDisplayString"))) FAIL("the kernel does not use bootvid.dll");

    /* shutdown screen: the first processor draws it, the others go straight to the idle loop */
    if ((o = FindOne(p, shutdown)) == BAD || b[o + 14] != 0x75) FAIL("shutdown screen not found");
    shut = o + 16; w = shut + b[o + 15];
    if (b[shut] != 0xE8 || !At(p, w, "48 8B 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? EB F2")) FAIL("shutdown idle loop not recognised");
    S[K_PopShutdownIdle] = ToRva(p, w);

    /* KiDisplayBlueScreen: the only other function that takes the display; it is called once */
    for (stop = BAD, i = 0, sec = p->sh; i < p->ns; i++, sec += 40) {
        if (!(U32(sec + 36) & 0x20000000)) continue;
        e = U32(sec + 20) + U32(sec + 16); if (e > p->size - 8) e = p->size - 8;
        for (o = U32(sec + 20); o + 5 <= e; o++) {
            if (b[o] != 0xE8 || Call(p, o) != S[K_InbvAcquireDisplayOwnership]) continue;
            if ((w = FuncStart(p, ToRva(p, o), &k)) == BAD) FAIL("STOP screen not recognised");
            if (Find(p, shutdown, w, k, &n) != BAD) continue;
            if (stop != BAD) FAIL("more than one STOP screen");
            stop = w;
        }
    }
    if (stop == BAD) FAIL("STOP screen not found");
    if (!At(p, stop, "48 8B C4 48 89 58 08 48 89 70 10 48 89 78 18") || (stop = CallTo(p, ToRva(p, stop))) == BAD) FAIL("STOP screen call not found");

    /* the function that shows the percentage of the dump */
    if ((o = FindOne(p, "83 FB 64 75 ?? 8D 53 A2")) == BAD) FAIL("dump progress not found");
    dump = FuncStart(p, ToRva(p, o), &k);
    if (dump == BAD || !At(p, dump, "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55")) FAIL("dump progress not recognised");

    /* the STOP function's call to the function that hands KiBugCheckData and the progress function to the dump code */
    if ((o = FindOne(p, "4C 8B DC 53 48 83 EC 50 8A 41 20 4C 8B 0D ?? ?? ?? ?? 4C 8B 05 ?? ?? ?? ?? 48 8B 15")) == BAD ||
        (t = Find(p, "8B 0D ?? ?? ?? ?? 49 89 43 D0", o, o + 0x50, &n)) == BAD || n != 1 || Rel(p, t + 2, 0) != S[K_KiBugCheckData] ||
        (w = FuncStart(p, ToRva(p, stop), &e)) == BAD) FAIL("crash dump writer not recognised");
    for (wr = BAD, n = 0, k = w; k + 5 <= e; k++) if (b[k] == 0xE8 && Call(p, k) == ToRva(p, o)) { wr = k; n++; }
    if (n != 1) FAIL("crash dump writer's call not found");
    S[K_WriteCrashDump] = ToRva(p, o);

    /* module lists */
    if ((o = FindOne(p, "73 0D ?? 8B ?? ?? ?? ?? ?? ?? 83 ?? 10 EB 07 ?? 8D ?? ?? ?? ?? ??")) == BAD || !At(p, o - 0x13, "83 3D ?? ?? ?? ?? 02")) FAIL("module list not found");
    S[K_InitializationPhase] = Rel(p, o - 0x11, 1); S[K_KeLoaderBlock] = Rel(p, o + 5, 0); S[K_PsLoadedModuleList] = Rel(p, o + 18, 0);
    if (S[K_PsLoadedModuleList] != Export(p, "PsLoadedModuleList")) FAIL("module list not recognised");
    S[K_LoaderListOffset] = 0x10;

    /* crash dump control block, tested near the start of the function that gets KiBugCheckData 0 to 4 and writes the dump */
    for (w = BAD, o = 0; (o = Find(p, "48 8B 05 ?? ?? ?? ?? 49 89 43 C8 E8 ?? ?? ?? ??", o, p->size, &n)) != BAD; o++) {
        if (Rel(p, o + 3, 0) != S[K_KiBugCheckData] + 0x20 || (t = ToFile(p, Call(p, o + 11))) == BAD) continue;
        if ((k = Find(p, "E8 ?? ?? ?? ?? 48 8B 0D ?? ?? ?? ?? 48 85 C9 0F 84", t, t + 0x140, &n)) == BAD || n != 1) continue;
        if (w != BAD) FAIL("crash dump call found twice");
        w = k;
    }
    if (w == BAD) FAIL("dump control block not found");
    S[K_IopDumpControlBlock] = Rel(p, w + 8, 0);

    /* KTHREAD.InitialStack */
    o = ToFile(p, Export(p, "IoGetInitialStack"));
    if (o == BAD || !At(p, o, "65 48 8B 04 25 88 01 00 00 48 8B 40 ?? C3")) FAIL("thread layout not recognised");
    S[K_InitialStack] = b[o + 12];

    /* hibernation: the start of the dump driver, and the first processor's loop, which is the same for both rounds */
    if ((hib = FindOne(p, "0F 31 49 8B 8F B8 00 00 00 48 C1 E2 20 48 0B C2 48 8B ?? E8 ?? ?? ?? ?? 48 63 ?? E8")) == BAD) FAIL("hibernation start not found");
    hib += 19;
    if ((poll = FindOne(p, "E8 ?? ?? ?? ?? 41 B8 01 00 00 00 49 8B D5 49 8B CE E8")) == BAD) FAIL("hibernation loop not found");
    if ((w = FuncStart(p, ToRva(p, poll), &e)) == BAD || (o = Find(p, "4C 8B 2D ?? ?? ?? ??", w, poll, &n)) == BAD || n != 1) FAIL("hibernation counters not found");
    S[K_HiberDumpInit] = Call(p, hib); S[K_HiberPoll] = Call(p, poll); S[K_HiberInfo] = Rel(p, o + 3, 0);
    S[K_HiberCpus] = 0x120; S[K_HiberBootMap] = 0x30;
    /* only checks what the screen code relies on: registers, the processors' array, their page counters and size, the map of round 1 */
    if (Find(p, "44 8A E2 4C 8B F1", w, poll, &n) == BAD || Find(p, "49 8B AE 28 01 00 00", w, poll, &n) == BAD ||
        Find(p, "48 01 45 38", poll, e, &n) == BAD) FAIL("hibernation loop not recognised");
    if ((w = FuncStart(p, ToRva(p, hib), &e)) == BAD ||
        Find(p, "41 8B C0 48 69 C8 A8 00 00 00 49 8B 87 28 01 00 00 48 8B 4C 01 38", w, e, &n) == BAD ||     /* [array + A8h * i + 38h] */
        Find(p, "45 3B 87 20 01 00 00", w, e, &n) == BAD ||                                                   /* i < count */
        Find(p, "49 8D 4F 30 48 2B C7", w, e, &n) == BAD || Find(p, "49 89 4F 70", w, e, &n) == BAD) FAIL("hibernation records not recognised");

    /* boot: InbvDriverInitialize tries the loader's graphics screen first, and takes bootvid when that fails.
       Then it tells the current driver to stop using the screen; but that is bootvid already, which would stay off */
    if ((sel = FindOne(p, "8B D6 48 8B CF E8 ?? ?? ?? ?? 85 C0 78 ?? C7 05 ?? ?? ?? ?? 02 00 00 00 B9 04 00 00 00 EB ?? 32 DB B9 03 00 00 00 83 25 ?? ?? ?? ?? 00 E8")) == BAD) FAIL("boot display selection not found");
    sel += 5;
    /* quiet boot: strstr(options, "BOOTLOGO") tells the driver to leave the screen mode alone */
    if ((logo = OptionTest(p, "BOOTLOGO", strstr_)) == BAD || !At(p, logo + 5, "48 85 C0 0F 94 C2")) FAIL("BOOTLOGO test not recognised");
    /* strstr(options, "NOGUIBOOT"); then text off, and DisplayBootBitmap(FALSE). r14 is 0 and r15 is 1 here */
    if ((gui = OptionTest(p, "NOGUIBOOT", strstr_)) == BAD || !At(p, gui + 5, "48 85 C0 75 ??")) FAIL("NOGUIBOOT test not recognised");
    if ((w = FuncStart(p, ToRva(p, gui), &e)) == BAD || Find(p, "45 33 F6", w, gui, &n) == BAD || Find(p, "41 BF 01 00 00 00", w, gui, &n) == BAD) FAIL("boot registers not recognised");
    txt = Find(p, "44 88 35 ?? ?? ?? ??", gui, gui + 0x20, &n);
    if (n != 1 || (o = ToFile(p, S[K_InbvEnableDisplayString])) == BAD || !At(p, o, "8A 05 ?? ?? ?? ?? 88 0D") || Rel(p, txt + 3, 0) != Rel(p, o + 2, 0)) FAIL("boot text switch not recognised");
    boot = Find(p, "41 8B CF E8 ?? ?? ?? ?? 33 C9 E8", gui, gui + 0x90, &n) + 8;
    if (n != 1) FAIL("boot screen call not recognised");

    /* the function through which WDDM drivers register; see NtOwnershipChange */
    own = ToFile(p, Export(p, "InbvNotifyDisplayOwnershipChange"));
    if (own == BAD || !At(p, own, "48 83 EC 28 48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 48 8B 40 10")) FAIL("display ownership function not recognised");
    S[K_InbvDriverTable] = Rel(p, own + 7, 0);

    /* the text services for native programs: where NtDisplayString and NtDrawText hand the text to the graphics console */
    dsp = TextCall(p, "48 8B CF E8 ?? ?? ?? ?? 8A D8 33 D2 48 8B CF E8", 3); drw = TextCall(p, "49 8B 4E 08 E8 ?? ?? ?? ?? 8B", 4);
    if (dsp == BAD || drw == BAD || dsp == drw) FAIL("text services for native programs not found");

    for (i = 0; i < sizeof(need); i++) if (!S[need[i]]) FAIL("a kernel address is missing");
    if (!AddPad(p)) return 0;
    if (!AddSection(p, Blob11Data, BLOB11_LEN, 0xE8000020, &rva, &raw, osize)) return 0;
    for (i = 0; i < K_COUNT; i++) {
        k = i == K_LoaderListOffset || i == K_InitialStack || i == K_HiberCpus || i == K_HiberBootMap;     /* plain numbers */
        P32(raw + BLOB11_OFF_KSYM + 4 * i) = k || !S[i] ? S[i] : S[i] - (rva + BLOB11_OFF_KSYM);
    }

    Redirect(p, stop, rva + BLOB11_OFF_STOP);
    Jump64(p, dump, rva + BLOB11_OFF_DUMP, 5);
    Redirect(p, wr, rva + BLOB11_OFF_WRITEDUMP);
    Jump64(p, shut, rva + BLOB11_OFF_SHUTDOWN, 5);
    Jump64(p, own, rva + BLOB11_OFF_OWNER, 5);
    Redirect(p, dsp, rva + BLOB11_OFF_DISPLAYTEXT);
    Redirect(p, drw, rva + BLOB11_OFF_DRAWTEXT);
    Redirect(p, hib, rva + BLOB11_OFF_HIBER);
    Redirect(p, poll, rva + BLOB11_OFF_POLL10);
    b[sel] = 0xB8; P32(sel + 1) = 0xC0000001;       /* mov eax, STATUS_UNSUCCESSFUL: no graphics screen */
    memcpy(b + sel + 0x28, "\x0F\x1F\x44\x00\x00", 5); /* no driver change */
    b[logo] = 0xB8; P32(logo + 1) = 0;              /* BOOTLOGO never found: set the mode */
    b[gui] = 0xB8; P32(gui + 1) = 0;                /* NOGUIBOOT never found */
    b[txt + 2] = 0x3D;                              /* text on: r15b (1) instead of r14b (0) */
    b[boot] = 0xB1; b[boot + 1] = 1;                /* mov cl, 1: text mode */
    Checksum(p, *osize);
    return b;
}
