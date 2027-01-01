/*
 * Windows 8.0 (build 9200), 8.1 (9600) and Windows 10 (10240, 19041-19045) kernels, 64-bit. Included by ntpatch64.h; the 32-bit
 * version is ntpatch8.h, and the changes are the same. Unlike those of Vista and 7, these x64 kernels do load
 * bootvid.dll, and use it when the boot loader passes no graphics screen.
 */
#undef  K_COUNT
#define NT8
#include "ntbsod6-syms.h"
#include "x64nt8/ntbsod-layout.h"

extern const BYTE Blob8Data[], Blob8DataEnd[];
#define BLOB8_LEN ((DWORD)(Blob8DataEnd - Blob8Data))

/* File offset of the start of the function around the code at rva, from the exception table; BAD if it is in none */
static DWORD FuncStart(const PE *p, DWORD rva, DWORD *end)
{
    DWORD o = ToFile(p, U32(p->dir + 24)), n = U32(p->dir + 28) / 12;
    if (o == BAD || o + 12 * n > p->size) return BAD;
    for (; n; n--, o += 12)
        if (rva >= U32(o) && rva < U32(o + 4)) { *end = ToFile(p, U32(o)) + U32(o + 4) - U32(o); return ToFile(p, U32(o)); }
    return BAD;
}

/* Windows 10 (19041 and later) maps itself with 2 MB pages, and stops (1Ah, 303020xh) unless a section whose protection differs from
 * the one before starts at a multiple of 2 MB, without a gap. Its own gaps are sections named Pad1 to Pad4; this adds one more. */
static BOOL AddPad(PE *p)
{
    DWORD hdr = p->sh + 40 * p->ns, rva = U32(p->opt + 56), end = (rva + 0x1FFFFF) & ~0x1FFFFF, i;
    if (hdr + 40 > U32(p->opt + 60)) FAIL("no room for a section header");
    for (i = 0; i < 40; i++) if (p->b[hdr + i]) FAIL("section header slot is not empty");
    if (rva != ((U32(hdr - 28) + U32(hdr - 32) + 0xFFF) & ~0xFFF)) FAIL("unexpected image size");
    if (end == rva) return TRUE;
    memcpy(p->b + hdr, "Pad5", 4);
    P32(hdr + 8) = end - rva; P32(hdr + 12) = rva;
    P32(hdr + 36) = 0x42000080;                     /* no data in the file, can be discarded, read */
    *(WORD *)(p->b + p->opt - 18) = (WORD)++p->ns;
    P32(p->opt + 56) = end;
    return TRUE;
}

static BYTE *PatchKernel8(PE *p, DWORD build, DWORD *osize)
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
    DWORD S[K_COUNT], i, k, n, o, w, e, sec, stop, dump, shut, hib, poll, sel, logo, gui, txt, boot, own, dsp, drw, strstr_, rva, raw;
    BOOL w80 = build == 9200, w10 = build >= 19041; BYTE *b = p->b;

    memset(S, 0, sizeof(S));
    for (i = 0; i < sizeof(ex) / sizeof(ex[0]); i++) if (!(S[ex[i].k] = Export(p, ex[i].name))) FAIL("a kernel export is missing");
    if (!(strstr_ = Export(p, "strstr"))) FAIL("strstr not found");
    if (!(S[K_IatVidDisplayString] = Import64(p, "bootvid.dll", "VidDisplayString"))) FAIL("the kernel does not use bootvid.dll");

    /* shutdown screen: the first processor draws it, the others go straight to the idle loop */
    if ((o = FindOne(p, shutdown)) == BAD) FAIL("shutdown screen not found");
    if (b[o + 14] == 0x75) { shut = o + 16; w = shut + b[o + 15]; }
    else if (b[o + 14] == 0x0F && b[o + 15] == 0x85) { shut = o + 20; w = shut + U32(o + 16); }
    else FAIL("shutdown screen not recognised");
    if (b[shut] != 0xE8 || !At(p, w, w10 ? "48 8B 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? EB F2" : "FF 15 ?? ?? ?? ?? EB F8")) FAIL("shutdown idle loop not recognised");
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

    /* module lists */
    if ((o = FindOne(p, build == 10240 ? "73 0D 4C 8B 15 ?? ?? ?? ?? 49 83 C2 10 EB 07 4C 8D 15 ?? ?? ?? ??"
                                       : "73 0D 48 8B ?? ?? ?? ?? ?? 48 83 ?? 10 EB 07 48 8D ?? ?? ?? ?? ??")) == BAD || !At(p, o - 0x13, "83 3D ?? ?? ?? ?? 02")) FAIL("module list not found");
    S[K_InitializationPhase] = Rel(p, o - 0x11, 1); S[K_KeLoaderBlock] = Rel(p, o + 5, 0); S[K_PsLoadedModuleList] = Rel(p, o + 18, 0);
    S[K_LoaderListOffset] = 0x10;

    /* crash dump control block, tested at the start of IoWriteCrashDump(KiBugCheckData 0 to 4, ...) */
    for (w = BAD, o = 0; (o = Find(p, "48 8B 05 ?? ?? ?? ?? 48 89 44 24 20 E8 ?? ?? ?? ??", o, p->size, &n)) != BAD; o++) {
        if (Rel(p, o + 3, 0) != S[K_KiBugCheckData] + 0x20) continue;
        if (w != BAD) FAIL("crash dump call found twice");
        w = o + 12;
    }
    if (w == BAD || (w = ToFile(p, Call(p, w))) == BAD) FAIL("crash dump call not found");
    if ((o = Find(p, build >= 10240 ? "E8 ?? ?? ?? ?? 48 8B 0D ?? ?? ?? ?? 48 85 C9 0F 84" :
                     w80 ? "E8 ?? ?? ?? ?? 4C 8B 1D ?? ?? ?? ?? 4D 85 DB 0F 84" : "E8 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 85 C0 0F 84", w, w + 0x140, &n)) == BAD || n != 1) FAIL("dump control block not found");
    S[K_IopDumpControlBlock] = Rel(p, o + 8, 0);

    /* KTHREAD.InitialStack */
    o = ToFile(p, Export(p, "IoGetInitialStack"));
    if (o == BAD || !At(p, o, "65 48 8B 04 25 88 01 00 00 48 8B 40 ?? C3")) FAIL("thread layout not recognised");
    S[K_InitialStack] = b[o + 12];

    /* hibernation: the start of the dump driver, and the first processor's loop, which is the same for both rounds */
    if ((hib = FindOne(p, w80 ? "0F 31 48 8B 8B A0 00 00 00 48 C1 E2 20 48 0B C2 48 8B F8 E8 ?? ?? ?? ?? 4C 63 F8 0F 31"
                              : "0F 31 ?? 8B ?? ?? 00 00 00 48 C1 E2 20 48 0B C2 48 8B ?? E8 ?? ?? ?? ?? 48 63 ?? 0F 31")) == BAD) FAIL("hibernation start not found");
    hib += 19;
    if ((poll = FindOne(p, w10 ? "E8 ?? ?? ?? ?? 41 B8 01 00 00 00 49 8B D5 49 8B CE E8" : "E8 ?? ?? ?? ?? 41 B8 01 00 00 00 49 8B D5 48 8B CE E8")) == BAD) FAIL("hibernation loop not found");
    if ((w = FuncStart(p, ToRva(p, poll), &e)) == BAD || (o = Find(p, "4C 8B 2D ?? ?? ?? ??", w, poll, &n)) == BAD || n != 1) FAIL("hibernation counters not found");
    S[K_HiberDumpInit] = Call(p, hib); S[K_HiberPoll] = Call(p, poll); S[K_HiberInfo] = Rel(p, o + 3, 0);
    S[K_HiberCpus] = BY_BUILD(0xFC, 0xFC, 0x108, 0x100); S[K_HiberBootMap] = build >= 10240 ? 0x20 : 0x18;
    /* only checks what the screen code relies on: registers, the processors' array, their page counters, the map of round 1 */
    if (Find(p, w10 ? "44 8A E2 4C 8B F1" : "44 8A FA 48 8B F1 E8", w, poll + 1, &n) == BAD ||
        Find(p, w10 ? "49 8B AE 08 01 00 00" : build == 10240 ? "4C 8B B1 10 01 00 00" : "4C 8B B1 00 01 00 00", w, poll, &n) == BAD ||
        Find(p, w10 ? "48 01 45 38" : "49 01 46 38", poll, e, &n) == BAD) FAIL("hibernation loop not recognised");
    if ((w = FuncStart(p, ToRva(p, hib), &e)) == BAD || Find(p, BY_BUILD("4C 8D 63 18", "49 8D 76 18", "4C 8D 63 20", "4C 8D 6B 20"), w, hib, &n) == BAD ||
        !At(p, hib - 17, BY_BUILD("48 8B 8B A0 00 00 00", "49 8B 8E A0 00 00 00", "48 8B 8B A8 00 00 00", "48 8B 8B A8 00 00 00"))) FAIL("hibernation page map not recognised");

    /* boot: the kernel picks bootvid by itself when the loader has no graphics screen for it */
    if ((sel = FindOne(p, BY_BUILD("48 39 B0 B8 00 00 00 74 3D 84 DB 74 ?? BA 03 00 00 00", "48 39 B0 B8 00 00 00 0F 84 ?? ?? ?? ??",
                                   "48 39 B0 B8 00 00 00 0F 84 ?? ?? ?? ??", "48 39 B0 20 01 00 00 0F 84 ?? ?? ?? ??"))) == BAD) FAIL("boot display selection not found");
    if (w80) { if (!At(p, sel + 9 + b[sel + 8], "84 DB 74 ?? BA 02 00 00 00")) FAIL("boot display selection not recognised"); }
    else if ((o = ToFile(p, ToRva(p, sel) + 13 + U32(sel + 9))) == BAD || !At(p, o, "84 DB 0F 84")) FAIL("boot display selection not recognised");
    /* quiet boot: strstr(options, "BOOTLOGO") tells the driver to leave the screen mode alone */
    if ((logo = OptionTest(p, "BOOTLOGO", strstr_)) == BAD || !At(p, logo + 5, "48 85 C0 0F 94 C2")) FAIL("BOOTLOGO test not recognised");
    /* strstr(options, "NOGUIBOOT"); then text off, and DisplayBootBitmap(FALSE) */
    if ((gui = OptionTest(p, "NOGUIBOOT", strstr_)) == BAD) FAIL("NOGUIBOOT test not recognised");
    if (w10) {
        txt = gui + 10;
        if (!At(p, gui + 5, "48 85 C0 75 ?? 33 C9 E8") || Call(p, gui + 12) != S[K_InbvEnableDisplayString]) FAIL("boot text switch not recognised");
        boot = Find(p, "41 8B CF E8 ?? ?? ?? ?? 33 C9 E8", gui, gui + 0x60, &n) + 8;
    } else if (w80) {
        txt = gui + 22;                             /* text off: mov [switch], bl (0) at gui + 20 */
        o = ToFile(p, S[K_InbvEnableDisplayString]);
        if (!At(p, gui + 5, "48 85 C0 0F 85 ?? ?? ?? ?? 8A 05 ?? ?? ?? ?? 88 1D ?? ?? ?? ?? 84 C0 74") || o == BAD ||
            !At(p, o, "8A 05 ?? ?? ?? ?? 88 0D") || Rel(p, o + 2, 0) != Rel(p, txt, 0)) FAIL("boot text switch not recognised");
        boot = Find(p, "8B CF 48 89 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? 33 C9 E8", gui, gui + 0xA0, &n) + 14;
    } else {
        txt = Find(p, "8A 05 ?? ?? ?? ?? 40 88 3D ?? ?? ?? ?? 84 C0", gui, gui + 0x20, &n) + 8;
        if (n != 1) FAIL("boot text switch not recognised");
        boot = build == 9600 ? Find(p, "8B CB 48 89 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? 33 C9 E8", gui, gui + 0xA0, &n) + 14
                             : Find(p, "8B CB E8 ?? ?? ?? ?? 33 C9 E8", gui, gui + 0xA0, &n) + 7;
    }
    if (n != 1) FAIL("boot screen call not recognised");

    /* the function through which WDDM drivers register; see NtOwnershipChange */
    own = ToFile(p, Export(p, "InbvNotifyDisplayOwnershipChange"));
    if (own == BAD || !At(p, own, w10 ? "48 83 EC 28 48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 48 8B 40 10" : "48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 4C 8B 40 10")) FAIL("display ownership function not recognised");
    S[K_InbvDriverTable] = Rel(p, own + (w10 ? 7 : 3), 0);

    /* the text services for native programs: where NtDisplayString and NtDrawText hand the text to the graphics console */
    dsp = TextCall(p, "48 8B CF E8 ?? ?? ?? ?? 8A D8 33 D2 48 8B CF E8", 3); drw = TextCall(p, "49 8B 4E 08 E8 ?? ?? ?? ?? 8B", 4);
    if (dsp == BAD || drw == BAD || dsp == drw) FAIL("text services for native programs not found");

    for (i = 0; i < sizeof(need); i++) if (!S[need[i]]) FAIL("a kernel address is missing");
    if (w10 && !AddPad(p)) return 0;
    if (!AddSection(p, Blob8Data, BLOB8_LEN, 0xE8000020, &rva, &raw, osize)) return 0;
    for (i = 0; i < K_COUNT; i++) {
        k = i == K_LoaderListOffset || i == K_InitialStack || i == K_HiberCpus || i == K_HiberBootMap;     /* plain numbers */
        P32(raw + BLOB8_OFF_KSYM + 4 * i) = k || !S[i] ? S[i] : S[i] - (rva + BLOB8_OFF_KSYM);
    }

    Redirect(p, stop, rva + BLOB8_OFF_STOP);
    Jump64(p, dump, rva + BLOB8_OFF_DUMP, 5);
    Jump64(p, shut, rva + BLOB8_OFF_SHUTDOWN, 5);
    Jump64(p, own, rva + BLOB8_OFF_OWNER, 5);
    Redirect(p, dsp, rva + BLOB8_OFF_DISPLAYTEXT);
    Redirect(p, drw, rva + BLOB8_OFF_DRAWTEXT);
    Redirect(p, hib, rva + BLOB8_OFF_HIBER);
    Redirect(p, poll, rva + (w10 ? BLOB8_OFF_POLL10 : BLOB8_OFF_POLL81));
    if (w80) b[sel + 7] = 0xEB;                     /* always "no graphics screen" */
    else { b[sel + 7] = 0x90; b[sel + 8] = 0xE9; }
    b[logo] = 0xB8; P32(logo + 1) = 0;              /* BOOTLOGO never found: set the mode */
    b[gui] = 0xB8; P32(gui + 1) = 0;                /* NOGUIBOOT never found */
    if (w80) {
        /* text on: mov al, [x] / mov [switch], bl (0) / test al, al -> mov [switch], dil (1) / cmp byte [x], 0 */
        o = gui + 14; k = Rel(p, o + 2, 0); n = Rel(p, txt, 0); w = ToRva(p, o);
        b[o] = 0x40; b[o + 1] = 0x88; b[o + 2] = 0x3D; P32(o + 3) = n - w - 7;
        b[o + 7] = 0x80; b[o + 8] = 0x3D; P32(o + 9) = k - w - 14; b[o + 13] = 0;
    } else if (w10) { b[txt] = 0xB1; b[txt + 1] = 1; } /* text on: mov cl, 1 */
    else b[txt] = 0x1D;                             /* text on: mov [flag], bl (1) instead of dil (0) */
    b[boot] = 0xB1; b[boot + 1] = 1;                /* mov cl, 1: text mode */
    Checksum(p, *osize);
    return b;
}

#include "ntpatch11x64.h"

#undef  NT8
#undef  K_COUNT
#define K_COUNT 20