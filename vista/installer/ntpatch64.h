/*
 * x64 half of ntpatch6.h (included by it for PreBoot-Vista-11-x64.exe): Windows Vista (build 6000-6002) and Windows 7 (7600-7601) x64 kernels.
 * C version of kernel\patch-kernel64.ps1: same patterns, same edits, byte-identical output.
 */
#include "x64/ntbsod-layout.h"

extern const BYTE Blob64Data[], Blob64DataEnd[];
#define BLOB64_LEN ((DWORD)(Blob64DataEnd - Blob64Data))

/* RVA a RIP-relative operand points to: disp32 at file offset off, extra bytes of immediate after it */
static DWORD Rel(const PE *p, DWORD off, DWORD extra) { return ToRva(p, off) + 4 + extra + U32(off); }

/* Does the code at file offset off match pat? */
static BOOL At(const PE *p, DWORD off, const CHAR *pat)
{
    DWORD n;
    return off < p->size - 128 && Find(p, pat, off, off + 64, &n) == off;
}

/* x64 code is RIP-relative, so no relocations are involved */
static void Jump64(PE *p, DWORD off, DWORD target, DWORD n)
{
    DWORD i;
    p->b[off] = 0xE9; P32(off + 1) = target - ToRva(p, off) - 5;
    for (i = 5; i < n; i++) p->b[off + i] = 0x90;
}

/* File offset of the only call strstr(options, name), or BAD */
static DWORD OptionTest(const PE *p, const CHAR *name, DWORD strstr_)
{
    DWORD at = 0, o, n, s, found = BAD;
    while ((o = Find(p, "48 8D 15 ?? ?? ?? ?? ?? 8B ?? E8 ?? ?? ?? ??", at, p->size, &n)) != BAD) {
        at = o + 1;
        if (Call(p, o + 10) != strstr_ || (s = ToFile(p, Rel(p, o + 3, 0))) == BAD || !SameStr((const CHAR *)p->b + s, name)) continue;
        if (found != BAD) return BAD;
        found = o + 10;
    }
    return found;
}

/* File offset of the function called right after pat, which must be the only match in [from, to), or BAD */
static DWORD Callee(const PE *p, const CHAR *pat, DWORD from, DWORD to)
{
    DWORD n, o = Find(p, pat, from, to, &n);
    return n == 1 ? ToFile(p, Call(p, o + (Len(pat) + 1) / 3)) : BAD;
}

/* p->b is already a copy of the kernel, with room for the blob behind it */
static BYTE *PatchKernel64(PE *p, DWORD build, DWORD *osize)
{
    static const struct { int k; const CHAR *name; } ex[] = {
        { K_InbvDisplayString, "InbvDisplayString" }, { K_Sprintf, "sprintf" }, { K_MmIsAddressValid, "MmIsAddressValid" },
        { K_NtBuildNumber, "NtBuildNumber" }, { K_KiBugCheckData, "KiBugCheckData" }, { K_InbvSetTextColor, "InbvSetTextColor" },
        { K_InbvEnableDisplayString, "InbvEnableDisplayString" }, { K_InbvAcquireDisplayOwnership, "InbvAcquireDisplayOwnership" },
        { K_InbvResetDisplay, "InbvResetDisplay" }, { K_InbvSolidColorFill, "InbvSolidColorFill" } };
    DWORD S[K_COUNT], i, n, o, at, w, stop, alt, shut, idle, hibt = 0, hib, prog = 0, hpg = 0, gfx = 0, sos, gui, strstr_;
    static const CHAR *const vex[] = { "MmMapIoSpace", "MmUnmapIoSpace", "HalPrivateDispatchTable" };
    DWORD vini, vres, vstr, vfill, vblt, vb2s, vs2b, vk[3];
    DWORD cert, len, sa, fa, hdr, last, rva, raw, rs;
    BOOL w7 = build >= 7600; BYTE *b = p->b; unsigned long long c;

    memset(S, 0, sizeof(S));
    for (i = 0; i < sizeof(ex) / sizeof(ex[0]); i++) if (!(S[ex[i].k] = Export(p, ex[i].name))) FAIL("a kernel export is missing");
    if (!(strstr_ = Export(p, "strstr"))) FAIL("strstr not found");

    /* STOP message block */
    if ((o = FindOne(p, "40 84 ED 0F 85 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 33 D2 B9 7F 00 00 40 E8")) == BAD) FAIL("STOP message block not found");
    stop = o + 9; alt = stop + U32(o + 5);
    if (Call(p, stop + 7) != S[K_InbvDisplayString]) FAIL("STOP block does not start with InbvDisplayString");
    if (!At(p, alt, "48 85 FF 74 08 48 8B CF E8 ?? ?? ?? ?? 48 85 DB 74 08 48 8B CB E8 ?? ?? ?? ?? 48 8B 8C 24 B0 00 00 00 48 33 CC E8")) FAIL("end of the STOP block not recognised");
    S[K_BugCheckDisplayDone] = ToRva(p, alt + 26);

    /* module lists */
    if (w7) {
        if ((o = FindOne(p, "83 3D ?? ?? ?? ?? 02 49 8B F9 45 8B E0 48 8B F2 48 8B E9 73 0D 4C 8B 1D ?? ?? ?? ?? 49 83 C3 10 EB 07 4C 8D 1D ?? ?? ?? ??")) == BAD) FAIL("module list not found");
        S[K_InitializationPhase] = Rel(p, o + 2, 1); S[K_KeLoaderBlock] = Rel(p, o + 24, 0); S[K_PsLoadedModuleList] = Rel(p, o + 37, 0);
    } else {
        if ((o = FindOne(p, "83 3D ?? ?? ?? ?? 02 48 8D 1D ?? ?? ?? ?? 49 8B F9 48 0F 42 1D ?? ?? ?? ??")) == BAD) FAIL("module list not found");
        S[K_InitializationPhase] = Rel(p, o + 2, 1); S[K_PsLoadedModuleList] = Rel(p, o + 10, 0); S[K_KeLoaderBlock] = Rel(p, o + 21, 0);
    }

    /* crash dump control block, tested at the start of IoWriteCrashDump(KiBugCheckData 0 to 4, ...) */
    for (w = BAD, at = 0; (o = Find(p, "48 89 44 24 28 48 8B 05 ?? ?? ?? ?? 48 89 44 24 20 E8 ?? ?? ?? ??", at, p->size, &n)) != BAD; at = o + 1) {
        if (Rel(p, o + 8, 0) != S[K_KiBugCheckData] + 0x20) continue;
        if (w != BAD) FAIL("crash dump call found twice");
        w = o + 17;
    }
    if (w == BAD || (w = ToFile(p, Call(p, w))) == BAD) FAIL("crash dump call not found");
    if ((o = Find(p, "E8 ?? ?? ?? ?? 48 39 ?? ?? ?? ?? ?? 0F 84", w, w + 0x60, &n)) == BAD || (b[o + 7] != 0x1D && b[o + 7] != 0x3D)) FAIL("dump control block not found");
    S[K_IopDumpControlBlock] = Rel(p, o + 8, 0);

    /* shutdown screen */
    if ((shut = FindOne(p, w7 ? "8D 4A 03 E8 ?? ?? ?? ?? 8D 4A 05 4C 8B C8 E8 ?? ?? ?? ?? 48 8B D8 4D 85 C9 74 ??"
                              : "8D 4A 03 E8 ?? ?? ?? ?? 8D 4A 05 4C 8B C8 E8 ?? ?? ?? ?? 4D 85 C9 48 8B D8 74 ??")) == BAD) FAIL("shutdown bitmaps not found");
    idle = shut + 27 + b[shut + 26];
    if (!At(p, idle, "FF 15 ?? ?? ?? ?? EB F8")) FAIL("shutdown idle loop not recognised");
    S[K_PopShutdownIdle] = ToRva(p, idle);

    if (w7) {
        /* No hibernation screen left: hook the start of the save, and the function that writes a run of pages.
         * The other patterns only check the fields that CountHiberPages reads. */
        if ((hib = FindOne(p, "C7 06 01 00 00 00 80 7D 00 00 74 ?? 0F 31 48 8B 8D 80 00 00 00 48 C1 E2 20")) == BAD) FAIL("hibernation start not found");
        hib += 12; S[K_PopHiberDisplayDone] = ToRva(p, hib) + 9;
        if ((hpg = FindOne(p, "48 89 5C 24 18 48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 30 4C 8B A9 ?? ?? 00 00 49 8B F1 4D 8B F0")) == BAD) FAIL("hibernation page writer not found");
        S[K_PopHiberPagesDone] = ToRva(p, hpg) + 5;
        for (n = 0, at = 0; (o = Find(p, "4C 8B CB 48 8B CF 48 89 44 24 20 E8 ?? ?? ?? ??", at, p->size, &i)) != BAD; at = o + 1) if (Call(p, o + 11) == ToRva(p, hpg)) n++;
        if (n != 2) FAIL("hibernation page writer calls not recognised");
        if (FindOne(p, "4C 8B 51 40 48 8D 41 28 49 8B F9 49 8B F0 48 8B EA 48 8B D9 4C 3B D0 74 21 49 8B 02 48 89 41 40 4D 8B 42 20 49 8B 4A 18 49 8B 42 28") == BAD) FAIL("hibernation page walker not found");
        if (FindOne(p, "8B 53 48 4C 8D 44 24 30 48 83 C1 08 E8") == BAD) FAIL("hibernation page bitmap not found");
        /* the kernel's own boot animation: when it cannot start, the kernel falls back to the boot video driver */
        if ((gfx = FindOne(p, "E8 ?? ?? ?? ?? 41 3B C4 7D ?? E8 ?? ?? ?? ?? 41 B8 07 00 00 00")) == BAD ||
            Call(p, gfx + 10) != S[K_InbvAcquireDisplayOwnership]) FAIL("boot animation not recognised");
    } else {
        if ((hibt = FindOne(p, "F6 ?? 05 08 0F 85 ?? ?? ?? ?? E8 ?? ?? ?? ?? 84 C0 0F 84 ?? ?? ?? ?? B9 02 00 00 00 E8 ?? ?? ?? ??")) == BAD) FAIL("hibernation screen not found");
        hib = hibt + 23; o = hibt + 10 + U32(hibt + 6);
        if (o != hib + U32(hibt + 19) || !At(p, o, "0F 31 48 8B ?? ?? 00 00 00 48 C1 E2 20")) FAIL("end of the hibernation screen setup not recognised");
        S[K_PopHiberDisplayDone] = ToRva(p, o);
        if ((prog = FindOne(p, "48 83 EC 28 F6 41 05 08 75 11 E8 ?? ?? ?? ?? 84 C0 74 08 8D 4A 01 E8 ?? ?? ?? ?? 48 83 C4 28 C3")) == BAD) FAIL("hibernation progress function not found");
    }

    /* boot options */
    if ((sos = OptionTest(p, "SOS", strstr_)) == BAD) FAIL("SOS test not recognised");
    if ((gui = OptionTest(p, "NOGUIBOOT", strstr_)) == BAD) FAIL("NOGUIBOOT test not recognised");
    for (i = 0; i < K_COUNT; i++) if (!S[i] && i != K_LoaderListOffset && i != K_IatKeGetCurrentIrql && (w7 || i != K_PopHiberPagesDone)) FAIL("a kernel address is missing");

    /* the boot video driver built into x64 kernels: ours takes over its start, reset and text output, and the
     * functions that draw bitmaps and fill rectangles (nothing to do in text mode) return at once */
    if ((o = ToFile(p, S[K_InbvDisplayString])) == BAD || (vstr = Callee(p, "48 8B 4C 24 40", o, o + 0x60)) == BAD) FAIL("VidDisplayString not found");
    if ((o = ToFile(p, S[K_InbvResetDisplay])) == BAD || !At(p, o, "48 83 EC 28 80 3D ?? ?? ?? ?? 00 74 14 83 3D ?? ?? ?? ?? 00 75 0B B1 01 E8") ||
        (vres = ToFile(p, Call(p, o + 24))) == BAD) FAIL("VidResetDisplay not found");
    if ((o = ToFile(p, S[K_InbvSolidColorFill])) == BAD || (vfill = Callee(p, "89 44 24 20", o, o + 0x60)) == BAD) FAIL("VidSolidColorFill not found");
    if ((o = FindOne(p, "EB 02 32 D2 8B CB E8")) == BAD || (vini = ToFile(p, Call(p, o + 6))) == BAD) FAIL("VidInitialize not found");
    if ((o = FindOne(p, "33 D2 41 B8 E0 01 00 00 E8")) == BAD || (vblt = ToFile(p, Call(p, o + 8))) == BAD) FAIL("VidBitBlt not found");
    if ((o = FindOne(p, "8D 14 D5 EB 00 00 00 E8")) == BAD || (vb2s = ToFile(p, Call(p, o + 7))) == BAD ||
        !At(p, vb2s, "48 83 EC 48 8B C2 BA 04 00 00 00")) FAIL("VidBufferToScreenBlt not found");
    if ((vs2b = FindOne(p, "48 89 5C 24 10 44 89 4C 24 20 48 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 20 8B FA 8B DA 8D 72 05")) == BAD) FAIL("VidScreenToBufferBlt not found");
    for (i = 0; i < 3; i++) if (!(vk[i] = Export(p, vex[i]))) FAIL("a kernel export for the video driver is missing");

    /* drop the signature block: it does not apply to the changed file */
    len = p->size; cert = U32(p->opt + 144);
    if (cert) {
        if (cert > len || cert + U32(p->opt + 148) != len) FAIL("signature is not at the end of the file");
        P32(p->opt + 144) = 0; P32(p->opt + 148) = 0; len = cert;
    }

    /* new section */
    sa = U32(p->opt + 32); fa = U32(p->opt + 36); hdr = p->sh + 40 * p->ns; last = hdr - 40;
    if (hdr + 40 > U32(p->opt + 60)) FAIL("no room for a section header");
    for (i = 0; i < 40; i++) if (b[hdr + i]) FAIL("section header slot is not empty");
    rva = (U32(last + 12) + U32(last + 8) + sa - 1) & ~(sa - 1);
    if (rva != U32(p->opt + 56)) FAIL("unexpected image size");
    raw = (len + fa - 1) & ~(fa - 1); rs = (BLOB64_LEN + fa - 1) & ~(fa - 1);
    memset(b + len, 0, raw + rs - len);
    memcpy(b + raw, Blob64Data, BLOB64_LEN);
    memcpy(b + hdr, ".ntbsod", 7);
    P32(hdr + 8) = BLOB64_LEN; P32(hdr + 12) = rva; P32(hdr + 16) = rs; P32(hdr + 20) = raw;
    P32(hdr + 36) = 0xE8000020;     /* code, not paged, execute, read, write (the video driver has variables) */
    *(WORD *)(b + p->opt - 18) = (WORD)(p->ns + 1);
    P32(p->opt + 56) = (rva + BLOB64_LEN + sa - 1) & ~(sa - 1);
    for (i = 0; i < K_COUNT; i++) P32(raw + BLOB64_OFF_KSYM + 4 * i) = S[i] ? S[i] - (rva + BLOB64_OFF_KSYM) : 0;
    P32(raw + BLOB64_OFF_KSYM + 4 * K_LoaderListOffset) = w7 ? 0x10 : 0;
    for (i = 0; i < 3; i++) P32(raw + BLOB64_OFF_VID_KSYM + 4 * i) = vk[i] - (rva + BLOB64_OFF_VID_KSYM);

    /* hooks */
    Jump64(p, stop, rva + BLOB64_OFF_BSOD_ENTRY, 7);
    Jump64(p, shut, rva + BLOB64_OFF_SHUTDOWN_ENTRY, 8);
    if (w7) {
        Jump64(p, hib, rva + BLOB64_OFF_HIBER_ENTRY7, 9);
        Jump64(p, hpg, rva + BLOB64_OFF_HIBER_PAGES, 5);
        b[gfx] = 0xB8; P32(gfx + 1) = 0xC0000001;   /* mov eax, STATUS_UNSUCCESSFUL */
    } else {
        Jump64(p, hib, rva + BLOB64_OFF_HIBER_ENTRY, 10);
        Jump64(p, prog, rva + BLOB64_OFF_HIBER_PROGRESS, 8);
        for (i = 4; i < 10; i++) b[hibt + i] = 0x90;    /* never skip it */
    }
    Jump64(p, vini, rva + BLOB64_OFF_VID_INIT, 5);
    Jump64(p, vres, rva + BLOB64_OFF_VID_RESET, 5);
    Jump64(p, vstr, rva + BLOB64_OFF_VID_STRING, 5);
    b[vfill] = b[vblt] = b[vb2s] = b[vs2b] = 0xC3;
    b[sos] = 0xB8; P32(sos + 1) = 1;                /* SOS always found */
    b[gui] = 0xB8; P32(gui + 1) = 0;                /* NOGUIBOOT never found */

    /* PE checksum */
    *osize = raw + rs; P32(p->opt + 64) = 0;
    for (c = 0, i = 0; i < *osize; i += 2) { c += *(const WORD *)(b + i); c = (c & 0xFFFF) + (c >> 16); }
    P32(p->opt + 64) = (DWORD)((c & 0xFFFF) + (c >> 16)) + *osize;
    return b;
}

#include "ntpatch8x64.h"

/* Returns a new buffer with the patched kernel (*osize bytes) or 0; the input is not changed. */
static BYTE *PatchKernel(const BYTE *in, DWORD size, DWORD *osize)
{
    PE pe, *p = &pe; BYTE *b; DWORD build;
    if (!(b = Alloc(size + (BLOB64_LEN > BLOB8_LEN ? BLOB64_LEN : BLOB8_LEN) + 0x1000))) FAIL("out of memory");
    memcpy(b, in, size);
    if (!OpenPe(p, b, size)) FAIL("not a Windows kernel");
    if (!p->x64) FAIL("this is a 32-bit kernel, which needs PreBoot-Vista-10-x86.exe");
    if (HasSection(p, ".ntbsod")) FAIL("already patched");
    build = KernelBuild(b, size);
    if (IsNt8(build)) return PatchKernel8(p, build, osize);
    if (IsNt11(build)) return PatchKernel11(p, osize);
    if (!(build >= 6000 && build <= 6002) && build != 7600 && build != 7601) FAIL("this kernel version is not supported");
    return PatchKernel64(p, build, osize);
}
