/*
 * Patches a Windows Vista (build 6000-6002) or Windows 7 (7600-7601) kernel in memory. x86 here, x64 in
 * ntpatch64.h. C version of
 * kernel\patch-kernel6.ps1: same patterns, same edits, byte-identical output.
 * Every site is found by pattern; anything unexpected stops the patch (PatchError says what).
 */
#include "ntbsod6-syms.h"

static const CHAR *PatchError;

typedef struct {
    BYTE *b; DWORD size;                /* file */
    DWORD opt, sh, ns, base;            /* optional header, section table, section count, image base (x86) */
    DWORD dir;                          /* data directories */
    BOOL  x64;
} PE;

#define U16(o) (*(const WORD *)(p->b + (o)))
#define U32(o) (*(const DWORD *)(p->b + (o)))
#define P32(o) (*(DWORD *)(p->b + (o)))
#define BAD    ((DWORD)-1)
#define FAIL(s) do { PatchError = (s); return 0; } while (0)

static BOOL OpenPe(PE *p, BYTE *b, DWORD size)
{
    DWORD nt;
    p->b = b; p->size = size;
    if (size < 0x1000 || U16(0) != 0x5A4D) return FALSE;
    nt = U32(0x3c);
    if (nt > size - 0x400 || U32(nt) != 0x4550) return FALSE;
    p->x64 = U16(nt + 4) == 0x8664 && U16(nt + 24) == 0x20B;
    if (!p->x64 && (U16(nt + 4) != 0x14C || U16(nt + 24) != 0x10B)) return FALSE;
    p->dir = nt + 24 + (p->x64 ? 112 : 96);
    p->ns = U16(nt + 6); p->opt = nt + 24; p->sh = p->opt + U16(nt + 20); p->base = U32(p->opt + 28);
    return p->ns && p->sh + 40 * p->ns <= size;
}

static DWORD ToFile(const PE *p, DWORD rva)
{
    DWORD i, o;
    for (i = 0, o = p->sh; i < p->ns; i++, o += 40)
        if (rva >= U32(o + 12) && rva - U32(o + 12) < U32(o + 16)) {
            rva = rva - U32(o + 12) + U32(o + 20);
            return rva < p->size - 64 ? rva : BAD;
        }
    return BAD;
}

static DWORD ToRva(const PE *p, DWORD off)
{
    DWORD i, o;
    for (i = 0, o = p->sh; i < p->ns; i++, o += 40)
        if (off >= U32(o + 20) && off - U32(o + 20) < U32(o + 16)) return off - U32(o + 20) + U32(o + 12);
    return BAD;
}

static BOOL HasSection(const PE *p, const CHAR *name)
{
    DWORD i, o;
    for (i = 0, o = p->sh; i < p->ns; i++, o += 40) if (EqualNI((const CHAR *)p->b + o, name, Len(name))) return TRUE;
    return FALSE;
}

static int Hex(CHAR c) { return c >= 'a' ? c - 'a' + 10 : c >= 'A' ? c - 'A' + 10 : c - '0'; }

/* pat: "38 5D 0C ?? E8". Finds it in [from, to); *count = number of matches, returns the first. */
static DWORD Find(const PE *p, const CHAR *pat, DWORD from, DWORD to, DWORD *count)
{
    BYTE v[64], any[64]; DWORD n = 0, i, k, first = BAD;
    for (; *pat && n < 64; n++) {
        any[n] = *pat == '?'; v[n] = any[n] ? 0 : (BYTE)(Hex(pat[0]) * 16 + Hex(pat[1]));
        pat += 2; while (*pat == ' ') pat++;
    }
    *count = 0;
    if (to > p->size) to = p->size;
    for (i = from; i + n <= to; i++) {
        if (p->b[i] != v[0]) continue;
        for (k = 1; k < n && (any[k] || p->b[i + k] == v[k]); k++) ;
        if (k == n) { if (!*count) first = i; ++*count; }
    }
    return first;
}

static DWORD FindOne(const PE *p, const CHAR *pat)
{
    DWORD n, o = Find(p, pat, 0, p->size, &n);
    return n == 1 ? o : BAD;
}

/* RVA called by the E8 at file offset off */
static DWORD Call(const PE *p, DWORD off)
{
    if (off >= p->size - 8 || p->b[off] != 0xE8) return BAD;
    return ToRva(p, off) + 5 + U32(off + 1);
}

static BOOL SameStr(const CHAR *a, const CHAR *b) { while (*a && *a == *b) a++, b++; return *a == *b; }

static DWORD Export(const PE *p, const CHAR *name)
{
    DWORD ed = ToFile(p, U32(p->dir)), i, n, fn, nm, od, s;
    if (ed == BAD) return 0;
    n = U32(ed + 24); fn = ToFile(p, U32(ed + 28)); nm = ToFile(p, U32(ed + 32)); od = ToFile(p, U32(ed + 36));
    if (fn == BAD || nm == BAD || od == BAD) return 0;
    for (i = 0; i < n; i++)
        if ((s = ToFile(p, U32(nm + 4 * i))) != BAD && SameStr((const CHAR *)p->b + s, name)) return U32(fn + 4 * U16(od + 2 * i));
    return 0;
}

/* The one place that matches the pattern shortly after a call to SeSinglePrivilegeCheck and has its own call at +at */
static DWORD TextCall(const PE *p, const CHAR *pat, DWORD at)
{
    DWORD f = Export(p, "SeSinglePrivilegeCheck"), o, k, n, hit = BAD;
    if (!f) return BAD;
    for (o = 0x200; (o = Find(p, pat, o, p->size, &n)) != BAD; o++) {
        for (k = o - 0x200; k < o; k++) if (p->b[k] == 0xE8 && Call(p, k) == f) break;
        if (k == o) continue;
        if (hit != BAD) return BAD;
        hit = o + at;
    }
    return hit;
}

/* Import slot of dll!name; dll as "hal.dll" */
static DWORD Import(const PE *p, const CHAR *dll, const CHAR *name)
{
    DWORD d = ToFile(p, U32(p->opt + 104)), t, q, s;
    for (; d != BAD && U32(d + 12); d += 20) {
        if ((s = ToFile(p, U32(d + 12))) == BAD || !EqualNI((const CHAR *)p->b + s, dll, Len(dll) + 1)) continue;
        if ((t = ToFile(p, U32(d))) == BAD) return 0;
        for (q = 0; U32(t + 4 * q); q++)
            if (!(U32(t + 4 * q) >> 31) && (s = ToFile(p, U32(t + 4 * q))) != BAD && SameStr((const CHAR *)p->b + s + 2, name)) return U32(d + 16) + 4 * q;
    }
    return 0;
}

/* The same for a 64-bit kernel */
static DWORD Import64(const PE *p, const CHAR *dll, const CHAR *name)
{
    DWORD d = ToFile(p, U32(p->dir + 8)), t, q, s;
    for (; d != BAD && U32(d + 12); d += 20) {
        if ((s = ToFile(p, U32(d + 12))) == BAD || !EqualNI((const CHAR *)p->b + s, dll, Len(dll) + 1)) continue;
        if ((t = ToFile(p, U32(d))) == BAD) return 0;
        for (q = 0; U32(t + 8 * q) || U32(t + 8 * q + 4); q++)
            if (!(U32(t + 8 * q + 4) >> 31) && (s = ToFile(p, U32(t + 8 * q))) != BAD && SameStr((const CHAR *)p->b + s + 2, name)) return U32(d + 16) + 8 * q;
    }
    return 0;
}

static DWORD HalImport(const PE *p, const CHAR *name) { return Import(p, "hal.dll", name); }

/* Remove relocations that touch [rva, rva + n) */
static void NoReloc(PE *p, DWORD rva, DWORD n)
{
    DWORD o = ToFile(p, U32(p->opt + 136)), e = o + U32(p->opt + 140), q, at;
    for (; o < e && U32(o + 4); o += U32(o + 4)) {
        if (U32(o) + 0x1000 <= rva || U32(o) >= rva + n) continue;
        for (q = o + 8; q < o + U32(o + 4); q += 2) {
            at = U32(o) + (U16(q) & 0xFFF);
            if ((U16(q) >> 12) && at + 4 > rva && at < rva + n) *(WORD *)(p->b + q) = 0;
        }
    }
}

static void Jump(PE *p, DWORD off, DWORD target, DWORD n)
{
    DWORD rva = ToRva(p, off), i;
    p->b[off] = 0xE9; P32(off + 1) = target - rva - 5;
    for (i = 5; i < n; i++) p->b[off + i] = 0x90;
    NoReloc(p, rva, n);
}

/* pointer operand (imm32 VA at file offset off) -> RVA */
#define PTR(off) (U32(off) - p->base)

/* Build number of a kernel, 0 if it is not one */
static DWORD KernelBuild(BYTE *b, DWORD size)
{
    PE pe, *p = &pe; DWORD o;
    if (!OpenPe(p, b, size) || !(o = Export(p, "NtBuildNumber")) || (o = ToFile(p, o)) == BAD) return 0;
    return U32(o) & 0xFFFF;
}

/* TRUE if this kernel already carries our section */
static BOOL KernelIsPatched(BYTE *b, DWORD size)
{
    PE pe;
    return OpenPe(&pe, b, size) && HasSection(&pe, ".ntbsod");
}

/* Adds the .ntbsod section after the last one, and drops the signature. p->b must have room for it. */
static BOOL AddSection(PE *p, const BYTE *data, DWORD blob, DWORD flags, DWORD *prva, DWORD *praw, DWORD *osize)
{
    BYTE *b = p->b; DWORD size = p->size, len, cert, sa, fa, hdr, last, rva, raw, rs, i;

    /* drop the signature block: it does not apply to the changed file */
    len = size; cert = U32(p->dir + 32);
    if (cert) {
        if (cert > size || cert + U32(p->dir + 36) != size) FAIL("signature is not at the end of the file");
        P32(p->dir + 32) = 0; P32(p->dir + 36) = 0; len = cert;
    }

    /* new section */
    sa = U32(p->opt + 32); fa = U32(p->opt + 36); hdr = p->sh + 40 * p->ns; last = hdr - 40;
    if (hdr + 40 > U32(p->opt + 60)) FAIL("no room for a section header");
    for (i = 0; i < 40; i++) if (b[hdr + i]) FAIL("section header slot is not empty");
    rva = (U32(last + 12) + U32(last + 8) + sa - 1) & ~(sa - 1);
    if (rva != U32(p->opt + 56)) FAIL("unexpected image size");
    raw = (len + fa - 1) & ~(fa - 1); rs = (blob + fa - 1) & ~(fa - 1);
    memset(b + len, 0, raw + rs - len);
    memcpy(b + raw, data, blob);
    memcpy(b + hdr, ".ntbsod", 7);
    P32(hdr + 8) = blob; P32(hdr + 12) = rva; P32(hdr + 16) = rs; P32(hdr + 20) = raw;
    P32(hdr + 36) = flags;                          /* code, not paged, execute, read (and write) */
    *(WORD *)(b + p->opt - 18) = (WORD)(p->ns + 1);
    P32(p->opt + 56) = (rva + blob + sa - 1) & ~(sa - 1);
    *prva = rva; *praw = raw; *osize = raw + rs;
    return TRUE;
}

static void Checksum(PE *p, DWORD size)
{
    DWORD i; unsigned long long c;
    P32(p->opt + 64) = 0;
    for (c = 0, i = 0; i < size; i += 2) { c += *(const WORD *)(p->b + i); c = (c & 0xFFFF) + (c >> 16); }
    P32(p->opt + 64) = (DWORD)((c & 0xFFFF) + (c >> 16)) + size;
}

/* Windows 8.1, Windows 10 versions 2004 to 22H2, and the two that were never started, only patched as files */
static BOOL IsUntested(DWORD build) { return build == 9200 || build == 10240; }         /* Windows 8.0, and the first Windows 10 (1507) */
static BOOL IsNt8(DWORD build) { return build == 9600 || (build >= 19041 && build <= 19045) || IsUntested(build); }

/* Picks what differs between 8.0, 8.1, the first Windows 10 and Windows 10 2004 and later */
#define BY_BUILD(w80, w81, w1507, w2004) (build == 9200 ? (w80) : build == 9600 ? (w81) : build == 10240 ? (w1507) : (w2004))

/* Windows 11 versions 24H2 (26100), 25H2 (26200) and 26H2 (26300): the same kernel, 64-bit only */
static BOOL IsNt11(DWORD build) { return build == 26100 || build == 26200 || build == 26300; }

/* The only call to the function at rva "target"; BAD if there is not exactly one */
static DWORD CallTo(const PE *p, DWORD target)
{
    DWORD i, o, q, e, found = BAD, n = 0;
    for (i = 0, o = p->sh; i < p->ns; i++, o += 40) {
        if (!(U32(o + 36) & 0x20000000)) continue;
        e = U32(o + 20) + U32(o + 16); if (e > p->size - 8) e = p->size - 8;
        for (q = U32(o + 20); q + 5 <= e; q++)
            if (p->b[q] == 0xE8 && q - U32(o + 20) + U32(o + 12) + 5 + U32(q + 1) == target) { found = q; n++; }
    }
    return n == 1 ? found : BAD;
}

/* Sends the E8 at off somewhere else */
static void Redirect(PE *p, DWORD off, DWORD target) { P32(off + 1) = target - ToRva(p, off) - 5; }

#ifdef NT4_X64
#include "ntpatch64.h"
#else
#include "ntbsod-layout.h"

extern const BYTE BlobData[], BlobDataEnd[];

#include "ntpatch8.h"

/* Returns a new buffer with the patched kernel (*osize bytes) or 0; the input is not changed. */
static BYTE *PatchKernel(const BYTE *in, DWORD size, DWORD *osize)
{
    static const struct { int k; const CHAR *name; } ex[] = {
        { K_InbvDisplayString, "InbvDisplayString" }, { K_Sprintf, "sprintf" }, { K_MmIsAddressValid, "MmIsAddressValid" },
        { K_NtBuildNumber, "NtBuildNumber" }, { K_KiBugCheckData, "KiBugCheckData" }, { K_InbvSetTextColor, "InbvSetTextColor" },
        { K_InbvEnableDisplayString, "InbvEnableDisplayString" }, { K_InbvAcquireDisplayOwnership, "InbvAcquireDisplayOwnership" },
        { K_InbvResetDisplay, "InbvResetDisplay" }, { K_InbvSolidColorFill, "InbvSolidColorFill" } };
    DWORD S[K_COUNT], blob = (DWORD)(BlobDataEnd - BlobData), i, n, o, w, build, stop, alt, shut, idle, hibt = 0, done, prog = 0, pr1 = 0, pr2 = 0, hib = 0, hpg = 0, gfx = 0, w7, sos, gui, strstr_, rva, raw;
    PE pe, *p = &pe; BYTE *b;

    memset(S, 0, sizeof(S));
    if (!(b = Alloc(size + blob + 0x1000))) FAIL("out of memory");
    memcpy(b, in, size);
    if (!OpenPe(p, b, size)) FAIL("not a Windows kernel");
    if (p->x64) FAIL("this is a 64-bit kernel, which needs PreBoot-Vista-11-x64.exe");
    if (HasSection(p, ".ntbsod")) FAIL("already patched");
    build = KernelBuild(b, size);
    if (IsNt8(build)) return PatchKernel8(in, size, osize, build);
    if (!(build >= 6000 && build <= 6002) && build != 7600 && build != 7601) FAIL("this kernel version is not supported");
    w7 = build >= 7600;
    for (i = 0; i < sizeof(ex) / sizeof(ex[0]); i++) if (!(S[ex[i].k] = Export(p, ex[i].name))) FAIL("a kernel export is missing");
    if (!(S[K_IatKeGetCurrentIrql] = HalImport(p, "KeGetCurrentIrql"))) FAIL("KeGetCurrentIrql import not found");
    if (!(strstr_ = Export(p, "strstr"))) FAIL("strstr not found");

    /* STOP message block */
    if ((o = FindOne(p, "38 5D 0C 0F 85 ?? ?? ?? ?? 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? B9 7F 00 00 40 E8 ?? ?? ?? ?? BF")) == BAD) FAIL("STOP message block not found");
    stop = o + 9; alt = stop + U32(o + 5);
    if (Call(p, stop + 5) != S[K_InbvDisplayString]) FAIL("STOP block does not start with InbvDisplayString");
    if (alt > size - 0x40) FAIL("end of the STOP block not recognised");
    if (Find(p, "3B F3 74 06 56 E8 ?? ?? ?? ?? 39 5D ?? 74 08 FF 75 ?? E8 ?? ?? ?? ?? 8B 4D", alt, alt + 25, &n) != alt) FAIL("end of the STOP block not recognised");
    S[K_BugCheckDisplayDone] = ToRva(p, alt + 23);

    /* module lists */
    if (w7) {
        if ((o = FindOne(p, "83 3D ?? ?? ?? ?? 02 53 56 57 73 0B 8B ?? ?? ?? ?? ?? 83 ?? 10 EB 05 ?? ?? ?? ?? ??")) == BAD) FAIL("module list not found");
        S[K_InitializationPhase] = PTR(o + 2); S[K_KeLoaderBlock] = PTR(o + 14); S[K_PsLoadedModuleList] = PTR(o + 24);
    } else if ((o = FindOne(p, "83 3D ?? ?? ?? ?? 02 53 56 8B 35 ?? ?? ?? ?? 57 72 05 BE ?? ?? ?? ??")) != BAD) {
        S[K_InitializationPhase] = PTR(o + 2); S[K_KeLoaderBlock] = PTR(o + 11); S[K_PsLoadedModuleList] = PTR(o + 19);
    } else if ((o = FindOne(p, "83 3D ?? ?? ?? ?? 02 53 56 57 8B 3D ?? ?? ?? ?? 72 05 BF ?? ?? ?? ??")) != BAD) {
        S[K_InitializationPhase] = PTR(o + 2); S[K_KeLoaderBlock] = PTR(o + 12); S[K_PsLoadedModuleList] = PTR(o + 19);
    } else FAIL("module list not found");

    /* crash dump control block */
    if ((o = FindOne(p, "FF 35 ?? ?? ?? ?? FF 35 ?? ?? ?? ?? FF 35 ?? ?? ?? ?? FF 35 ?? ?? ?? ?? FF 35 ?? ?? ?? ?? E8 ?? ?? ?? ?? EB")) == BAD) FAIL("crash dump call not found");
    w = ToFile(p, Call(p, o + 30));
    if (w == BAD || (o = Find(p, "39 1D ?? ?? ?? ?? 0F 84", w, w + 0x40, &n)) == BAD) FAIL("dump control block not found");
    S[K_IopDumpControlBlock] = PTR(o + 2);

    /* shutdown screen */
    if ((shut = FindOne(p, w7 ? "6A 03 58 E8 ?? ?? ?? ?? 6A 05 8B C8 58 E8 ?? ?? ?? ?? 8B F0 3B CF 74 ??"
                              : "6A 03 58 E8 ?? ?? ?? ?? 6A 05 8B C8 58 E8 ?? ?? ?? ?? 3B CB 8B F0 74 ??")) == BAD) FAIL("shutdown bitmaps not found");
    idle = shut + 24 + b[shut + 23];
    if (b[idle] != 0xFF || b[idle + 1] != 0x15 || b[idle + 6] != 0xEB || b[idle + 7] != 0xF8) FAIL("shutdown idle loop not recognised");
    S[K_PopShutdownIdle] = ToRva(p, idle);

    if (w7) {
        /* Windows 7 has no hibernation screen left: hook the start of the save, and the loop that compresses up to
         * 16 pages at a time. The other patterns only check the fields that CountHiberPages reads. */
        if ((hib = FindOne(p, "C7 03 01 00 00 00 80 3F 00 74 ?? FF 77 4C 0F 31 8B D8 89 54 24 ?? E8")) == BAD) FAIL("hibernation start not found");
        hib += 11; S[K_PopHiberDisplayDone] = ToRva(p, hib) + 5;
        if ((hpg = FindOne(p, "8B 45 10 C1 E0 0C 01 45 FC 8B 45 F4 03 45 10 89 45 F4 3B 45 14 0F 82")) == BAD) FAIL("hibernation page loop not found");
        S[K_PopHiberPagesDone] = ToRva(p, hpg) + 6;
        o = FindOne(p, "53 8B 5D 08 89 45 08 8B 45 10 56 57 89 45 FC 0F 86");
        if (o == BAD || hpg < o || hpg > o + 0x400) FAIL("hibernation page writer not recognised");
        if (FindOne(p, "8B 46 24 8D 4E 18 53 8B 5D 0C 3B C1 74 1D 8B 08 89 4E 24 8B 50 0C 8B 4D 08 89 11 8B 48 10") == BAD) FAIL("hibernation range list not found");
        if (FindOne(p, "8D 45 0C 50 FF 76 28 8D 46 08 50 E8") == BAD) FAIL("hibernation page bitmap not found");
        /* the kernel's own boot animation: when it cannot start, the kernel falls back to the boot video driver */
        if ((gfx = FindOne(p, "E8 ?? ?? ?? ?? 85 C0 7D ?? E8 ?? ?? ?? ?? 6A 07 57 6A 01 E8")) == BAD ||
            Call(p, gfx + 9) != S[K_InbvAcquireDisplayOwnership]) FAIL("boot animation not recognised");
    } else {
    /* hibernation screen and its progress function; each is skipped when bit 3 of [ctx+5] is set */
    if ((hibt = FindOne(p, "F6 47 05 08 0F 85 ?? ?? ?? ?? E8 ?? ?? ?? ?? 84 C0 74 ?? 6A 02 58 E8 ?? ?? ?? ??")) == BAD) FAIL("hibernation screen not found");
    done = hibt + 10 + U32(hibt + 6);
    if (done != hibt + 19 + b[hibt + 18] || b[done] != 0xFF || b[done + 1] != 0x77 || b[done + 3] != 0x0F || b[done + 4] != 0x31) FAIL("end of the hibernation screen setup not recognised");
    S[K_PopHiberDisplayDone] = ToRva(p, done);
    pr1 = Find(p, "F6 ?? 05 08 89 45 ?? 75 ?? 50 E8 ?? ?? ?? ??", 0, size, &n);
    if (n != 2) FAIL("hibernation progress calls not found");
    pr2 = Find(p, "F6 ?? 05 08 89 45 ?? 75 ?? 50 E8 ?? ?? ?? ??", pr1 + 1, size, &n);
    if (Call(p, pr1 + 10) != Call(p, pr2 + 10) || (prog = ToFile(p, Call(p, pr1 + 10))) == BAD ||
        Find(p, "8B FF 55 8B EC E8 ?? ?? ?? ?? 84 C0 74 0A 8B 45 08 40 50 E8 ?? ?? ?? ?? 5D C2 04", prog, prog + 27, &n) != prog) FAIL("hibernation progress function not recognised");
    }

    /* boot options */
    sos = FindOne(p, "68 ?? ?? ?? ?? 56 E8 ?? ?? ?? ?? 85 C0 59 0F 95 C0 59 88 44 24 ??");
    gui = FindOne(p, "68 ?? ?? ?? ?? 56 E8 ?? ?? ?? ?? 59 85 C0 59 0F 95 44 24 ??");
    if (sos == BAD || Call(p, sos + 6) != strstr_ || (o = ToFile(p, PTR(sos + 1))) == BAD || !SameStr((const CHAR *)b + o, "SOS")) FAIL("SOS test not recognised");
    if (gui == BAD || Call(p, gui + 6) != strstr_ || (o = ToFile(p, PTR(gui + 1))) == BAD || !SameStr((const CHAR *)b + o, "NOGUIBOOT")) FAIL("NOGUIBOOT test not recognised");
    for (i = 0; i < K_COUNT; i++) if (!S[i] && i != K_LoaderListOffset && (w7 || i != K_PopHiberPagesDone)) FAIL("a kernel address is missing");

    if (!AddSection(p, BlobData, blob, w7 ? 0xE8000020 : 0x68000020, &rva, &raw, osize)) return 0;   /* writable on Windows 7 */
    for (i = 0; i < K_COUNT; i++) P32(raw + BLOB_OFF_KSYM + 4 * i) = S[i] ? S[i] - (rva + BLOB_OFF_KSYM) : 0;
    P32(raw + BLOB_OFF_KSYM + 4 * K_LoaderListOffset) = w7 ? 0x10 : 0;

    /* hooks */
    Jump(p, stop, rva + BLOB_OFF_BSOD_ENTRY, 5);
    Jump(p, shut, rva + BLOB_OFF_SHUTDOWN_ENTRY, 8);
    if (w7) {
        Jump(p, hib, rva + BLOB_OFF_HIBER_ENTRY7, 5);
        Jump(p, hpg, rva + BLOB_OFF_HIBER_PAGES, 6);
        b[gfx] = 0xB8; P32(gfx + 1) = 0xC0000001;   /* mov eax, STATUS_UNSUCCESSFUL */
    } else {
    Jump(p, hibt + 19, rva + BLOB_OFF_HIBER_ENTRY, 8);
    Jump(p, prog, rva + BLOB_OFF_HIBER_PROGRESS, 5);
    for (i = 4; i < 10; i++) b[hibt + i] = 0x90;    /* never skip them */
    b[pr1 + 7] = b[pr1 + 8] = b[pr2 + 7] = b[pr2 + 8] = 0x90;
    }
    b[sos + 6] = 0xB8; P32(sos + 7) = 1;            /* SOS always found */
    b[gui + 6] = 0xB8; P32(gui + 7) = 0;            /* NOGUIBOOT never found */

    Checksum(p, *osize);
    return b;
}
#endif /* NT4_X64 */
