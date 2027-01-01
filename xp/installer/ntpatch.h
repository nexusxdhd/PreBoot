/*
 * Patches any Windows 2000 or XP kernel (ntoskrnl / ntkrnlpa / ntkrnlmp / ntkrpamp, any build
 * whose code still has the expected shapes) with the NT 4 / 1773 STOP, shutdown and hibernate
 * screens and the always-on boot banner. C port of 2k\find-kernel-sites.ps1 +
 * 2k\patch-ntbsod.ps1; both must give identical output. Every location is found by structure (exports, imports, strings, code shapes);
 * if anything is missing or ambiguous the kernel is left alone (PatchError says why).
 * Needs common.h, ntbsod-syms.h, ntbsod-layout.h and the blob (BlobData..BlobDataEnd).
 */
#include "ntbsod-syms.h"
#include "ntbsod-layout.h"

extern const BYTE BlobData[], BlobDataEnd[];

#define NONE 0xFFFFFFFFu

typedef struct { DWORD va, vs, raw, rs; CHAR name[9]; } PESEC;
typedef struct {
    BYTE *b; DWORD n;
    DWORD nt, opt, ib, ns, sh;
    PESEC s[96];
} PEIMG;

typedef struct {
    DWORD k[K_COUNT];                    /* RVAs for the blob's NtKSym table (0 = absent) */
    DWORD BsodSite, ShutdownSite, HiberSite, ProgressSite, ProgressText;
    DWORD SosForce, NoGuiForce[4], nNoGui, build;
} NTSITES;

static const CHAR *PatchError;

static DWORD PU16(const PEIMG *p, DWORD o) { return p->b[o] | (p->b[o + 1] << 8); }
static DWORD PU32(const PEIMG *p, DWORD o) { return p->b[o] | (p->b[o + 1] << 8) | (p->b[o + 2] << 16) | ((DWORD)p->b[o + 3] << 24); }
static long  PI32(const PEIMG *p, DWORD o) { return (long)PU32(p, o); }
static void  PPut32(BYTE *b, DWORD o, DWORD v) { b[o] = (BYTE)v; b[o + 1] = (BYTE)(v >> 8); b[o + 2] = (BYTE)(v >> 16); b[o + 3] = (BYTE)(v >> 24); }
static DWORD Max(DWORD a, DWORD b) { return a > b ? a : b; }
static DWORD RoundUp(DWORD v, DWORD a) { return (v + a - 1) / a * a; }

static BOOL PeOpen(PEIMG *p, BYTE *b, DWORD n)
{
    DWORD i, o;
    p->b = b; p->n = n;
    if (n < 0x400 || b[0] != 'M' || b[1] != 'Z') { PatchError = "not a PE file"; return FALSE; }
    p->nt = PU32(p, 0x3c);
    if (p->nt > n - 0x100 || PU32(p, p->nt) != 0x4550 || PU16(p, p->nt + 4) != 0x14C) { PatchError = "not a 32-bit x86 PE image"; return FALSE; }
    p->opt = p->nt + 24;
    p->ib = PU32(p, p->opt + 28);
    p->ns = PU16(p, p->nt + 6);
    p->sh = p->opt + PU16(p, p->nt + 20);
    if (p->ns == 0 || p->ns > 95) { PatchError = "unexpected section count"; return FALSE; }
    for (i = 0; i < p->ns; i++) {
        o = p->sh + i * 40;
        memcpy(p->s[i].name, b + o, 8); p->s[i].name[8] = 0;
        p->s[i].vs = PU32(p, o + 8); p->s[i].va = PU32(p, o + 12);
        p->s[i].rs = PU32(p, o + 16); p->s[i].raw = PU32(p, o + 20);
    }
    return TRUE;
}

static DWORD R2O(const PEIMG *p, DWORD rva)
{
    DWORD i;
    for (i = 0; i < p->ns; i++)
        if (rva >= p->s[i].va && rva < p->s[i].va + Max(p->s[i].vs, p->s[i].rs)) return rva - p->s[i].va + p->s[i].raw;
    return NONE;
}

static DWORD O2R(const PEIMG *p, DWORD off)
{
    DWORD i;
    for (i = 0; i < p->ns; i++)
        if (off >= p->s[i].raw && off < p->s[i].raw + p->s[i].rs) return off - p->s[i].raw + p->s[i].va;
    return NONE;
}

static int SectionIndex(const PEIMG *p, const CHAR *name)
{
    DWORD i;
    for (i = 0; i < p->ns; i++) { unsigned j = 0; while (j < 8 && name[j] && p->s[i].name[j] == name[j]) j++; if (!name[j] && (j == 8 || !p->s[i].name[j])) return (int)i; }
    return -1;
}

/* First match of pat (msk byte 0 = wildcard; msk NULL = exact) starting in [from, to). */
static DWORD FindNext(const PEIMG *p, const BYTE *pat, const BYTE *msk, DWORD len, DWORD from, DWORD to)
{
    DWORD i, j;
    if (to > p->n) to = p->n;
    for (i = from; i < to && i + len <= p->n; i++) {
        for (j = 0; j < len; j++) if ((!msk || msk[j]) && p->b[i + j] != pat[j]) break;
        if (j == len) return i;
    }
    return NONE;
}

/* Non-overlapping matches like a regex scan: returns count, first and last start. */
static DWORD FindAll(const PEIMG *p, const BYTE *pat, const BYTE *msk, DWORD len, DWORD from, DWORD to, DWORD *first, DWORD *last)
{
    DWORD n = 0, m = from;
    *first = *last = NONE;
    while ((m = FindNext(p, pat, msk, len, m, to)) != NONE) { if (!n) *first = m; *last = m; n++; m += len; }
    return n;
}

static DWORD PushOf(const PEIMG *p, DWORD rva, DWORD *count)   /* "push imm32" of a VA */
{
    BYTE pat[5]; DWORD first, last;
    pat[0] = 0x68; PPut32(pat, 1, p->ib + rva);
    *count = FindAll(p, pat, 0, 5, 0, p->n, &first, &last);
    return first;
}

static DWORD StringRva(const PEIMG *p, const CHAR *s, DWORD *count)
{
    DWORD first, last, o;
    *count = FindAll(p, (const BYTE *)s, 0, Len(s), 0, p->n, &first, &last);
    o = first;
    return o == NONE ? NONE : O2R(p, o);
}

static DWORD Rel32Target(const PEIMG *p, DWORD off) { return O2R(p, off) + 5 + (DWORD)PI32(p, off + 1); }

static DWORD ExportRva(const PEIMG *p, const CHAR *name)
{
    DWORD ed = R2O(p, PU32(p, p->opt + 96)), nn, fn, nm, ord, i;
    if (ed == NONE) return NONE;
    nn = PU32(p, ed + 24); fn = R2O(p, PU32(p, ed + 28)); nm = R2O(p, PU32(p, ed + 32)); ord = R2O(p, PU32(p, ed + 36));
    for (i = 0; i < nn; i++) {
        DWORD so = R2O(p, PU32(p, nm + 4 * i)); unsigned j = 0;
        while (name[j] && p->b[so + j] == (BYTE)name[j]) j++;
        if (!name[j] && !p->b[so + j]) return PU32(p, fn + 4 * PU16(p, ord + 2 * i));
    }
    return NONE;
}

static DWORD HalImportSlot(const PEIMG *p, const CHAR *fn)
{
    DWORD d = R2O(p, PU32(p, p->opt + 104));
    if (d == NONE) return NONE;
    for (; PU32(p, d + 12); d += 20) {
        DWORD dn = R2O(p, PU32(p, d + 12)), oft = PU32(p, d), ft = PU32(p, d + 16), k, v;
        if (!EqualNI((const CHAR *)p->b + dn, "hal.dll", 8)) continue;
        if (!oft) oft = ft;
        for (k = 0; (v = PU32(p, R2O(p, oft) + 4 * k)) != 0; k++) {
            if (v & 0x80000000) continue;
            { DWORD so = R2O(p, v) + 2; unsigned j = 0;
              while (fn[j] && p->b[so + j] == (BYTE)fn[j]) j++;
              if (!fn[j] && !p->b[so + j]) return ft + 4 * k; }
        }
    }
    return NONE;
}

/* RVAs of "push str; ... call strstr" (call within 9 bytes of the push). Returns the count. */
static DWORD StrstrCalls(const PEIMG *p, const BYTE *str, DWORD len, DWORD skip, DWORD *out, DWORD max)
{
    DWORD m = 0, q, j, n = 0, strstrRva = ExportRva(p, "strstr"); BYTE pat[5];
    if (strstrRva == NONE) return 0;
    for (; (m = FindNext(p, str, 0, len, m, p->n)) != NONE; m += len) {
        pat[0] = 0x68; PPut32(pat, 1, p->ib + O2R(p, m + skip));
        for (q = 0; (q = FindNext(p, pat, 0, 5, q, p->n)) != NONE; q += 5)
            for (j = q + 5; j < q + 14 && j + 5 <= p->n; j++)
                if (p->b[j] == 0xE8 && Rel32Target(p, j) == strstrRva) { if (n < max) out[n] = O2R(p, j); n++; break; }
    }
    return n;
}

#define REQUIRE(c, why) do { if (!(c)) { PatchError = (why); return FALSE; } } while (0)

static BOOL FindSites(const PEIMG *p, NTSITES *S)
{
    static const struct { int k; const CHAR *name; } ex[] = {
        { K_InbvDisplayString, "InbvDisplayString" }, { K_Sprintf, "sprintf" },
        { K_MmIsAddressValid, "MmIsAddressValid" }, { K_NtBuildNumber, "NtBuildNumber" },
        { K_KeLoaderBlock, "KeLoaderBlock" }, { K_KiBugCheckData, "KiBugCheckData" },
        { K_InbvSetTextColor, "InbvSetTextColor" }, { K_InbvEnableDisplayString, "InbvEnableDisplayString" },
        { K_InbvAcquireDisplayOwnership, "InbvAcquireDisplayOwnership" }, { K_InbvResetDisplay, "InbvResetDisplay" },
        { K_InbvSolidColorFill, "InbvSolidColorFill" } };
    DWORD i, c, first, last, o, rva, isBootDrv, build; BOOL nt50;
    memset(S, 0, sizeof(*S));

    for (i = 0; i < sizeof(ex) / sizeof(ex[0]); i++) {
        S->k[ex[i].k] = ExportRva(p, ex[i].name);
        REQUIRE(S->k[ex[i].k] != NONE, "a required kernel export is missing");
    }
    isBootDrv = ExportRva(p, "InbvIsBootDriverInstalled");
    REQUIRE(isBootDrv != NONE, "InbvIsBootDriverInstalled export missing");
    S->k[K_IatKeGetCurrentIrql] = HalImportSlot(p, "KeGetCurrentIrql");
    REQUIRE(S->k[K_IatKeGetCurrentIrql] != NONE, "HAL!KeGetCurrentIrql import missing");

    /* profile by build number: >=2600 = XP/2003/Longhorn (nt51); else Windows 2000 (nt50) */
    build = PU32(p, R2O(p, S->k[K_NtBuildNumber])) & 0xFFFF;
    nt50 = build < 2600;
    S->build = build;

    /* --- bugcheck display block --- */
    if (nt50) {
        /* Windows 2000: bare STOP string + windowed push; backward scan for the display-flag
           test (cmp byte [ebp+disp],imm8 ; jne near 0F85 / short 75); then walk the display
           block (InbvDisplayString/sprintf calls) to KeGetBugMessageText + BugCheckDisplayDone. */
        DWORD fmt, push = NONE, w, lo, o2, fall = NONE, alt = NONE;
        fmt = StringRva(p, "*** STOP: 0x%08lX (", &c);            REQUIRE(c == 1, "STOP format not found (nt50)");
        for (w = 0; w <= 4 && push == NONE; w++) {
            BYTE pat[5]; DWORD f2, l2;
            pat[0] = 0x68; PPut32(pat, 1, p->ib + fmt - w);
            if (FindAll(p, pat, 0, 5, 0, p->n, &f2, &l2) == 1) push = f2;
        }
        REQUIRE(push != NONE, "STOP format push not found (nt50)");
        lo = push - 0x200;
        for (o2 = push - 2; fall == NONE && o2 >= lo; o2--) {
            DWORD cmpLen, jo;
            if (p->b[o2] != 0x80) continue;
            if (p->b[o2 + 1] == 0x7D) cmpLen = 4; else if (p->b[o2 + 1] == 0xBD) cmpLen = 7; else continue;
            jo = o2 + cmpLen;
            if (p->b[jo] == 0x0F && p->b[jo + 1] == 0x85) { fall = jo + 6; alt = jo + 6 + (DWORD)PI32(p, jo + 2); }
            else if (p->b[jo] == 0x75) { fall = jo + 2; alt = jo + 2 + (DWORD)(long)(signed char)p->b[jo + 1]; }
            else continue;
        }
        REQUIRE(fall != NONE, "display flag test not found (nt50)");
        (void)alt;
        S->BsodSite = O2R(p, fall);
        {
            DWORD InbvDS = S->k[K_InbvDisplayString], Spr = S->k[K_Sprintf];
            DWORD o3 = R2O(p, S->BsodSite), end3 = o3 + 0x120, kget = 0, done = 0; BOOL sawDisp = FALSE;
            while (o3 < end3) {
                if (p->b[o3] == 0xE8) {
                    DWORD tgt = O2R(p, o3) + 5 + (DWORD)PI32(p, o3 + 1);
                    if (tgt == InbvDS) { sawDisp = TRUE; o3 += 5; continue; }
                    if (tgt == Spr) { o3 += 5; continue; }
                    if (!kget && sawDisp) { kget = tgt; o3 += 5; continue; }
                    if (kget && tgt != kget) { done = O2R(p, o3); break; }
                    o3 += 5; continue;
                }
                o3++;
            }
            REQUIRE(kget, "nt50 KeGetBugMessageText anchor not found");
            S->k[K_KeGetBugMessageText] = kget;
            REQUIRE(done, "nt50 BugCheckDisplayDone not found");
            S->k[K_BugCheckDisplayDone] = done;
        }
    } else {
        static const BYTE jp[13] = { 0x80, 0xBD, 0, 0, 0, 0xFF, 0x00, 0x0F, 0x85, 0, 0, 0, 0 };
        static const BYTE jm[13] = { 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0 };
        static const BYTE mp[6] = { 0x68, 0x7F, 0x00, 0x00, 0x40, 0xE8 };
        DWORD fmt, push, jne, alt, a1, t1, a2, site;
        BYTE kb[6];
        fmt = StringRva(p, "\n\n*** STOP: 0x%08lX (", &c);       REQUIRE(c == 1, "STOP message format not found");
        push = PushOf(p, fmt, &c);                                REQUIRE(c == 1, "STOP message code not found");
        kb[0] = 0xFF; kb[1] = 0x35; PPut32(kb, 2, p->ib + S->k[K_KiBugCheckData]);
        REQUIRE(push >= 6 && FindNext(p, kb, 0, 6, push - 6, push - 5) == push - 6, "bugcheck data push not where expected");
        REQUIRE(FindAll(p, jp, jm, 13, push - 0x200, push, &first, &last) > 0, "display flag test not found");
        jne = last + 7;
        site = O2R(p, jne + 6);
        REQUIRE(p->b[jne + 6] == 0x68, "bugcheck display hook site is not a push");
        S->BsodSite = site;
        alt = O2R(p, jne) + 6 + (DWORD)PI32(p, jne + 2);
        a1 = R2O(p, alt);
        REQUIRE(a1 != NONE && p->b[a1] == 0x39 && p->b[a1 + 1] == 0xB5 && p->b[a1 + 6] == 0x74, "alternate display block shape unexpected");
        t1 = alt + 8 + (DWORD)(long)(signed char)p->b[a1 + 7];
        a2 = R2O(p, t1);
        REQUIRE(a2 != NONE && p->b[a2] == 0x39 && p->b[a2 + 1] == 0xB5 && p->b[a2 + 6] == 0x74, "alternate display block shape unexpected");
        S->k[K_BugCheckDisplayDone] = t1 + 8 + (DWORD)(long)(signed char)p->b[a2 + 7];
        o = R2O(p, site);
        REQUIRE(FindAll(p, mp, 0, 6, o, o + 0x40, &first, &last) == 1, "bug message lookup not found");
        S->k[K_KeGetBugMessageText] = Rel32Target(p, first + 5);
    }

    /* --- crash dump control block (optional) --- */
    {
        BYTE wp[7]; DWORD m = 0;
        static const BYTE dp[2] = { 0x8B, 0x35 };
        wp[0] = 0xFF; wp[1] = 0x35; PPut32(wp, 2, p->ib + S->k[K_KiBugCheckData]); wp[6] = 0xE8;
        while ((m = FindNext(p, wp, 0, 7, m, p->n)) != NONE) {
            DWORD t = R2O(p, Rel32Target(p, m + 6)), f;
            if (t != NONE && (f = FindNext(p, dp, 0, 2, t, t + 0x60)) != NONE && f + 6 <= p->n) {
                S->k[K_IopDumpControlBlock] = PU32(p, f + 2) - p->ib; break;
            }
            m += 7;
        }
        /* nt50 passes the bugcheck code in ebx: rep movsd; push [ebp+x] x3; push ebx; call */
        if (nt50 && !S->k[K_IopDumpControlBlock]) {
            static const BYTE np[13]  = { 0xF3, 0xA5, 0xFF, 0x75, 0, 0xFF, 0x75, 0, 0xFF, 0x75, 0, 0x53, 0xE8 };
            static const BYTE npm[13] = { 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 0, 1, 1 };
            for (m = 0; (m = FindNext(p, np, npm, 13, m, p->n)) != NONE; m += 13) {
                DWORD t = R2O(p, Rel32Target(p, m + 12)), f;
                if (t != NONE && (f = FindNext(p, dp, 0, 2, t, t + 0x60)) != NONE && f + 6 <= p->n) {
                    S->k[K_IopDumpControlBlock] = PU32(p, f + 2) - p->ib; break;
                }
            }
        }
    }

    /* --- loaded module list: "mov eax,[KeLoaderBlock] ...{0,16} jne +5; mov edi,PsLoadedModuleList"
       (optional, matches PS: first A1 followed by 75 05 BF within 16 bytes, else 0) --- */
    {
        BYTE ap[5]; static const BYTE bp[3] = { 0x75, 0x05, 0xBF };
        DWORD m = 0, f;
        ap[0] = 0xA1; PPut32(ap, 1, p->ib + S->k[K_KeLoaderBlock]);
        S->k[K_PsLoadedModuleList] = 0;
        while ((m = FindNext(p, ap, 0, 5, m, p->n)) != NONE) {
            if ((f = FindNext(p, bp, 0, 3, m + 5, m + 5 + 17)) != NONE) { S->k[K_PsLoadedModuleList] = PU32(p, f + 3) - p->ib; break; }
            m += 5;
        }
    }

    /* --- shutdown screen --- */
    {
        static const BYTE sp[3] = { 0x6A, 0x03, 0xE8 };
        DWORD s = StringRva(p, "The system may be powered off now.\n", &c), sp5;
        REQUIRE(c == 1, "shutdown message not found");
        sp5 = PushOf(p, s, &c);                                   REQUIRE(c == 1, "shutdown message code not found");
        REQUIRE(p->b[sp5 + 5] == 0xE8, "shutdown string not followed by InbvDisplayString");
        /* idle loop after the last shutdown-text InbvDisplayString: inline (FF 15/25, XP + 2k-PAE)
           or a jmp to a separate block (base 2k): short EB rel8 or near E9 rel32. */
        { DWORD after = sp5 + 10;
          if (p->b[after] == 0xEB) S->k[K_PopShutdownIdle] = O2R(p, after + 2 + (DWORD)(long)(signed char)p->b[after + 1]);
          else if (p->b[after] == 0xE9) S->k[K_PopShutdownIdle] = O2R(p, after + 5 + (DWORD)PI32(p, after + 1));
          else if (p->b[after] == 0xFF) S->k[K_PopShutdownIdle] = O2R(p, after);
          else { PatchError = "shutdown idle loop shape unexpected"; return FALSE; } }
        REQUIRE(FindAll(p, sp, 0, 3, sp5 - 0x80, sp5, &first, &last) > 0, "shutdown bitmap lookup not found");
        S->ShutdownSite = O2R(p, last);
    }

    /* --- hibernate progress (short 74 or near 0F84 je) --- */
    {
        static const BYTE pre[7] = { 0xE8, 0, 0, 0, 0, 0x84, 0xC0 };
        static const BYTE prem[7] = { 1, 0, 0, 0, 0, 1, 1 };
        DWORD s = StringRva(p, "PopSave: %d%%\r", &c), pp, m, hits = 0, at = NONE, jo;
        REQUIRE(c == 1, "hibernate progress message not found");
        pp = PushOf(p, s, &c);                                    REQUIRE(c == 1, "hibernate progress code not found");
        m = pp - 0x60;
        while ((m = FindNext(p, pre, prem, 7, m, pp)) != NONE) {
            if ((p->b[m + 7] == 0x74 || (p->b[m + 7] == 0x0F && p->b[m + 8] == 0x84)) && Rel32Target(p, m) == isBootDrv) { at = m; hits++; }
            m += 7;
        }
        REQUIRE(hits == 1, "hibernate progress bar branch not found");
        S->ProgressSite = O2R(p, at);
        jo = at + 7;
        if (p->b[jo] == 0x74) S->ProgressText = O2R(p, jo + 2 + (DWORD)(long)(signed char)p->b[jo + 1]);
        else S->ProgressText = O2R(p, jo + 6 + (DWORD)PI32(p, jo + 2));
    }

    /* --- hibernate header (short 74 or near 0F84 je, then 6A 02 E8) --- */
    {
        static const BYTE pre[7] = { 0xE8, 0, 0, 0, 0, 0x84, 0xC0 };
        static const BYTE prem[7] = { 1, 0, 0, 0, 0, 1, 1 };
        DWORD m = 0, hits = 0, at = NONE, jo, jt = NONE;
        while ((m = FindNext(p, pre, prem, 7, m, p->n)) != NONE) {
            DWORD k2 = m + 7, after;
            if (p->b[k2] == 0x74) after = k2 + 2;
            else if (p->b[k2] == 0x0F && p->b[k2 + 1] == 0x84) after = k2 + 6;
            else { m += 7; continue; }
            if (p->b[after] == 0x6A && p->b[after + 1] == 0x02 && p->b[after + 2] == 0xE8 && Rel32Target(p, m) == isBootDrv) { at = m; hits++; }
            m += 7;
        }
        REQUIRE(hits == 1, "hibernate display setup not found");
        S->HiberSite = O2R(p, at);
        jo = at + 7;
        if (p->b[jo] == 0x74) jt = jo + 2 + (DWORD)(long)(signed char)p->b[jo + 1];
        else jt = jo + 6 + (DWORD)PI32(p, jo + 2);
        REQUIRE(p->b[jt] == 0xE8 && Rel32Target(p, jt) == S->k[K_InbvResetDisplay], "hibernate fallback shape unexpected");
        S->k[K_PopHiberDisplayDone] = O2R(p, jt) + 5;
    }

    /* --- boot banner: "SOS" always found, "NOGUIBOOT" never (2000 checks it twice, XP once) --- */
    {
        DWORD sos[2];
        if (StrstrCalls(p, (const BYTE *)"\0SOS", 5, 1, sos, 2) == 1) S->SosForce = sos[0];
        S->nNoGui = StrstrCalls(p, (const BYTE *)"NOGUIBOOT", 10, 0, S->NoGuiForce, 4);
        REQUIRE(S->nNoGui <= 4, "too many NOGUIBOOT checks");
    }
    (void)rva;
    return TRUE;
}

static void Neutralise(const PEIMG *p, BYTE *b, DWORD rva, DWORD len)
{
    DWORD q = R2O(p, PU32(p, p->opt + 96 + 40)), e = q + PU32(p, p->opt + 96 + 44), page, bs, x, en, r;
    if (q == NONE) return;
    while (q < e) {
        page = PU32(p, q); bs = PU32(p, q + 4); if (!bs) break;
        for (x = q + 8; x < q + bs; x += 2) {
            en = b[x] | (b[x + 1] << 8); r = page + (en & 0xFFF);
            if ((en >> 12) && r + 4 > rva && r < rva + len) { b[x] = 0; b[x + 1] = 0; }
        }
        q += bs;
    }
}

static void WriteJmp(const PEIMG *p, BYTE *b, DWORD site, DWORD target, DWORD len)
{
    DWORD o = R2O(p, site), i;
    b[o] = 0xE9; PPut32(b, o + 1, target - (site + 5));
    for (i = 5; i < len; i++) b[o + i] = 0x90;
    Neutralise(p, b, site, len);
}

/* Build number stored in a kernel file (2195 = Windows 2000, 2600 = XP), 0 if unreadable. */
static DWORD KernelBuild(BYTE *in, DWORD n)
{
    PEIMG p; DWORD v, o;
    if (!PeOpen(&p, in, n) || (v = ExportRva(&p, "NtBuildNumber")) == NONE || (o = R2O(&p, v)) == NONE || o + 4 > n) return 0;
    return PU32(&p, o) & 0xFFFF;
}

/* Returns a newly allocated patched image (size in *outSize), or 0 with PatchError set. */
static BYTE *PatchKernel(BYTE *in, DWORD n, DWORD *outSize, NTSITES *S)
{
    static const CHAR *prefixes[] = {
        "A problem has been detected and Windows has been shut down",
        "If this is the first time you've seen this Stop error screen",
        "Check to make sure any new hardware or software is properly",
        "If problems continue, disable or remove any newly installed",
        "Disable or remove any newly installed hardware and drivers.",
        "contact your system vendor and report",
        "Technical information:",
        "Contact your system administrator or technical support group" };
    PEIMG p; BYTE *b; DWORD blobLen = (DWORD)(BlobDataEnd - BlobData);
    DWORD i, sa, fa, soh, delta, end = 0, secRva, raw, rawSize, hdr, tab, total;
    BOOL rawEqVa; int rs;
    DWORD hitPos[64], hits = 0;
    long diff;

    if (!PeOpen(&p, in, n)) return 0;
    if (SectionIndex(&p, ".ntbsod") >= 0) { PatchError = "this kernel is already patched"; return 0; }
    if (PU32(&p, p.opt + 96 + 4 * 8 + 4)) { PatchError = "kernel has an Authenticode signature directory"; return 0; }
    if (!FindSites(&p, S)) return 0;

    /* These kernels are flat images (SectionAlignment == FileAlignment, raw == va, no gaps) and the
       NT 5.0 loader needs them to stay that way: never move section data, and put .ntbsod right
       after the last section. The debug overlay there is overwritten, so the debug directory goes. */
    sa = PU32(&p, p.opt + 32); fa = PU32(&p, p.opt + 36); soh = PU32(&p, p.opt + 60);
    hdr = p.sh + p.ns * 40;
    /* No spare section-header slot (Windows 2000): move the PE headers up into the DOS stub. */
    delta = hdr + 40 > soh ? RoundUp(hdr + 40 - soh, 8) : 0;
    if (p.nt < 0x40 + delta) { PatchError = "no room for another section header"; return 0; }

    rawEqVa = TRUE;
    for (i = 0; i < p.ns; i++) {
        end = Max(end, p.s[i].va + Max(p.s[i].vs, p.s[i].rs));
        if (p.s[i].raw != p.s[i].va) rawEqVa = FALSE;
    }
    secRva = RoundUp(end, sa);
    raw = rawEqVa ? secRva : RoundUp(n, fa);
    rawSize = RoundUp(blobLen, fa);
    total = Max(n, raw + rawSize);

    if (!(b = Alloc(total))) { PatchError = "out of memory"; return 0; }     /* VirtualAlloc zero-fills */
    memcpy(b, in, n);
    memcpy(b + raw, BlobData, blobLen);
    if (delta) {
        for (i = p.nt; i < hdr; i++) b[i - delta] = in[i];
        for (i = hdr - delta; i < soh; i++) b[i] = 0;
        PPut32(b, 0x3c, p.nt - delta);                                       /* e_lfanew */
    }
    if (!PeOpen(&p, b, total)) return 0;
    hdr = p.sh + p.ns * 40;
    for (i = 0; i < 40; i++) if (b[hdr + i]) { PatchError = "section header slot is not empty"; return 0; }
    PPut32(b, p.opt + 96 + 6 * 8, 0); PPut32(b, p.opt + 96 + 6 * 8 + 4, 0);  /* debug directory */
    /* message lines to blank (.rsrc only) */
    if ((rs = SectionIndex(&p, ".rsrc")) >= 0) {
        for (i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
            DWORD m = p.s[rs].raw, to = p.s[rs].raw + p.s[rs].rs;
            while ((m = FindNext(&p, (const BYTE *)prefixes[i], 0, Len(prefixes[i]), m, to)) != NONE && hits < 64) { hitPos[hits++] = m; m++; }
        }
    }
    for (i = 0; i < hits; i++) b[hitPos[i]] = 0;

    memcpy(b + hdr, ".ntbsod", 7);
    PPut32(b, hdr + 8, blobLen); PPut32(b, hdr + 12, secRva); PPut32(b, hdr + 16, rawSize); PPut32(b, hdr + 20, raw);
    PPut32(b, hdr + 36, 0x68000020);                 /* CODE | NOT_PAGED | EXECUTE | READ */
    b[p.nt + 6] = (BYTE)(p.ns + 1); b[p.nt + 7] = (BYTE)((p.ns + 1) >> 8);
    PPut32(b, p.opt + 56, RoundUp(secRva + blobLen, sa));

    tab = secRva + BLOB_OFF_KSYM;
    for (i = 0; i < K_COUNT; i++) PPut32(b, raw + BLOB_OFF_KSYM + 4 * i, S->k[i] ? S->k[i] - tab : 0);

    WriteJmp(&p, b, S->BsodSite,     secRva + BLOB_OFF_BSOD_ENTRY,     5);
    WriteJmp(&p, b, S->ShutdownSite, secRva + BLOB_OFF_SHUTDOWN_ENTRY, 7);
    WriteJmp(&p, b, S->HiberSite,    secRva + BLOB_OFF_HIBER_ENTRY,    5);
    diff = (long)S->ProgressText - (long)(S->ProgressSite + 2);
    if (diff < -128 || diff > 127) { PatchError = "hibernate progress jump out of short-jmp range"; return 0; }
    { DWORD o = R2O(&p, S->ProgressSite);
      b[o] = 0xEB; b[o + 1] = (BYTE)diff;
      for (i = 2; i < 9; i++) b[o + i] = 0x90;
      Neutralise(&p, b, S->ProgressSite, 9); }

    /* boot banner: replace the option-check calls (a call rel32 has no base reloc) */
    if (S->SosForce) { DWORD o = R2O(&p, S->SosForce); b[o] = 0xB8; PPut32(b, o + 1, 1); }
    for (i = 0; i < S->nNoGui; i++) { DWORD o = R2O(&p, S->NoGuiForce[i]); b[o] = 0xB8; PPut32(b, o + 1, 0); }

    /* PE checksum */
    { DWORD ck = p.opt + 64, s = 0;
      PPut32(b, ck, 0);
      for (i = 0; i + 1 < total; i += 2) { s += b[i] | (b[i + 1] << 8); s = (s & 0xFFFF) + (s >> 16); }
      s = (s & 0xFFFF) + (s >> 16);
      PPut32(b, ck, s + total); }

    *outSize = total;
    return b;
}
