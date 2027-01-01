/*
 * bootvid.dll - drop-in replacement for Windows XP SP3 x86 bootvid.dll that
 * renders the kernel's boot / bugcheck text in REAL VGA text mode
 * (80x50, 8x8 BIOS font, white on NT blue), like the NT 4 / early NT 5 HAL.
 *
 * Same 11 exports as XP bootvid.dll. NOTE: XP's VidInitialize takes ONE arg
 * (a loader-block pointer, ret 4) -- unlike Win7's two-arg form.
 * Graphics blits are ignored; colour fills map onto character cells.
 */

typedef unsigned char  UCHAR, BOOLEAN, *PUCHAR;
typedef unsigned short USHORT;
typedef unsigned long  ULONG;
typedef long           LONG;
typedef unsigned long  SIZE_T;
typedef void          *PVOID;
#define TRUE  1
#define FALSE 0
#define NTAPI __stdcall

typedef struct { ULONG LowPart; LONG HighPart; } PHYSICAL_ADDRESS;

__declspec(dllimport) void *NTAPI MmMapIoSpace(PHYSICAL_ADDRESS Pa, SIZE_T Bytes, int CacheType);

void *memset(void *d, int c, SIZE_T n){ volatile UCHAR *p=d; while(n--) *p++=(UCHAR)c; return d; }
void *memcpy(void *d, const void *s, SIZE_T n){ volatile UCHAR *p=d; const UCHAR *q=s; while(n--) *p++=*q++; return d; }

static __inline void outb(USHORT port, UCHAR v){ __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port)); }
static __inline void outw(USHORT port, USHORT v){ __asm__ volatile("outw %0, %1" :: "a"(v), "Nd"(port)); }
static __inline UCHAR inb(USHORT port){ UCHAR v; __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port)); return v; }
static __inline USHORT inw(USHORT port){ USHORT v; __asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"(port)); return v; }

static void ClearScreen(void);
static void FindRomFont(void);

#define COLS        80
#define SCREEN_W    640
#define SCREEN_H    480
#define NT_BLUE     1
#define NT_WHITE    7       /* NT boot text is light gray (#A8A8A8 = CGA 7), not bright white (15) */

static volatile USHORT *TextMem;    /* B8000 */
static volatile UCHAR  *PlaneMem;   /* A0000, font upload */
static const UCHAR     *RomFont;
static ULONG  FontHeight;
static ULONG  Rows = 25;
static ULONG  CurRow, CurCol;
static UCHAR  Fg = NT_WHITE, Bg = NT_BLUE;
static ULONG  TextColor = 15;
static BOOLEAN InTextMode;

/* bootvid palette index -> CGA text colour (bootvid swaps R and B) */
static UCHAR MapColor(ULONG c){ c&=15; return (UCHAR)((c & 0xA) | ((c & 1) << 2) | ((c & 4) >> 2)); }

static const UCHAR SeqRegs[5]   = { 0x03, 0x00, 0x03, 0x00, 0x02 };
static const UCHAR CrtcRegs[25] = {
    0x5F, 0x4F, 0x50, 0x82, 0x55, 0x81, 0xBF, 0x1F, 0x00, 0x4F, 0x20, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x9C, 0x8E, 0x8F, 0x28, 0x1F, 0x96, 0xB9, 0xA3, 0xFF };
static const UCHAR GcRegs[9]    = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x0E, 0x00, 0xFF };
static const UCHAR CgaDac[16][3] = {
    {0x00,0x00,0x00},{0x00,0x00,0x2A},{0x00,0x2A,0x00},{0x00,0x2A,0x2A},
    {0x2A,0x00,0x00},{0x2A,0x00,0x2A},{0x2A,0x15,0x00},{0x2A,0x2A,0x2A},
    {0x15,0x15,0x15},{0x15,0x15,0x3F},{0x15,0x3F,0x15},{0x15,0x3F,0x3F},
    {0x3F,0x15,0x15},{0x3F,0x15,0x3F},{0x3F,0x3F,0x15},{0x3F,0x3F,0x3F} };

/* Bochs/QEMU/VirtualBox "DISPI" extension. Only touched when present, so other
 * adapters see plain VGA programming only. 0xB0Cx = DISPI, 0xBE0x = VirtualBox HGSMI. */
static BOOLEAN HasBochsVbe(void){
    USHORT id;
    outw(0x1CE, 0);
    id = inw(0x1CF) & 0xFFF0;
    return id == 0xB0C0 || id == 0xBE00;
}

static void DisableBochsVbe(void){
    if (!HasBochsVbe()) return;
    outw(0x1CE, 4); outw(0x1CF, 0);
    outw(0x1CE, 4); (void)inw(0x1CF);
}

/* Display handed to the Windows display driver: the screen is no longer ours, so the
 * next bootvid call (a bugcheck) must reprogram text mode, whatever the driver did. */
static void RestoreVbe(void){
    InTextMode = FALSE;
    if (!HasBochsVbe()) return;
    outw(0x1CE, 4); outw(0x1CF, 0);
    outw(0x1CE, 1); outw(0x1CF, 640);
    outw(0x1CE, 2); outw(0x1CF, 480);
    outw(0x1CE, 3); outw(0x1CF, 32);
    outw(0x1CE, 8); outw(0x1CF, 0);
    outw(0x1CE, 9); outw(0x1CF, 0);
    outw(0x1CE, 4); outw(0x1CF, 0x41);
    InTextMode = FALSE;
}

static void LoadFont(void){
    ULONG ch, y;
    if (!FontHeight || !PlaneMem) return;
    outw(0x3C4, 0x0100); outw(0x3C4, 0x0402); outw(0x3C4, 0x0704); outw(0x3C4, 0x0300);
    outw(0x3CE, 0x0204); outw(0x3CE, 0x0005); outw(0x3CE, 0x0406);
    for (ch = 0; ch < 256; ch++)
        for (y = 0; y < 32; y++)
            PlaneMem[ch*32 + y] = (y < FontHeight) ? RomFont[ch*FontHeight + y] : 0;
    outw(0x3C4, 0x0100); outw(0x3C4, 0x0302); outw(0x3C4, 0x0204); outw(0x3C4, 0x0300);
    outw(0x3CE, 0x0004); outw(0x3CE, 0x1005); outw(0x3CE, 0x0E06);
}

static void SetTextMode(void){
    ULONG i;
    DisableBochsVbe();
    (void)inb(0x3DA); outb(0x3C0, 0x00);
    outw(0x3C4, 0x0100); outb(0x3C2, 0x67);
    for (i = 1; i < 5; i++) outw(0x3C4, (USHORT)((SeqRegs[i] << 8) | i));
    outw(0x3C4, 0x0300);
    outb(0x3D4, 0x11); outb(0x3D5, inb(0x3D5) & 0x7F);
    for (i = 0; i < 25; i++) {
        UCHAR v = CrtcRegs[i];
        if (i == 9) v = (UCHAR)(0x40 | ((FontHeight ? FontHeight : 16) - 1));
        outw(0x3D4, (USHORT)((v << 8) | i));
    }
    for (i = 0; i < 9; i++) outw(0x3CE, (USHORT)((GcRegs[i] << 8) | i));
    (void)inb(0x3DA);
    for (i = 0; i < 16; i++) { outb(0x3C0, (UCHAR)i); outb(0x3C0, (UCHAR)i); }
    outb(0x3C0, 0x10); outb(0x3C0, 0x0C);
    outb(0x3C0, 0x11); outb(0x3C0, 0x00);
    outb(0x3C0, 0x12); outb(0x3C0, 0x0F);
    outb(0x3C0, 0x13); outb(0x3C0, 0x08);
    outb(0x3C0, 0x14); outb(0x3C0, 0x00);
    outb(0x3C6, 0xFF); outb(0x3C8, 0);
    for (i = 0; i < 16; i++) { outb(0x3C9, CgaDac[i][0]); outb(0x3C9, CgaDac[i][1]); outb(0x3C9, CgaDac[i][2]); }
    LoadFont();
    (void)inb(0x3DA); outb(0x3C0, 0x20);
    Rows = (FontHeight == 8) ? 50 : 25;
    InTextMode = TRUE;
}

static void EnsureTextMode(void){
    if (InTextMode) return;
    if (!TextMem) {
        PHYSICAL_ADDRESS pa;
        pa.LowPart = 0xB8000; pa.HighPart = 0;
        TextMem = MmMapIoSpace(pa, 0x8000, 0);
        pa.LowPart = 0xA0000;
        PlaneMem = MmMapIoSpace(pa, 0x10000, 0);
        if (!TextMem) return;
        FindRomFont();
    }
    Fg = NT_WHITE; Bg = NT_BLUE;
    SetTextMode();
    ClearScreen();
}

static USHORT Cell(UCHAR c){ return (USHORT)(c | (((Bg << 4) | Fg) << 8)); }
static void FillCells(ULONG c0, ULONG r0, ULONG c1, ULONG r1){
    ULONG r,c; USHORT v = Cell(' ');
    if (!TextMem) return;
    for (r = r0; r <= r1 && r < Rows; r++) for (c = c0; c <= c1 && c < COLS; c++) TextMem[r*COLS + c] = v;
}
static void ClearScreen(void){ FillCells(0,0,COLS-1,Rows-1); CurRow=CurCol=0; }
static void ScrollUp(void){
    ULONG i;
    for (i = 0; i < (Rows-1)*COLS; i++) TextMem[i] = TextMem[i+COLS];
    FillCells(0, Rows-1, COLS-1, Rows-1);
}
static void PutChar(UCHAR c){
    if (!TextMem) return;
    if (c == '\r') { CurCol = 0; return; }
    if (c == '\n') { CurCol = 0; CurRow++; }
    else { TextMem[CurRow*COLS + CurCol] = Cell(c); if (++CurCol >= COLS) { CurCol = 0; CurRow++; } }
    if (CurRow >= Rows) { ScrollUp(); CurRow = Rows-1; }
}
static ULONG PixToRow(ULONG y){ return (y >= SCREEN_H) ? Rows-1 : y*Rows/SCREEN_H; }
static ULONG PixToCol(ULONG x){ return (x >= SCREEN_W) ? COLS-1 : x/8; }

static const UCHAR Sig8[16]  = { 0,0,0,0,0,0,0,0, 0x7E,0x81,0xA5,0x81,0xBD,0x99,0x81,0x7E };
static const UCHAR Sig16[16] = { 0,0,0x7E,0x81,0xA5,0x81,0x81,0xBD,0x99,0x81,0x81,0x7E,0,0,0,0 };
static int Match(const UCHAR *p, const UCHAR *sig, ULONG n){ ULONG i; for (i=0;i<n;i++) if (p[i]!=sig[i]) return 0; return 1; }
static void FindRomFont(void){
    PHYSICAL_ADDRESS pa = { 0xC0000, 0 };
    const UCHAR *rom; ULONG off;
    if (RomFont) return;
    rom = MmMapIoSpace(pa, 0x10000, 0);
    if (!rom) return;
    for (off = 0; off + 256*8 <= 0x10000; off++)
        if (Match(rom+off, Sig8, 16)) { RomFont = rom+off; FontHeight = 8; return; }
    for (off = 16; off + 256*16 <= 0x10000; off++)
        if (Match(rom+off, Sig16, 16) && Match(rom+off-16, Sig8, 8) && Match(rom+off-8, Sig8, 8)) {
            RomFont = rom+off-16; FontHeight = 16; return;
        }
}

/* -------- exports -------- */

/* XP: one argument (loader block pointer), ret 4. Ignored; we map directly. */
BOOLEAN NTAPI VidInitialize(PVOID LoaderBlock){
    PHYSICAL_ADDRESS pa;
    (void)LoaderBlock;
    if (!TextMem) {
        pa.LowPart = 0xB8000; pa.HighPart = 0; TextMem = MmMapIoSpace(pa, 0x8000, 0);
        pa.LowPart = 0xA0000; PlaneMem = MmMapIoSpace(pa, 0x10000, 0);
        if (!TextMem) return FALSE;
        FindRomFont();
    }
    Fg = NT_WHITE; Bg = NT_BLUE;
    SetTextMode();
    ClearScreen();
    return TRUE;
}

/* Called via InbvResetDisplay (always HalReset=TRUE on XP), e.g. on a bugcheck after the
 * display driver's own reset callback has run. Always back to NT text mode. */
void NTAPI VidResetDisplay(BOOLEAN HalReset){
    (void)HalReset;
    InTextMode = FALSE;
    EnsureTextMode();
}

void NTAPI VidCleanUp(void){ RestoreVbe(); }

ULONG NTAPI VidSetTextColor(ULONG Color){
    ULONG old = TextColor; TextColor = Color;
    /* NT boot/SOS text is white on blue; keep it readable regardless of the
     * index the kernel asks for (it uses palette entries meant for graphics). */
    Fg = MapColor(Color);
    /* The bugcheck asks for 15 (bright white); NT drew it in light gray. */
    if (Fg == Bg || Fg == 0 || Fg == 15) Fg = NT_WHITE;
    return old;
}

void NTAPI VidDisplayString(PUCHAR String){
    EnsureTextMode();
    while (String && *String) PutChar(*String++);
}

void NTAPI VidDisplayStringXY(PUCHAR String, ULONG Left, ULONG Top, BOOLEAN Transparent){
    ULONG r = CurRow, c = CurCol; (void)Transparent;
    EnsureTextMode();
    CurRow = PixToRow(Top); CurCol = PixToCol(Left);
    while (String && *String) PutChar(*String++);
    CurRow = r; CurCol = c;
}

void NTAPI VidSetScrollRegion(ULONG Left, ULONG Top, ULONG Right, ULONG Bottom){
    (void)Left; (void)Top; (void)Right; (void)Bottom;
}

void NTAPI VidSolidColorFill(ULONG Left, ULONG Top, ULONG Right, ULONG Bottom, UCHAR Color){
    (void)Color;
    Bg = NT_BLUE;
    EnsureTextMode();
    if (Left == 0 && Top == 0 && Right >= SCREEN_W-1 && Bottom >= SCREEN_H-1) {
        Fg = NT_WHITE; ClearScreen();
    }
}

void NTAPI VidBitBlt(PUCHAR Buffer, ULONG Left, ULONG Top){ (void)Buffer; (void)Left; (void)Top; }
void NTAPI VidBufferToScreenBlt(PUCHAR Buffer, ULONG Left, ULONG Top, ULONG Width, ULONG Height, ULONG Delta){
    (void)Buffer; (void)Left; (void)Top; (void)Width; (void)Height; (void)Delta;
}
void NTAPI VidScreenToBufferBlt(PUCHAR Buffer, ULONG Left, ULONG Top, ULONG Width, ULONG Height, ULONG Delta){
    (void)Buffer; (void)Left; (void)Top; (void)Width; (void)Height; (void)Delta;
}
