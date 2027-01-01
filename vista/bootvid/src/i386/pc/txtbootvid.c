/*
 * PROJECT:     ReactOS Text-Mode Boot Video Driver for VGA-compatible cards
 * LICENSE:     MIT (https://spdx.org/licenses/MIT)
 * PURPOSE:     Main file
 * COPYRIGHT:   Copyright 2026 HermÃ¨s BÃ©lusca-MaÃ¯to <hermes.belusca-maito@reactos.org>
 */

#include "precomp.h"

/* Enable this define for disabling extended features (colored text, region scrolling) */
//#define MINIMAL_UI

/* GLOBALS *******************************************************************/

#ifndef MINIMAL_UI

/* Bitmap Header */
typedef struct tagBITMAPINFOHEADER
{
    ULONG biSize;
    LONG biWidth;
    LONG biHeight;
    USHORT biPlanes;
    USHORT biBitCount;
    ULONG biCompression;
    ULONG biSizeImage;
    LONG biXPelsPerMeter;
    LONG biYPelsPerMeter;
    ULONG biClrUsed;
    ULONG biClrImportant;
} BITMAPINFOHEADER, *PBITMAPINFOHEADER;

#define RGB(r, g, b)    ((RGBQUAD)(((UCHAR)(b) | ((USHORT)((UCHAR)(g))<<8)) | (((ULONG)(UCHAR)(r))<<16)))

#define GetRValue(quad)     ((UCHAR)(((quad)>>16) & 0xFF))
#define GetGValue(quad)     ((UCHAR)(((quad)>>8) & 0xFF))
#define GetBValue(quad)     ((UCHAR)((quad) & 0xFF))

typedef ULONG RGBQUAD;

/*
 * Boot video driver default palette is similar to the standard 16-color
 * CGA palette, but it has Red and Blue channels swapped, and also dark
 * and light gray colors swapped.
 */
const RGBQUAD VidpDefaultPalette[BV_MAX_COLORS] =
{
    RGB(  0,   0,   0), /* Black */
    RGB(128,   0,   0), /* Red */
    RGB(  0, 128,   0), /* Green */
    RGB(128, 128,   0), /* Brown */
    RGB(  0,   0, 168), /* Blue, the VGA text-mode blue of NT4 */
    RGB(128,   0, 128), /* Magenta */
    RGB(  0, 128, 128), /* Cyan */
    RGB(128, 128, 128), /* Dark Gray */
    RGB(192, 192, 192), /* Light Gray */
    RGB(255,   0,   0), /* Light Red */
    RGB(  0, 255,   0), /* Light Green */
    RGB(255, 255,   0), /* Yellow */
    RGB(  0,   0, 255), /* Light Blue */
    RGB(255,   0, 255), /* Light Magenta */
    RGB(  0, 255, 255), /* Light Cyan */
    RGB(168, 168, 168), /* White, toned down to the VGA light gray of NT4 text */
};

#define InitializePalette() InitPaletteWithTable((PULONG)VidpDefaultPalette, BV_MAX_COLORS)

#endif // !MINIMAL_UI

/*
 * 80x50 text mode. Callers use 640x480 pixel coordinates, and console.c moves
 * by (BOOTCHAR_HEIGHT + 1) pixels per line. With BOOTCHAR_HEIGHT == 8 (see
 * txtbootvid.cmake) this is 9 pixels, the same as SCREEN_HEIGHT / TEXT_HEIGHT.
 */
#define TEXT_WIDTH  80
#define TEXT_HEIGHT 50

C_ASSERT(BOOTCHAR_WIDTH == SCREEN_WIDTH / TEXT_WIDTH);
C_ASSERT(BOOTCHAR_HEIGHT + 1 == SCREEN_HEIGHT / TEXT_HEIGHT);

#define MEM_TEXT_VGA        0xB8000
#define MEM_TEXT_VGA_SIZE   (0xC0000 - 0xB8000)

ULONG_PTR VgaRegisterBase = 0;
ULONG_PTR VgaBase = 0;

#define ATTR(cFore, cBack)  ((cBack << 4) | cFore)

/* Fallback 8x8 font, see txtfont.c */
extern const UCHAR VidpTextFont8x8[256 * 8];

/* The 8x8 font in use: a copy of the BIOS one if it was found */
static UCHAR TextFont[256 * 8];

/* Real-mode interrupt vector 1Fh: 8x8 font for the characters 80h-FFh */
#define BIOS_FONT_HIGH_VECTOR   (0x1F * 4)
/* Standard location of the 8x8 font for the characters 00h-7Fh in the system BIOS */
#define BIOS_FONT_LOW_COMPAT    0xFFA6E
/* Video and system BIOS ROM area */
#define BIOS_ROM_START          0xC0000
#define BIOS_ROM_END            0x100000

/* VGA registers for 80x50 color text: 720x400 at 70Hz, 9x8 character cells */
static const UCHAR TextSequencer[VGA_NUM_SEQUENCER_PORTS] =
{
    0x03, 0x00, 0x03, 0x00, 0x02
};

static const UCHAR TextCrtc[VGA_NUM_CRTC_PORTS] =
{
    0x5F, 0x4F, 0x50, 0x82, 0x55, 0x81, 0xBF, 0x1F,
    0x00,
    0x47,       // 8 scan lines per character: 400 / 8 == 50 rows
    0x20, 0x00, // Cursor disabled
    0x00, 0x00, 0x00, 0x00,
    0x9C, 0x8E, 0x8F, 0x28, 0x1F, 0x96, 0xB9, 0xA3,
    0xFF
};

static const UCHAR TextGraphics[VGA_NUM_GRAPH_CONT_PORTS] =
{
    0x00, 0x00, 0x00, 0x00, 0x00,
    0x10,       // Odd/Even addressing
    0x0E,       // Text mode, memory at B8000h-BFFFFh
    0x00, 0xFF
};

static const UCHAR TextAttribute[VGA_NUM_ATTRIB_CONT_PORTS] =
{
    /* Map the 16 text colors directly to the DAC entries 0-15 */
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x04,       // Text mode; attribute bit 7 is a bright background, not blinking
    0x00, 0x0F, 0x08, 0x00
};

/* Standard 16-color text palette, as 6-bit R, G, B */
static const UCHAR TextPalette[16][3] =
{
    { 0,  0,  0}, { 0,  0, 42}, { 0, 42,  0}, { 0, 42, 42},
    {42,  0,  0}, {42,  0, 42}, {42, 21,  0}, {42, 42, 42},
    {21, 21, 21}, {21, 21, 63}, {21, 63, 21}, {21, 63, 63},
    {63, 21, 21}, {63, 21, 63}, {63, 63, 21}, {63, 63, 63}
};

/* PRIVATE FUNCTIONS *********************************************************/

static VOID
VgaWriteIndexed(
    _In_ ULONG Port,
    _In_ UCHAR Index,
    _In_ UCHAR Value)
{
    __outpb(Port, Index);
    __outpb(Port + 1, Value);
}

static BOOLEAN
ReadPhysicalMemory(
    _In_ ULONG Address,
    _Out_writes_bytes_all_(Length) PUCHAR Buffer,
    _In_ ULONG Length)
{
    PHYSICAL_ADDRESS PhysicalAddress;
    PUCHAR Mapping;
    ULONG i;

    PhysicalAddress.QuadPart = Address;
    Mapping = (PUCHAR)MmMapIoSpace(PhysicalAddress, Length, MmNonCached);
    if (!Mapping)
        return FALSE;

    for (i = 0; i < Length; ++i)
        Buffer[i] = READ_REGISTER_UCHAR(Mapping + i);

    MmUnmapIoSpace(Mapping, Length);
    return TRUE;
}

/* Check whether every line of a glyph has the given value */
static BOOLEAN
IsSolidGlyph(
    _In_ const UCHAR* Glyph,
    _In_ UCHAR Value)
{
    ULONG i;

    for (i = 0; i < 8; ++i)
    {
        if (Glyph[i] != Value)
            return FALSE;
    }
    return TRUE;
}

/* Sanity check of the characters 00h-7Fh, in case the memory isn't a font */
static BOOLEAN
IsLowFontValid(
    _In_ const UCHAR* Font)
{
    ULONG Char;

    if (!IsSolidGlyph(&Font[0x00 * 8], 0x00) || !IsSolidGlyph(&Font[' ' * 8], 0x00))
        return FALSE;

    for (Char = '!'; Char <= '~'; ++Char)
    {
        if (IsSolidGlyph(&Font[Char * 8], 0x00) || IsSolidGlyph(&Font[Char * 8], 0xFF))
            return FALSE;
    }
    return TRUE;
}

static BOOLEAN
ReadBiosFont(VOID)
{
    UCHAR Vector[4];
    ULONG HighFont;

    if (!ReadPhysicalMemory(BIOS_FONT_HIGH_VECTOR, Vector, sizeof(Vector)))
        return FALSE;

    /* Convert the segment:offset pointer, and only trust it if it is in ROM */
    HighFont = ((Vector[2] | (Vector[3] << 8)) << 4) + (Vector[0] | (Vector[1] << 8));
    if ((HighFont < BIOS_ROM_START + 128 * 8) || (HighFont > BIOS_ROM_END - 128 * 8))
        return FALSE;

    /* Characters 80h-FFh: DBh is a full block and FFh is blank */
    if (!ReadPhysicalMemory(HighFont, &TextFont[128 * 8], 128 * 8) ||
        !IsSolidGlyph(&TextFont[0xDB * 8], 0xFF) ||
        !IsSolidGlyph(&TextFont[0xFF * 8], 0x00))
    {
        return FALSE;
    }

    /* Characters 00h-7Fh: usually right before the others in the video BIOS */
    if (ReadPhysicalMemory(HighFont - 128 * 8, TextFont, 128 * 8) && IsLowFontValid(TextFont))
        return TRUE;

    /* Otherwise, try the copy in the system BIOS */
    return (ReadPhysicalMemory(BIOS_FONT_LOW_COMPAT, TextFont, 128 * 8) && IsLowFontValid(TextFont));
}

/*
 * Get the font once at initialization. It cannot be done when setting the mode,
 * since this can happen in a bugcheck, where memory cannot be mapped.
 */
static VOID
InitializeTextFont(VOID)
{
    if (!ReadBiosFont())
        RtlCopyMemory(TextFont, VidpTextFont8x8, sizeof(TextFont));
}

/* Load the font in plane 2, through the text memory window at B8000h */
static VOID
VgaLoadTextFont(VOID)
{
    PUCHAR FontMemory = (PUCHAR)VgaBase;
    ULONG Char, Line;

    /* Make plane 2 linearly accessible for writing */
    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MAP_MASK, 0x04);
    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MEMORY_MODE, 0x06);
    VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_GRAPH_MODE, 0x00);
    VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_GRAPH_MISC, 0x0C);

    /* Each character has a 32-byte slot, whatever its height is */
    for (Char = 0; Char < 256; ++Char)
    {
        for (Line = 0; Line < 32; ++Line)
        {
            WRITE_REGISTER_UCHAR(FontMemory + Char * 32 + Line,
                                 (Line < 8) ? TextFont[Char * 8 + Line] : 0);
        }
    }

    /* Go back to text addressing */
    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MAP_MASK,
                    TextSequencer[IND_MAP_MASK]);
    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MEMORY_MODE,
                    TextSequencer[IND_MEMORY_MODE]);
    VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_GRAPH_MODE,
                    TextGraphics[IND_GRAPH_MODE]);
    VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_GRAPH_MISC,
                    TextGraphics[IND_GRAPH_MISC]);
}

/*
 * Virtual machines. A WDDM driver can leave the virtual display card in a state
 * where VGA modes are set, but not shown: the window keeps the driver's last
 * picture (VirtualBox: genuine Windows has the same problem with its STOP
 * screen). These cards are told to show the VGA again. Real cards are not
 * touched: everything below depends on the PCI ID.
 */
#define PCI_ID_VIRTUALBOX   0xBEEF80EE  /* VBoxVGA and VBoxSVGA */
#define PCI_ID_VMWARE_SVGA  0x040515AD  /* VMware, and VMSVGA of VirtualBox */

static ULONG VirtualCard = 0;           /* PCI ID, or 0 */
static ULONG VirtualCardDevice;         /* Device number on bus 0 */

static ULONG
ReadPciConfig(
    _In_ ULONG Device,
    _In_ ULONG Register)
{
    ULONG OldAddress = __indword(0xCF8), Value;

    __outdword(0xCF8, 0x80000000 | (Device << 11) | Register);
    Value = __indword(0xCFC);
    __outdword(0xCF8, OldAddress);
    return Value;
}

static VOID
FindVirtualCard(VOID)
{
    ULONG Device, Id;

    for (Device = 0; Device < 32; ++Device)
    {
        Id = ReadPciConfig(Device, 0);
        if ((Id == PCI_ID_VIRTUALBOX) || (Id == PCI_ID_VMWARE_SVGA))
        {
            VirtualCard = Id;
            VirtualCardDevice = Device;
            return;
        }
    }
}

/* Turn the SVGA mode of a VMware-compatible card off: this is what leaves it */
static VOID
LeaveSvgaMode(VOID)
{
    ULONG Register, Bar;
    USHORT Port = 0;

    for (Register = 0x10; Register <= 0x24; Register += 4)
    {
        Bar = ReadPciConfig(VirtualCardDevice, Register);
        if ((Bar & 1) && (Bar & 0xFFF0))
        {
            Port = (USHORT)(Bar & 0xFFF0);
            break;
        }
    }
    if (!Port)
        return;

    /* Index port and value port. Register 0 is the version, 1 is "enable" */
    __outdword(Port, 0);
    if ((__indword(Port + 1) >> 8) != 0x900000)
        return;
    __outdword(Port, 1);
    if (__indword(Port + 1) & 1)
    {
        __outdword(Port, 1);
        __outdword(Port + 1, 0);
    }
}

/* Jenkins's one-at-a-time hash, which VirtualBox uses as the checksum */
static ULONG
HashBytes(
    _In_ ULONG Hash,
    _In_reads_bytes_(Length) const VOID* Data,
    _In_ ULONG Length)
{
    const UCHAR* Byte = (const UCHAR*)Data;

    while (Length--)
    {
        Hash += *Byte++;
        Hash += Hash << 10;
        Hash ^= Hash >> 6;
    }
    return Hash;
}

/*
 * Tell VirtualBox to stop its picture channel (VBVA) for the first screen. The
 * message goes in video memory, and is written through the VGA's planes, since
 * the linear memory cannot be mapped in a bugcheck. See VBoxVideo.h and
 * HGSMIDefs.h of VirtualBox. To be called in text mode.
 */
static VOID
StopVirtualBoxChannel(VOID)
{
    const ULONG Offset = 0x18000;       /* In no use by the text or the font */
    PUCHAR Memory = (PUCHAR)VgaBase + Offset / 4;
    ULONG Message[10], Hash, Plane, i;

    Message[0] = 4 * sizeof(ULONG);     /* Header: data size */
    Message[1] = (2 << 8) | (7 << 16);  /* Channel VBVA, command VBVA_ENABLE */
    Message[2] = 0;
    Message[3] = 0;
    Message[4] = 0x02 | 0x04;           /* Data: VBVA_F_DISABLE, VBVA_F_EXTENDED */
    Message[5] = 0;
    Message[6] = 0;
    Message[7] = 0;                     /* Screen */
    Message[8] = 0;                     /* Tail */
    Hash = HashBytes(0, &Offset, sizeof(Offset));
    Hash = HashBytes(Hash, &Message[0], 4 * sizeof(ULONG));
    Hash = HashBytes(Hash, &Message[8], sizeof(ULONG));
    Hash += Hash << 3;
    Hash ^= Hash >> 11;
    Hash += Hash << 15;
    Message[9] = Hash;

    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MEMORY_MODE, 0x06);
    VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_GRAPH_MODE, 0x00);
    VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_GRAPH_MISC, 0x0C);
    for (Plane = 0; Plane < 4; ++Plane)
    {
        VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MAP_MASK, (UCHAR)(1 << Plane));
        for (i = 0; i < 10; ++i)
            WRITE_REGISTER_UCHAR(Memory + i, (UCHAR)(Message[i] >> (8 * Plane)));
    }
    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MAP_MASK,
                    TextSequencer[IND_MAP_MASK]);
    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MEMORY_MODE,
                    TextSequencer[IND_MEMORY_MODE]);
    VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_GRAPH_MODE,
                    TextGraphics[IND_GRAPH_MODE]);
    VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_GRAPH_MISC,
                    TextGraphics[IND_GRAPH_MISC]);

    __outdword(0x3D0, Offset);          /* VGA_PORT_HGSMI_GUEST: handled at once */

    /* Extended (VBE) mode off: makes VirtualBox look at the VGA mode again */
    __outword(0x1CE, 4);
    __outword(0x1CF, 0);
}

/* Switch the display to 80x50 text mode, from any VGA or BIOS graphics mode */
static VOID
VgaSetTextMode(VOID)
{
    ULONG i;

    if (VirtualCard)
        LeaveSvgaMode();

    /*
     * Have the HAL call the video BIOS first. This is what leaves the VESA
     * modes, which cannot be done with the standard VGA registers. The result
     * doesn't matter, since all of the VGA registers are set below.
     */
    HalResetDisplay();

    /* Turn the screen off: reset the ATC to index mode, then clear bit 5 */
    (VOID)__inpb(VGA_BASE_IO_PORT + INPUT_STATUS_1_COLOR);
    __outpb(VGA_BASE_IO_PORT + ATT_ADDRESS_PORT, VIDEO_DISABLE);

    /* Sequencer and clock, during a synchronous reset */
    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_SYNC_RESET, START_SYNC_RESET_VALUE);
    __outpb(VGA_BASE_IO_PORT + MISC_OUTPUT_REG_WRITE_PORT, 0x67);
    for (i = 1; i < VGA_NUM_SEQUENCER_PORTS; ++i)
        VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, (UCHAR)i, TextSequencer[i]);
    VgaWriteIndexed(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_SYNC_RESET, END_SYNC_RESET_VALUE);

    /* Unlock the CRTC registers 0-7, then write them all (this locks them again) */
    VgaWriteIndexed(VGA_BASE_IO_PORT + CRTC_ADDRESS_PORT_COLOR, IND_CRTC_PROTECT,
                    TextCrtc[IND_CRTC_PROTECT] & 0x7F);
    for (i = 0; i < VGA_NUM_CRTC_PORTS; ++i)
        VgaWriteIndexed(VGA_BASE_IO_PORT + CRTC_ADDRESS_PORT_COLOR, (UCHAR)i, TextCrtc[i]);

    for (i = 0; i < VGA_NUM_GRAPH_CONT_PORTS; ++i)
        VgaWriteIndexed(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, (UCHAR)i, TextGraphics[i]);

    /* The ATC takes the index and the data on the same port */
    (VOID)__inpb(VGA_BASE_IO_PORT + INPUT_STATUS_1_COLOR);
    for (i = 0; i < VGA_NUM_ATTRIB_CONT_PORTS; ++i)
    {
        __outpb(VGA_BASE_IO_PORT + ATT_ADDRESS_PORT, (UCHAR)i);
        __outpb(VGA_BASE_IO_PORT + ATT_DATA_WRITE_PORT, TextAttribute[i]);
    }

    __outpb(VGA_BASE_IO_PORT + DAC_PIXEL_MASK_PORT, 0xFF);
    __outpb(VGA_BASE_IO_PORT + DAC_ADDRESS_WRITE_PORT, 0);
    for (i = 0; i < 16; ++i)
    {
        __outpb(VGA_BASE_IO_PORT + DAC_DATA_REG_PORT, TextPalette[i][0]);
        __outpb(VGA_BASE_IO_PORT + DAC_DATA_REG_PORT, TextPalette[i][1]);
        __outpb(VGA_BASE_IO_PORT + DAC_DATA_REG_PORT, TextPalette[i][2]);
    }

    if (VirtualCard == PCI_ID_VIRTUALBOX)
        StopVirtualBoxChannel();

    /* The graphics modes overwrite the font, so always load it */
    VgaLoadTextFont();

    /* Turn the screen on */
    (VOID)__inpb(VGA_BASE_IO_PORT + INPUT_STATUS_1_COLOR);
    __outpb(VGA_BASE_IO_PORT + ATT_ADDRESS_PORT, VIDEO_ENABLE);
}

static BOOLEAN
VgaIsPresent(VOID)
{
    UCHAR OrgGCAddr, OrgReadMap, OrgBitMask;
    UCHAR OrgSCAddr, OrgMemMode;
    UCHAR i;

#if (NTDDI_VERSION >= NTDDI_WIN7)
    /* Check whether the current platform supports IO port access
     * and fail if not, since we won't be able to use VGA IO ports */
    if ((HALPRIVATEDISPATCH->Version >= 13) &&
        HalQueryIoPortAccessSupported && !HalQueryIoPortAccessSupported())
    {
        return FALSE;
    }
#endif

    /* Remember the original state of the Graphics Controller Address register */
    OrgGCAddr = __inpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT);

    /*
     * Write the Read Map register with a known state so we can verify
     * that it isn't changed after we fool with the Bit Mask. This ensures
     * that we're dealing with indexed registers, since both the Read Map and
     * the Bit Mask are addressed at GRAPH_DATA_PORT.
     */
    __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_READ_MAP);

    /*
     * If we can't read back the Graphics Address register setting we just
     * performed, it's not readable and this isn't a VGA.
     */
    if ((__inpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT) & GRAPH_ADDR_MASK) != IND_READ_MAP)
        return FALSE;

    /*
     * Set the Read Map register to a known state.
     */
    OrgReadMap = __inpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT);
    __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, READ_MAP_TEST_SETTING);

    /* Read it back... it should be the same */
    if (__inpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT) != READ_MAP_TEST_SETTING)
    {
        /*
         * The Read Map setting we just performed can't be read back; not a
         * VGA. Restore the default Read Map state and fail.
         */
        __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, READ_MAP_DEFAULT);
        return FALSE;
    }

    /* Remember the original setting of the Bit Mask register */
    __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_BIT_MASK);

    /* Read it back... it should be the same */
    if ((__inpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT) & GRAPH_ADDR_MASK) != IND_BIT_MASK)
    {
        /*
         * The Graphics Address register setting we just made can't be read
         * back; not a VGA. Restore the default Read Map state and fail.
         */
        __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_READ_MAP);
        __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, READ_MAP_DEFAULT);
        return FALSE;
    }

    /* Read the VGA Data Register */
    OrgBitMask = __inpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT);

    /*
     * Set up the initial test mask we'll write to and read from the Bit Mask,
     * and loop on the bitmasks.
     */
    for (i = 0xBB; i; i >>= 1)
    {
        /* Write the test mask to the Bit Mask */
        __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, i);

        /* Read it back... it should be the same */
        if (__inpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT) != i)
        {
            /*
             * The Bit Mask is not properly writable and readable; not a VGA.
             * Restore the Bit Mask and Read Map to their default states and fail.
             */
            __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, BIT_MASK_DEFAULT);
            __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_READ_MAP);
            __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, READ_MAP_DEFAULT);
            return FALSE;
        }
    }

    /*
     * There's something readable at GRAPH_DATA_PORT; now switch back and
     * make sure that the Read Map register hasn't changed, to verify that
     * we're dealing with indexed registers.
     */
    __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_READ_MAP);

    /* Read it back */
    if (__inpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT) != READ_MAP_TEST_SETTING)
    {
        /*
         * The Read Map is not properly writable and readable; not a VGA.
         * Restore the Bit Mask and Read Map to their default states, in case
         * this is an EGA, so subsequent writes to the screen aren't garbled.
         * Then fail.
         */
        __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, READ_MAP_DEFAULT);
        __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_BIT_MASK);
        __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, BIT_MASK_DEFAULT);
        return FALSE;
    }

    /*
     * We've pretty surely verified the existence of the Bit Mask register.
     * Put the Graphics Controller back to the original state.
     */
    __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, OrgReadMap);
    __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_BIT_MASK);
    __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, OrgBitMask);
    __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, OrgGCAddr);

    /*
     * Now, check for the existence of the Chain4 bit.
     */

    /*
     * Remember the original states of the Sequencer Address and Memory Mode
     * registers.
     */
    OrgSCAddr = __inpb(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT);
    __outpb(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MEMORY_MODE);

    /* Read it back... it should be the same */
    if ((__inpb(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT) & SEQ_ADDR_MASK) != IND_MEMORY_MODE)
    {
        /*
         * Couldn't read back the Sequencer Address register setting
         * we just performed, fail.
         */
        return FALSE;
    }

    /* Read sequencer Data */
    OrgMemMode = __inpb(VGA_BASE_IO_PORT + SEQ_DATA_PORT);

    /*
     * Toggle the Chain4 bit and read back the result. This must be done during
     * sync reset, since we're changing the chaining state.
     */

    /* Begin sync reset */
    __outpw(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, (IND_SYNC_RESET + (START_SYNC_RESET_VALUE << 8)));

    /* Toggle the Chain4 bit */
    __outpb(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, IND_MEMORY_MODE);
    __outpb(VGA_BASE_IO_PORT + SEQ_DATA_PORT, OrgMemMode ^ CHAIN4_MASK);

    /* Read it back... it should be the same */
    if (__inpb(VGA_BASE_IO_PORT + SEQ_DATA_PORT) != (OrgMemMode ^ CHAIN4_MASK))
    {
        /*
         * Chain4 bit is not there, not a VGA.
         * Set text mode default for Memory Mode register.
         */
        __outpb(VGA_BASE_IO_PORT + SEQ_DATA_PORT, MEMORY_MODE_TEXT_DEFAULT);

        /* End sync reset */
        __outpw(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, (IND_SYNC_RESET + (END_SYNC_RESET_VALUE << 8)));

        /* Fail */
        return FALSE;
    }

    /*
     * It's a VGA.
     */

    /* Restore the original Memory Mode setting */
    __outpb(VGA_BASE_IO_PORT + SEQ_DATA_PORT, OrgMemMode);

    /* End sync reset */
    __outpw(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, (IND_SYNC_RESET + (END_SYNC_RESET_VALUE << 8)));

    /* Restore the original Sequencer Address setting */
    __outpb(VGA_BASE_IO_PORT + SEQ_ADDRESS_PORT, OrgSCAddr);

    /* VGA is present! */
    return TRUE;
}

#ifndef MINIMAL_UI

static VOID
SetPaletteEntryRGB(
    _In_ ULONG Id,
    _In_ RGBQUAD Rgb)
{
    /* Set the palette index */
    __outpb(VGA_BASE_IO_PORT + DAC_ADDRESS_WRITE_PORT, (UCHAR)Id);

    /* Set RGB colors */
    __outpb(VGA_BASE_IO_PORT + DAC_DATA_REG_PORT, GetRValue(Rgb) >> 2);
    __outpb(VGA_BASE_IO_PORT + DAC_DATA_REG_PORT, GetGValue(Rgb) >> 2);
    __outpb(VGA_BASE_IO_PORT + DAC_DATA_REG_PORT, GetBValue(Rgb) >> 2);
}

VOID
InitPaletteWithTable(
    _In_reads_(Count) const ULONG* Table,
    _In_ ULONG Count)
{
    const ULONG* Entry = Table;
    ULONG i;

    /* Ensure the PEL mask is set (we do this because we don't explicitly
     * set the video mode registers, as in the standard VGA bootvid) */
    __outpb(VGA_BASE_IO_PORT + DAC_PIXEL_MASK_PORT, 0xFF);

    for (i = 0; i < Count; i++, Entry++)
    {
        /* Keep our text color: at boot, the NT 6.x kernel loads the palette
         * of its bitmaps, where this entry is bright white */
        if (i == BV_COLOR_WHITE)
            SetPaletteEntryRGB(i, VidpDefaultPalette[BV_COLOR_WHITE]);
        else
            SetPaletteEntryRGB(i, *Entry);
    }
}

#endif // !MINIMAL_UI

VOID
DisplayCharacter(
    _In_ CHAR Character,
    _In_ ULONG Left,
    _In_ ULONG Top,
    _In_ ULONG TextColor,
    _In_ ULONG BackColor)
{
    PUCHAR CharPtr;

    /* Convert pixel to text coordinates */
    Left /= (SCREEN_WIDTH / TEXT_WIDTH);
    Top  /= (SCREEN_HEIGHT / TEXT_HEIGHT);

    /* 480 pixels are slightly more than 50 rows of 9 pixels */
    if ((Left >= TEXT_WIDTH) || (Top >= TEXT_HEIGHT))
        return;

    CharPtr = (PUCHAR)((PUSHORT)VgaBase + Top * TEXT_WIDTH + Left);
    *CharPtr++ = Character;
#ifndef MINIMAL_UI
    BackColor = (BackColor >= BV_COLOR_NONE) ? ((*CharPtr >> 4) & 0x0F) : BackColor;
    *CharPtr++ = ATTR(TextColor, BackColor);
#else
    *CharPtr++ = ATTR(BV_COLOR_DARK_GRAY, BV_COLOR_BLACK);
#endif
}

VOID
DoScroll(
    _In_ ULONG Scroll)
{
#ifndef MINIMAL_UI
    ULONG Left, Top, Right, Bottom;
    ULONG Y, RowSize;
    PUSHORT OldPosition, NewPosition;

    /* Convert pixel to text coordinates */
    Left = VidpScrollRegion.Left / (SCREEN_WIDTH / TEXT_WIDTH);
    Top  = VidpScrollRegion.Top  / (SCREEN_HEIGHT / TEXT_HEIGHT);
    Right  = VidpScrollRegion.Right  / (SCREEN_WIDTH / TEXT_WIDTH);
    Bottom = VidpScrollRegion.Bottom / (SCREEN_HEIGHT / TEXT_HEIGHT);
    Scroll /= (SCREEN_HEIGHT / TEXT_HEIGHT);

    RowSize = (Right - Left + 1);

    /* Calculate the position in memory for the row */
    OldPosition = ((PUSHORT)VgaBase + (Top + Scroll) * TEXT_WIDTH + Left);
    NewPosition = ((PUSHORT)VgaBase + Top * TEXT_WIDTH + Left);

    /* Start loop */
    for (Y = Top; Y <= Bottom; ++Y)
    {
        /* Scroll the row */
#if defined(_M_IX86) || defined(_M_AMD64)
        __movsw(NewPosition, OldPosition, RowSize);
#else
        ULONG i;
        for (i = 0; i < RowSize; ++i)
            NewPosition[i] = OldPosition[i]; // WRITE_REGISTER_USHORT(...)
#endif
        OldPosition += TEXT_WIDTH;
        NewPosition += TEXT_WIDTH;
    }
#else
    PUSHORT OldPosition, NewPosition;

    /* Convert pixel to text coordinates */
    Scroll /= (SCREEN_HEIGHT / TEXT_HEIGHT);

    /* Calculate the position in memory for the row */
    OldPosition = ((PUSHORT)VgaBase + Scroll * TEXT_WIDTH);
    NewPosition = (PUSHORT)VgaBase;

#if defined(_M_IX86) || defined(_M_AMD64)
    __movsw(NewPosition, OldPosition, TEXT_WIDTH * (TEXT_HEIGHT - Scroll));
#else
    RtlMoveMemory(NewPosition, OldPosition, TEXT_WIDTH * (TEXT_HEIGHT - Scroll) * sizeof(USHORT));
#endif
#endif // !MINIMAL_UI
}

VOID
PreserveRow(
    _In_ ULONG CurrentTop,
    _In_ ULONG TopDelta,
    _In_ BOOLEAN Restore)
{
    PUSHORT NewPosition, OldPosition;
    ULONG Count;

    /* Convert pixel to text coordinates */
    CurrentTop /= (SCREEN_HEIGHT / TEXT_HEIGHT);

    /* Calculate the position in memory for the row */
    if (Restore)
    {
        /* Restore the row by copying back the contents saved off-screen */
        NewPosition = ((PUSHORT)VgaBase + CurrentTop * TEXT_WIDTH);
        OldPosition = ((PUSHORT)VgaBase + TEXT_HEIGHT * TEXT_WIDTH);
    }
    else
    {
        /* Preserve the row by saving its contents off-screen */
        NewPosition = ((PUSHORT)VgaBase + TEXT_HEIGHT * TEXT_WIDTH);
        OldPosition = ((PUSHORT)VgaBase + CurrentTop * TEXT_WIDTH);
    }

    /* Set the count and loop every character cell */
    // TopDelta /= (SCREEN_HEIGHT / TEXT_HEIGHT);
    // Count = TopDelta * TEXT_WIDTH;
    Count = 1 * TEXT_WIDTH;
#if defined(_M_IX86) || defined(_M_AMD64)
    __movsw(NewPosition, OldPosition, Count);
#else
    /* Write the data back to the other position */
    for (; Count--; NewPosition++, OldPosition++)
        WRITE_REGISTER_USHORT(NewPosition, READ_REGISTER_USHORT(OldPosition));
#endif
}

/* PUBLIC FUNCTIONS **********************************************************/

BOOLEAN
NTAPI
VidInitialize(
#ifdef BOOTVID_NT6_INIT
    _In_ ULONG Phase,
#endif
    _In_ BOOLEAN SetMode)
{
    ULONG_PTR Context = 0;
    PHYSICAL_ADDRESS TranslatedAddress;
    PHYSICAL_ADDRESS NullAddress = {{0, 0}}, VgaAddress;
    ULONG AddressSpace;
    BOOLEAN Result;
    ULONG_PTR Base;

#ifdef BOOTVID_NT6_INIT
    /*
     * The NT 6.x kernel calls this function twice. In phase 0, the HAL and the
     * memory manager aren't ready: only look for the VGA and map its memory.
     * In phase -1, there is no memory manager at all.
     */
    if ((Phase == 0) || (Phase == (ULONG)-1))
    {
        VgaRegisterBase = 0;
        if (!VgaIsPresent())
            return FALSE;

        /* The BIOS font is read in phase 1; have a valid one in the meantime */
        RtlCopyMemory(TextFont, VidpTextFont8x8, sizeof(TextFont));
        VidpScrollRegion.Bottom = TEXT_HEIGHT * (BOOTCHAR_HEIGHT + 1) - 1;

        if (Phase == 0)
        {
            VgaAddress.QuadPart = MEM_TEXT_VGA;
            VgaBase = (ULONG_PTR)MmMapIoSpace(VgaAddress, MEM_TEXT_VGA_SIZE, MmNonCached);
        }
        else
        {
            VgaBase = MEM_TEXT_VGA;
        }
        return (VgaBase != 0);
    }

    /* Phase 1: release the phase 0 mapping, then do the full initialization */
    if (VgaBase && (VgaBase != MEM_TEXT_VGA))
        MmUnmapIoSpace((PVOID)VgaBase, MEM_TEXT_VGA_SIZE);
    VgaBase = 0;
#endif

    /* Make sure that we have a bus translation function */
    if (!HalFindBusAddressTranslation)
        return FALSE;

    /* Loop trying to find possible VGA base addresses */
    while (TRUE)
    {
        /* Get the VGA register address */
        AddressSpace = 1;
        Result = HalFindBusAddressTranslation(NullAddress,
                                              &AddressSpace,
                                              &TranslatedAddress,
                                              &Context,
                                              TRUE);
        if (!Result)
            return FALSE;

        /* See if this is I/O space, which we need to map */
        if (!AddressSpace)
        {
            /* Map it */
            Base = (ULONG_PTR)MmMapIoSpace(TranslatedAddress, 0x400, MmNonCached);
        }
        else
        {
            /* The base is the translated address, no need to map I/O space */
            Base = TranslatedAddress.LowPart;
        }

        /* Try to see if this is VGA */
        VgaRegisterBase = Base;
        if (VgaIsPresent())
        {
            /* Translate the VGA memory address */
            VgaAddress.LowPart = MEM_TEXT_VGA;
            VgaAddress.HighPart = 0;
            AddressSpace = 0;
            Result = HalFindBusAddressTranslation(VgaAddress,
                                                  &AddressSpace,
                                                  &TranslatedAddress,
                                                  &Context,
                                                  FALSE);
            if (Result)
                break;
        }
        else
        {
            /* It's not, so unmap the I/O space if we mapped it */
            if (!AddressSpace)
                MmUnmapIoSpace((PVOID)VgaRegisterBase, 0x400);
        }

        /* Continue trying to see if there is any other address */
    }

    /* Success! See if this is I/O space, which we need to map */
    if (!AddressSpace)
    {
        /* Map it */
        Base = (ULONG_PTR)MmMapIoSpace(TranslatedAddress,
                                       MEM_TEXT_VGA_SIZE,
                                       MmNonCached);
    }
    else
    {
        /* The base is the translated address, no need to map I/O space */
        Base = TranslatedAddress.LowPart;
    }

    /* Set the VGA memory base */
    VgaBase = Base;

    InitializeTextFont();
    FindVirtualCard();

    /* Scroll after exactly TEXT_HEIGHT rows */
    VidpScrollRegion.Bottom = TEXT_HEIGHT * (BOOTCHAR_HEIGHT + 1) - 1;

    /* Check whether we have to set the video mode */
    if (SetMode)
    {
        /* Set the text mode and clear the display */
        VidResetDisplay(TRUE);
    }

    return TRUE;
}

VOID
ResetDisplay(
    _In_ BOOLEAN SetMode)
{
    if (SetMode)
        VgaSetTextMode();

#ifndef MINIMAL_UI
    /* Re-initialize the palette and fill the screen black */
    InitializePalette();
    VidpSolidColorFill(0, 0, SCREEN_WIDTH - 1, SCREEN_HEIGHT - 1, BV_COLOR_BLUE);
#else
    // ClearTextBuffer();
    /* Fill with character ' ' and specified color */
    PUSHORT CharPtr = (PUSHORT)VgaBase;
    USHORT Char = (' ' | (ATTR(BV_COLOR_DARK_GRAY, BV_COLOR_BLACK) << 8));
#if defined(_M_IX86) || defined(_M_AMD64)
    __stosw(CharPtr, Char, TEXT_WIDTH * TEXT_HEIGHT);
#else
    for (ULONG Count = TEXT_WIDTH * TEXT_HEIGHT; Count > 0; --Count)
        *(CharPtr++) = Char;
#endif
#endif // !MINIMAL_UI
}

#if 1 //def MINIMAL_UI
#undef VidSetScrollRegion
VOID
NTAPI
VidSetScrollRegion(
    _In_ ULONG Left,
    _In_ ULONG Top,
    _In_ ULONG Right,
    _In_ ULONG Bottom)
{
    /* Don't change the scroll region nor the current X and Y */
    UNREFERENCED_PARAMETER(Left);
    UNREFERENCED_PARAMETER(Top);
    UNREFERENCED_PARAMETER(Right);
    UNREFERENCED_PARAMETER(Bottom);
}
#endif // MINIMAL_UI

#if (NTDDI_VERSION >= NTDDI_WIN8)
// NOTE: This API would have been much more useful if it were exposing the current cursor position instead!
NTSTATUS
NTAPI
VidGetTextInformation(
    _Out_ PULONG DispSizeX,
    _Out_ PULONG DispSizeY,
    _Out_ PULONG FontSizeX,
    _Out_ PULONG FontSizeY)
{
    if (!(DispSizeX && DispSizeY && FontSizeX && FontSizeY))
        return STATUS_INVALID_PARAMETER;

    *DispSizeX = TEXT_WIDTH;
    *DispSizeY = TEXT_HEIGHT;
    *FontSizeX = BOOTCHAR_WIDTH;
    *FontSizeY = BOOTCHAR_HEIGHT;

    return STATUS_SUCCESS;
}
#endif

VOID
NTAPI
VidCleanUp(VOID)
{
    /* Select bit mask register and clear it */
    __outpb(VGA_BASE_IO_PORT + GRAPH_ADDRESS_PORT, IND_BIT_MASK);
    __outpb(VGA_BASE_IO_PORT + GRAPH_DATA_PORT, BIT_MASK_DEFAULT);
}

VOID
NTAPI
VidpSolidColorFill(
    _In_ ULONG Left,
    _In_ ULONG Top,
    _In_ ULONG Right,
    _In_ ULONG Bottom,
    _In_ UCHAR Color)
{
#ifndef MINIMAL_UI
    /* Convert pixel to text coordinates */
    Left   /= (SCREEN_WIDTH / TEXT_WIDTH); // == 8
    Right  /= (SCREEN_WIDTH / TEXT_WIDTH);
    Top    /= (SCREEN_HEIGHT / TEXT_HEIGHT); // == 19
    Bottom /= (SCREEN_HEIGHT / TEXT_HEIGHT);

    if ((Left > Right) || (Top > Bottom) || (Left >= TEXT_WIDTH) || (Top >= TEXT_HEIGHT))
        return;

    if (Right >= TEXT_WIDTH)
        Right = TEXT_WIDTH - 1;
    if (Bottom >= TEXT_HEIGHT)
        Bottom = TEXT_HEIGHT - 1;

    /* Fill with character ' ' and specified color */
    for (ULONG Y = Top; Y <= Bottom; ++Y)
    {
        PUSHORT CharPtr = ((PUSHORT)VgaBase + (Y * TEXT_WIDTH) + Left);
        USHORT Char = (' ' | (ATTR(BV_COLOR_DARK_GRAY, Color) << 8));
#if defined(_M_IX86) || defined(_M_AMD64)
        __stosw(CharPtr, Char, Right - Left + 1);
#else
        for (ULONG X = Left; X < Right; ++X)
            *(CharPtr++) = Char;
#endif
    }
#else
    UNREFERENCED_PARAMETER(Left);
    UNREFERENCED_PARAMETER(Top);
    UNREFERENCED_PARAMETER(Right);
    UNREFERENCED_PARAMETER(Bottom);
    UNREFERENCED_PARAMETER(Color);
#endif // !MINIMAL_UI
}

VOID
NTAPI
VidScreenToBufferBlt(
    _Out_writes_bytes_all_(Delta * Height) PUCHAR Buffer,
    _In_ ULONG Left,
    _In_ ULONG Top,
    _In_ ULONG Width,
    _In_ ULONG Height,
    _In_ ULONG Delta)
{
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Left);
    UNREFERENCED_PARAMETER(Top);
    UNREFERENCED_PARAMETER(Width);
    UNREFERENCED_PARAMETER(Height);
    UNREFERENCED_PARAMETER(Delta);
}

VOID
NTAPI
VidBufferToScreenBlt(
    _In_reads_bytes_(Delta * Height) PUCHAR Buffer,
    _In_ ULONG Left,
    _In_ ULONG Top,
    _In_ ULONG Width,
    _In_ ULONG Height,
    _In_ ULONG Delta)
{
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Left);
    UNREFERENCED_PARAMETER(Top);
    UNREFERENCED_PARAMETER(Width);
    UNREFERENCED_PARAMETER(Height);
    UNREFERENCED_PARAMETER(Delta);
}

VOID
NTAPI
VidBitBlt(
    _In_ PUCHAR Buffer,
    _In_ ULONG Left,
    _In_ ULONG Top)
{
    /* Text mode: draw no bitmap, and don't load its palette */
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Left);
    UNREFERENCED_PARAMETER(Top);
}

#ifdef BOOTVID_NT6_INIT
/* Imported by the Windows 8 and later kernels */
VOID
NTAPI
VidBitBltEx(
    _In_ PUCHAR Buffer,
    _In_ ULONG Left,
    _In_ ULONG Top,
    _In_ ULONG Width,
    _In_ ULONG Height)
{
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Left);
    UNREFERENCED_PARAMETER(Top);
    UNREFERENCED_PARAMETER(Width);
    UNREFERENCED_PARAMETER(Height);
}
#endif

/*
 * The kernel fills the screen after resetting the display, which already made it
 * blue, and once more during the boot, which would erase the version banner.
 */
VOID
NTAPI
VidSolidColorFill(
    _In_ ULONG Left,
    _In_ ULONG Top,
    _In_ ULONG Right,
    _In_ ULONG Bottom,
    _In_ UCHAR Color)
{
    UNREFERENCED_PARAMETER(Left);
    UNREFERENCED_PARAMETER(Top);
    UNREFERENCED_PARAMETER(Right);
    UNREFERENCED_PARAMETER(Bottom);
    UNREFERENCED_PARAMETER(Color);
}
