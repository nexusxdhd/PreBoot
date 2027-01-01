/*
 * PROJECT:     NT 4 style screens for the ReactOS text-mode boot video driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Draws the NT 4 / NT 5.0 build 1773 STOP and shutdown screens on
 *              Windows Vista and 7. The kernel is not modified: everything it
 *              prints comes through VidDisplayString, and is replaced here.
 */

#include "precomp.h"

#define DRIVER_ROWS     17
#define STACK_ROWS      15
#define MESSAGE_ROWS    3
#define ROW_HEIGHT      (BOOTCHAR_HEIGHT + 1)

int __cdecl sprintf(char *Buffer, const char *Format, ...);

/* Kernel exports that the driver kit's headers don't declare */
extern __declspec(dllimport) ULONG_PTR KiBugCheckData[5];
extern __declspec(dllimport) PULONG_PTR KeLoaderBlock;
extern __declspec(dllimport) ULONG NtBuildNumber;
extern __declspec(dllimport) PVOID IoDriverObjectType;
NTSYSAPI NTSTATUS NTAPI LdrFindResource_U(PVOID Base, PULONG_PTR Path, ULONG Levels, PVOID *Entry);
NTSYSAPI NTSTATUS NTAPI LdrAccessResource(PVOID Base, PVOID Entry, PVOID *Data, PULONG Size);

/* Loaded module, same layout in all versions */
typedef struct _MODULE_ENTRY
{
    LIST_ENTRY InLoadOrderLinks;
    PVOID Reserved[4];
    PUCHAR DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} MODULE_ENTRY, *PMODULE_ENTRY;

typedef struct _MESSAGE_BLOCK
{
    ULONG LowId;
    ULONG HighId;
    ULONG Offset;
} MESSAGE_BLOCK, *PMESSAGE_BLOCK;

/* What to do with the text of a bugcheck */
typedef enum _STOP_STATE
{
    StopNone,       /* No bugcheck text yet */
    StopSkip,       /* Our screen is up: drop the kernel's text up to its STOP line */
    StopWaitDump,   /* Drop everything until the crash dump starts */
    StopDump,       /* Show the crash dump progress */
    StopNative      /* Hard error text: show it as is */
} STOP_STATE;

static STOP_STATE StopState = StopNone;
static PLIST_ENTRY LoadedModuleList = NULL;
static PUCHAR MessageTable = NULL;
static ULONG FooterTop = 0;
static BOOLEAN BitmapDone = TRUE;     /* Until the kernel resets the display */

/* PRIVATE FUNCTIONS *********************************************************/

static BOOLEAN
IsValid(const VOID *Address)
{
    return Address && MmIsAddressValid((PVOID)Address);
}

static BOOLEAN
IsValidRange(const VOID *Address, ULONG Length)
{
    return IsValid(Address) && IsValid((const UCHAR *)Address + Length - 1);
}

static const CHAR *
FindText(const CHAR *String, const CHAR *Text)
{
    ULONG i;

    for (; *String; ++String)
    {
        for (i = 0; Text[i] && String[i] == Text[i]; ++i) ;
        if (!Text[i])
            return String;
    }
    return NULL;
}

/* The kernel's list, or the loader's one if it crashes before that is built */
static PLIST_ENTRY
GetModuleList(VOID)
{
    PLIST_ENTRY Head = LoadedModuleList;

    if (IsValidRange(Head, sizeof(*Head)) && Head->Flink != Head && IsValid(Head->Flink))
        return Head;

    if (!IsValid(KeLoaderBlock))
        return NULL;

    /* Since Windows 7 the loader block starts with the version and its size */
    Head = (PLIST_ENTRY)((KeLoaderBlock[0] == 6) ? (PUCHAR)KeLoaderBlock + 16 : (PUCHAR)KeLoaderBlock);
    if (IsValidRange(Head, sizeof(*Head)) && IsValid(Head->Flink))
        return Head;
    return NULL;
}

static PMODULE_ENTRY
FindModule(ULONG_PTR Address)
{
    PLIST_ENTRY Head = GetModuleList(), Entry;
    PMODULE_ENTRY Module;
    ULONG Count = 0;

    if (!Head)
        return NULL;
    for (Entry = Head->Flink; Entry != Head && Count < 512; Entry = Entry->Flink, ++Count)
    {
        Module = (PMODULE_ENTRY)Entry;
        if (!IsValidRange(Module, sizeof(*Module)))
            return NULL;
        if (Address >= (ULONG_PTR)Module->DllBase && Address - (ULONG_PTR)Module->DllBase < Module->SizeOfImage)
            return Module;
    }
    return NULL;
}

static VOID
GetModuleName(PMODULE_ENTRY Module, PCHAR Name, ULONG Size)
{
    ULONG i = 0, Length = Module->BaseDllName.Length / sizeof(WCHAR);
    PWCHAR Buffer = Module->BaseDllName.Buffer;

    if (Length > Size - 1)
        Length = Size - 1;
    if (Length && IsValidRange(Buffer, Length * sizeof(WCHAR)))
    {
        for (; i < Length; ++i)
            Name[i] = (CHAR)Buffer[i];
    }
    Name[i] = 0;
}

static ULONG
GetTimeDateStamp(PMODULE_ENTRY Module)
{
    PUCHAR Base = Module->DllBase;
    ULONG Offset;

    if (!IsValidRange(Base, 0x40))
        return 0;
    Offset = *(PULONG)(Base + 0x3C);
    if (Offset > 0xFF0 || !IsValidRange(Base + Offset, 12))
        return 0;
    return *(PULONG)(Base + Offset + 8);
}

/* Print the first lines of a message of the kernel's message table */
static BOOLEAN
PrintMessage(ULONG Id)
{
    PMESSAGE_BLOCK Block;
    PUSHORT Entry;
    CHAR Text[MESSAGE_ROWS * 80];
    ULONG Blocks, Length, Lines = 0, i, j;

    if (!IsValid(MessageTable))
        return FALSE;

    Blocks = *(PULONG)MessageTable;
    Block = (PMESSAGE_BLOCK)(MessageTable + sizeof(ULONG));
    for (i = 0; i < Blocks && i < 4096; ++i, ++Block)
    {
        if (!IsValidRange(Block, sizeof(*Block)))
            return FALSE;
        if (Id < Block->LowId || Id > Block->HighId)
            continue;

        Entry = (PUSHORT)(MessageTable + Block->Offset);
        for (j = Block->LowId; j < Id; ++j)
        {
            if (!IsValidRange(Entry, 4) || Entry[0] < 4)
                return FALSE;
            Entry = (PUSHORT)((PUCHAR)Entry + Entry[0]);
        }
        if (!IsValidRange(Entry, 4) || Entry[0] < 4 || !IsValidRange(Entry, Entry[0]))
            return FALSE;

        /* Some messages start with an empty line */
        Length = (ULONG)(Entry[0] - 4) / (Entry[1] ? 2 : 1);
        for (i = 0, j = 0; i < Length && j < sizeof(Text) - 2; ++i)
        {
            Text[j] = Entry[1] ? (CHAR)Entry[2 + i] : ((PCHAR)&Entry[2])[i];
            if (!Text[j])
                break;
            if (Text[j] == '\r')
                continue;
            if (Text[j] == '\n')
            {
                if (!j)
                    continue;
                if (++Lines == MESSAGE_ROWS)
                    break;
            }
            ++j;
        }
        while (j && (Text[j - 1] == '\n' || Text[j - 1] == ' '))
            --j;
        Text[j] = 0;
        VidpDisplayString(Text);
        return (j != 0);
    }
    return FALSE;
}

static VOID
PrintDrivers(VOID)
{
    CHAR Line[128], Name[32];
    PLIST_ENTRY Head = GetModuleList(), Entry;
    ULONG Column = 0, Rows = 0, Count = 0;

    VidpDisplayString("Dll Base DateStmp - Name               Dll Base DateStmp - Name\n");
    if (!Head)
        return;
    for (Entry = Head->Flink; Entry != Head && Rows < DRIVER_ROWS && Count < 512; Entry = Entry->Flink, ++Count)
    {
        PMODULE_ENTRY Module = (PMODULE_ENTRY)Entry;

        if (!IsValidRange(Module, sizeof(*Module)))
            break;
        GetModuleName(Module, Name, sizeof(Name));
        sprintf(Line, "%08lx %08lx - %-18.18s ", (ULONG)(ULONG_PTR)Module->DllBase, GetTimeDateStamp(Module), Name);
        VidpDisplayString(Line);
        if (++Column == 2)
        {
            VidpDisplayString("\n");
            Column = 0;
            ++Rows;
        }
    }
    if (Column)
        VidpDisplayString("\n");
}

/*
 * Skip our own part of the stack. The kernel's STOP screen function called
 * InbvDisplayString, which called us; its frame links to the one of KeBugCheck2,
 * where NT 4 started its dump.
 */
static PULONG_PTR
FindStackStart(PULONG_PTR Stack)
{
    ULONG i;
    PULONG_PTR Frame;

    for (i = 1; i < 16; ++i)
    {
        Frame = (PULONG_PTR)Stack[i];
        if (Frame > Stack + i && Frame < Stack + 0x100 && !((ULONG_PTR)Frame & (sizeof(ULONG_PTR) - 1)) &&
            IsValidRange(Frame, 2 * sizeof(ULONG_PTR)) &&
            Frame[0] > (ULONG_PTR)Frame && Frame[0] < (ULONG_PTR)(Frame + 0x400) && FindModule(Frame[1]))
        {
            return Frame + 1;
        }
    }
    return Stack;
}

static VOID
PrintStack(PULONG_PTR Stack)
{
    CHAR Line[128], Name[32];
    PULONG_PTR Position, Top;
    ULONG_PTR Low, High;
    PMODULE_ENTRY Module;
    ULONG Rows = 0, i;

    Stack = FindStackStart(Stack);
    Top = Stack + 0x800;
    IoGetStackLimits(&Low, &High);
    if ((ULONG_PTR)Stack >= Low && (ULONG_PTR)Stack < High)
        Top = (PULONG_PTR)High;

    sprintf(Line, "\nAddress  dword dump   Build [%lu] %25s - Name\n", NtBuildNumber & 0xFFFF, "");
    VidpDisplayString(Line);
    for (Position = Stack; Position < Top && Rows < STACK_ROWS; ++Position)
    {
        if (!IsValid(Position))
            break;
        Module = FindModule(*Position);
        if (!Module)
            continue;
        sprintf(Line, "%08lx %08lx ", (ULONG)(ULONG_PTR)Position, (ULONG)*Position);
        VidpDisplayString(Line);
        for (i = 1; i < 6; ++i)
        {
            if (Position + i < Top && IsValid(Position + i))
                sprintf(Line, "%08lx ", (ULONG)Position[i]);
            else
                sprintf(Line, "%9s", "");
            VidpDisplayString(Line);
        }
        GetModuleName(Module, Name, sizeof(Name));
        sprintf(Line, "- %-14.14s\n", Name);
        VidpDisplayString(Line);
        ++Rows;
    }
}

static VOID
PrintStopScreen(PULONG_PTR Stack)
{
    CHAR Line[128];
    int Info[4];
    ULONG Vendor[4];

    sprintf(Line, "\n*** STOP: 0x%08lX (0x%p,0x%p,0x%p,0x%p)\n", (ULONG)KiBugCheckData[0],
            (PVOID)KiBugCheckData[1], (PVOID)KiBugCheckData[2], (PVOID)KiBugCheckData[3], (PVOID)KiBugCheckData[4]);
    VidpDisplayString(Line);

    /* Some codes have this bit added when the crash is handled as an exception */
    if (!PrintMessage((ULONG)KiBugCheckData[0]))
        PrintMessage((ULONG)KiBugCheckData[0] & ~0x10000000);

    __cpuid(Info, 0);
    Vendor[0] = Info[1];
    Vendor[1] = Info[3];
    Vendor[2] = Info[2];
    Vendor[3] = 0;
    __cpuid(Info, 1);
    sprintf(Line, "\n\nCPUID:%.12s %x.%x.%x irql:%x SYSVER 0x%08lx\n\n", (PCHAR)Vendor,
            (Info[0] >> 8) & 0xF, (Info[0] >> 4) & 0xF, Info[0] & 0xF, (ULONG)KeGetCurrentIrql(), NtBuildNumber);
    VidpDisplayString(Line);

    PrintDrivers();
    PrintStack(Stack);
    VidpDisplayString("\n");

    /* NT shows this when no crash dump is written. It is erased if one starts. */
    FooterTop = VidpCurrentY;
    VidpDisplayString("Restart and set the recovery options in the system control panel\n"
                      "or the /CRASHDEBUG system start option. If this message reappears,\n"
                      "contact your system administrator or technical support group.\n");
}

/* PUBLIC FUNCTIONS **********************************************************/

/* Called once, in phase 1. Crash code can't look any of this up by itself. */
VOID
NtScreenInitialize(VOID)
{
    ULONG_PTR Path[3] = { 11 /* RT_MESSAGETABLE */, 1, 0 };
    PUCHAR Kernel;
    PVOID Entry, Data;
    ULONG i;

#ifdef _M_IX86
    /* KPCR.KdVersionBlock is a DBGKD_GET_VERSION64, which has PsLoadedModuleList */
    PUCHAR VersionBlock = (PUCHAR)__readfsdword(0x34);

    if (IsValidRange(VersionBlock, 0x28))
        LoadedModuleList = (PLIST_ENTRY)*(PULONG_PTR)(VersionBlock + 0x18);
#endif

    /* The module list isn't built yet: search the kernel's header from one of its variables */
    Kernel = (PUCHAR)((ULONG_PTR)&NtBuildNumber & ~(ULONG_PTR)(PAGE_SIZE - 1));
    for (i = 0; i < 0x2000; ++i, Kernel -= PAGE_SIZE)
    {
        if (!IsValid(Kernel) || *(PUSHORT)Kernel != 0x5A4D || *(PULONG)(Kernel + 0x3C) > 0xF00 ||
            *(PULONG)(Kernel + *(PULONG)(Kernel + 0x3C)) != 0x4550)
        {
            continue;
        }
        if (NT_SUCCESS(LdrFindResource_U(Kernel, Path, 3, &Entry)) &&
            NT_SUCCESS(LdrAccessResource(Kernel, Entry, &Data, NULL)))
        {
            MessageTable = (PUCHAR)Data;
        }
        break;
    }
}

VOID
NtScreenReset(VOID)
{
    BitmapDone = FALSE;
    StopState = StopNone;
}

/*
 * The kernel wants to draw a bitmap. After a display reset with the I/O manager
 * running (so not the boot logo), this is only done for "It's now safe to turn
 * off your computer".
 */
VOID
NtScreenBitmap(VOID)
{
    if (BitmapDone || !IoDriverObjectType || KiBugCheckData[0])
        return;
    BitmapDone = TRUE;
    VidpDisplayString("\n\nTemporary shutdown screen\n\n\nThe system may be powered off now\n");
}

VOID
NTAPI
VidDisplayString(
    _In_ PCSTR String)
{
    CHAR Line[128];
    const CHAR *End;
    ULONG i;

    if (!KiBugCheckData[0] || StopState == StopNative)
    {
        VidpDisplayString(String);
        return;
    }

    switch (StopState)
    {
        case StopNone:
            /* A hard error has its own text, starting with "STOP: c000021a ..." */
            if (FindText(String, "STOP: ") && !FindText(String, "*** STOP"))
            {
                StopState = StopNative;
                VidpDisplayString(String);
                return;
            }
            StopState = StopSkip;
            PrintStopScreen((PULONG_PTR)_AddressOfReturnAddress());
            /* Fall through */

        case StopSkip:
            if (FindText(String, "*** STOP"))
                StopState = StopWaitDump;
            return;

        case StopWaitDump:
            if (!FindText(String, "dump") && !FindText(String, "Dump"))
                return;
            StopState = StopDump;
            VidpSolidColorFill(0, FooterTop, SCREEN_WIDTH - 1, SCREEN_HEIGHT - 1, BV_COLOR_BLUE);
            VidpCurrentX = 0;
            VidpCurrentY = FooterTop;
            PreserveRow(VidpCurrentY, ROW_HEIGHT, FALSE);
            /* Fall through */

        default:
            /* Leave out "Contact your system administrator..." */
            End = FindText(String, "Contact your");
            if (!End)
            {
                VidpDisplayString(String);
                return;
            }
            for (i = 0; i < sizeof(Line) - 1 && String + i < End; ++i)
                Line[i] = String[i];
            Line[i] = 0;
            VidpDisplayString(Line);
    }
}
