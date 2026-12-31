/* Runs in the test VM only: shows the agent the coverage bytes (.holyd) of a driver copy built by Holy.sys itself. */
#include <ntifs.h>
#include <ntimage.h>
#ifndef MdlMappingNoExecute
#define MdlMappingNoExecute 0x40000000
#endif
#define MAPCODE CTL_CODE(0x22, 0x9A0, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define LOGCODE CTL_CODE(0x22, 0x9A1, METHOD_NEITHER, FILE_ANY_ACCESS)
static PMDL mdl; static PVOID seen; static UNICODE_STRING name, link_; static PDEVICE_OBJECT dev;
static NTSTATUS done(PIRP i, NTSTATUS r, ULONG n) { i->IoStatus.Status = r; i->IoStatus.Information = n; IoCompleteRequest(i, 0); return r; }
static NTSTATUS NTAPI ok(PDEVICE_OBJECT d, PIRP i) { return done(i, 0, 0); }
static void drop(void) { if (mdl) { if (seen) MmUnmapLockedPages(seen, mdl); MmUnlockPages(mdl); IoFreeMdl(mdl); mdl = 0; seen = 0; } }
static NTSTATUS NTAPI clean(PDEVICE_OBJECT d, PIRP i) { drop(); return done(i, 0, 0); }
/* Fast log: one byte per request with a single port instruction. The number is passed as the input length. */
static BOOLEAN NTAPI quick(PFILE_OBJECT f, BOOLEAN w, PVOID in, ULONG nin, PVOID out, ULONG nout, ULONG code, PIO_STATUS_BLOCK s, PDEVICE_OBJECT d) {
    if (code != LOGCODE) return FALSE;
    __asm__ volatile("outb %0, %1" :: "a"((UCHAR)nin), "Nd"((USHORT)0x5C0));
    s->Status = 0; s->Information = 0; return TRUE;
}
static FAST_IO_DISPATCH fast;
static int is(const UCHAR *a, const char *b, int n) { while (n--) if (a[n] != (UCHAR)b[n]) return 0; return 1; }
static NTSTATUS NTAPI ctl(PDEVICE_OBJECT d, PIRP i) {
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(i); ULONG64 *b = i->AssociatedIrp.SystemBuffer;
    if (s->Parameters.DeviceIoControl.IoControlCode != MAPCODE || !b || mdl || s->Parameters.DeviceIoControl.InputBufferLength != 8
        || s->Parameters.DeviceIoControl.OutputBufferLength < 16) return done(i, STATUS_INVALID_PARAMETER, 0);
    UCHAR *base = (UCHAR *)b[0];
    if ((ULONG64)base < 0xFFFF800000000000ull || !MmIsAddressValid(base) || *(USHORT *)base != IMAGE_DOS_SIGNATURE) return done(i, STATUS_INVALID_ADDRESS, 0);
    IMAGE_NT_HEADERS64 *h = (void *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew); IMAGE_SECTION_HEADER *x = IMAGE_FIRST_SECTION(h);
    for (int k = 0; k < h->FileHeader.NumberOfSections; k++) {
        UCHAR *m = base + x[k].VirtualAddress; ULONG n = x[k].Misc.VirtualSize;
        if (!is(x[k].Name, ".holyd", 7) || !MmIsAddressValid(m) || !is(m, "HOLYMAP1", 8)) continue;
        if (!(mdl = IoAllocateMdl(m, n, FALSE, FALSE, 0))) return done(i, STATUS_INSUFFICIENT_RESOURCES, 0);
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
        seen = MmMapLockedPagesSpecifyCache(mdl, UserMode, MmCached, 0, FALSE, NormalPagePriority | MdlMappingNoExecute);
        if (!seen) { drop(); return done(i, STATUS_INSUFFICIENT_RESOURCES, 0); }
        b[0] = (ULONG64)seen; b[1] = n; return done(i, 0, 16);
    }
    return done(i, STATUS_NOT_FOUND, 0);
}
NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING p) {
    RtlInitUnicodeString(&name, L"\\Device\\HolyCov"); RtlInitUnicodeString(&link_, L"\\DosDevices\\HolyCov");
    NTSTATUS r = IoCreateDevice(o, 0, &name, 0x22, FILE_DEVICE_SECURE_OPEN, TRUE, &dev); if (r) return r;
    if ((r = IoCreateSymbolicLink(&link_, &name))) { IoDeleteDevice(dev); return r; }
    fast.SizeOfFastIoDispatch = sizeof fast; fast.FastIoDeviceControl = quick; o->FastIoDispatch = &fast;
    o->MajorFunction[IRP_MJ_CREATE] = o->MajorFunction[IRP_MJ_CLOSE] = ok;
    o->MajorFunction[IRP_MJ_CLEANUP] = clean; o->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ctl; return 0;
}
