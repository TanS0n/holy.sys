/* Practice drivers for Holy.sys: one planted bug each (BUG) and the fixed version (FIXED). For the test VM only. */
#include <ntddk.h>
#if BUG == 8
#define CODE CTL_CODE(0x22, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS)
#else
#define CODE CTL_CODE(0x22, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#define CODE2 CTL_CODE(0x22, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TAG 'yloH'
static UNICODE_STRING dn = RTL_CONSTANT_STRING(L"\\Device\\HolyTest"), ln = RTL_CONSTANT_STRING(L"\\DosDevices\\HolyTest");
static volatile ULONG sink; static UCHAR *volatile state; static ULONG table[16];
static NTSTATUS NTAPI ok(PDEVICE_OBJECT d, PIRP i) { i->IoStatus.Status = 0; i->IoStatus.Information = 0; IoCompleteRequest(i, 0); return 0; }
static NTSTATUS work(ULONG code, UCHAR *b, ULONG in, ULONG out, UCHAR *raw, ULONG_PTR *info, PDEVICE_OBJECT d) {
    UCHAR *p; (void)p;
#if BUG == 1      /* read at a fixed position without a length check */
    if (code != CODE || !b) return STATUS_INVALID_DEVICE_REQUEST;
    if (FIXED && in < 0x3010) return STATUS_BUFFER_TOO_SMALL;
    sink = *(volatile ULONG *)(b + 0x3000); return 0;
#elif BUG == 2    /* null pointer: empty buffer not checked */
    if (code != CODE) return STATUS_INVALID_DEVICE_REQUEST;
    if (FIXED && !b) return STATUS_INVALID_PARAMETER;
    sink = *(volatile UCHAR *)b; return 0;
#elif BUG == 3    /* use after free */
    if (code != CODE || !b || in < 4) return STATUS_INVALID_DEVICE_REQUEST;
    p = ExAllocatePoolWithTag(NonPagedPoolNx, 64, TAG); if (!p) return STATUS_NO_MEMORY;
    p[0] = b[0]; if (FIXED) sink = p[0];
    ExFreePoolWithTag(p, TAG); if (!FIXED) sink = *(volatile UCHAR *)p; return 0;
#elif BUG == 4    /* double free, only if a bit is set */
    if (code != CODE || !b || in < 4) return STATUS_INVALID_DEVICE_REQUEST;
    p = ExAllocatePoolWithTag(NonPagedPoolNx, 64, TAG); if (!p) return STATUS_NO_MEMORY;
    ExFreePoolWithTag(p, TAG); if (!FIXED && (b[0] & 1)) ExFreePoolWithTag(p, TAG); return 0;
#elif BUG == 5    /* integer overflow: count * 16 does not fit into 16 bits */
    if (code != CODE || !b || in < 4) return STATUS_INVALID_DEVICE_REQUEST;
    { ULONG n = *(ULONG *)b & 0xFFFF; USHORT size = (USHORT)(n * 16); if (FIXED && n > 256) return STATUS_INVALID_PARAMETER;
      p = ExAllocatePoolWithTag(NonPagedPoolNx, size + 16, TAG); if (!p) return STATUS_NO_MEMORY;
      for (ULONG k = 0; k < n; k++) p[k * 16] = 1; ExFreePoolWithTag(p, TAG); return 0; }
#elif BUG == 6    /* index from the input writes outside the table */
    if (code != CODE || !b || in < 8) return STATUS_INVALID_DEVICE_REQUEST;
    { ULONG n = *(ULONG *)b; if (FIXED && n >= 16) return STATUS_INVALID_PARAMETER; *(volatile ULONG *)(table + n) = 1; return 0; }
#elif BUG == 7    /* kernel address in the answer */
    if (code != CODE || !b || out < 16) return STATUS_INVALID_DEVICE_REQUEST;
    ((ULONG_PTR *)b)[0] = 7; ((ULONG_PTR *)b)[1] = FIXED ? 0 : (ULONG_PTR)d; *info = 16; return 0;
#elif BUG == 8    /* METHOD_NEITHER: user pointer used without a check */
    if (code != CODE || in < 4) return STATUS_INVALID_DEVICE_REQUEST;
#if FIXED
    if ((ULONG_PTR)raw + in > (ULONG_PTR)MmHighestUserAddress) return STATUS_ACCESS_VIOLATION;
    if (raw < (UCHAR *)0x10000) return STATUS_ACCESS_VIOLATION;
#endif
    sink = *(volatile ULONG *)raw; return 0;
#elif BUG == 9    /* only reachable with a certain value */
    if (code != CODE || !b || in < 8) return STATUS_INVALID_DEVICE_REQUEST;
    if (*(ULONG *)b != 0x537) return STATUS_INVALID_PARAMETER;
    if (FIXED) return 0; *(volatile ULONG *)(ULONG_PTR)0x10 = 1; return 0;
#elif BUG == 10   /* order: code 2 frees, code 1 uses it afterwards */
    if (code == CODE2) { p = InterlockedExchangePointer((PVOID *)&state, FIXED ? 0 : (PVOID)8); return 0; }
    if (code != CODE) return STATUS_INVALID_DEVICE_REQUEST;
    if (state) sink = *state; return 0;
#elif BUG == 11   /* four nested checks, only reachable step by step */
    if (code != CODE || !b || in < 16) return STATUS_INVALID_DEVICE_REQUEST;
    if (((volatile UCHAR *)b)[3] != 0x9b) return STATUS_INVALID_PARAMETER;
    sink = 1; if (((volatile UCHAR *)b)[7] != 0x3e) return STATUS_INVALID_PARAMETER;
    sink = 2; if (((volatile UCHAR *)b)[9] != 0xd1) return STATUS_INVALID_PARAMETER;
    sink = 3; if (((volatile UCHAR *)b)[14] != 0x76) return STATUS_INVALID_PARAMETER;
    sink = 4; if (FIXED) return 0; *(volatile ULONG *)(ULONG_PTR)0x10 = 1; return 0;
#elif BUG == 13   /* structured request: magic, version, command, then offset plus length with an overflow */
    if (code != CODE || !b || in < 24) return STATUS_INVALID_DEVICE_REQUEST;
    if (*(ULONG *)b != 0x484F4C59) return STATUS_INVALID_PARAMETER;
    if (*(USHORT *)(b + 4) != 0x203) return STATUS_REVISION_MISMATCH;
    if (*(USHORT *)(b + 6) != 0x711) return STATUS_NOT_SUPPORTED;
    { ULONG at = *(ULONG *)(b + 8), n = *(ULONG *)(b + 12); if (at + n > in - 16 || (FIXED && (at > in || n > in))) return STATUS_BUFFER_TOO_SMALL;
      sink = *(volatile UCHAR *)(b + 16 + (ULONG_PTR)at); return 0; }
#endif
}
static NTSTATUS NTAPI ctl(PDEVICE_OBJECT d, PIRP i) {
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(i); ULONG_PTR n = 0;
    NTSTATUS r = work(s->Parameters.DeviceIoControl.IoControlCode, i->AssociatedIrp.SystemBuffer, s->Parameters.DeviceIoControl.InputBufferLength,
                      s->Parameters.DeviceIoControl.OutputBufferLength, s->Parameters.DeviceIoControl.Type3InputBuffer, &n, d);
    i->IoStatus.Status = r; i->IoStatus.Information = n; IoCompleteRequest(i, 0); return r;
}
static VOID NTAPI bye(PDRIVER_OBJECT o) { IoDeleteSymbolicLink(&ln); IoDeleteDevice(o->DeviceObject); }
NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING p) {
    PDEVICE_OBJECT d; NTSTATUS r = IoCreateDevice(o, 0, &dn, 0x22, 0, 0, &d); if (r) return r;
    IoCreateSymbolicLink(&ln, &dn); o->DriverUnload = bye;
    o->MajorFunction[0] = o->MajorFunction[2] = ok; o->MajorFunction[14] = ctl; return 0;
}
