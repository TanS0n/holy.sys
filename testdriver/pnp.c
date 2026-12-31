/* PnP practice driver: creates its device only when Windows assigns one to it. For the test VM only. */
#include <initguid.h>
#include <ntddk.h>
DEFINE_GUID(HOLYPNP, 0x8f0c1a52, 0x3d41, 0x4a6e, 0x9b, 0x17, 0x5e, 0x22, 0x61, 0x0d, 0x7c, 0x90);
#define CODE CTL_CODE(0x22, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
typedef struct { PDEVICE_OBJECT next; UNICODE_STRING link; } EXT;
static volatile ULONG sink;
static NTSTATUS done(PIRP i, NTSTATUS r) { i->IoStatus.Status = r; i->IoStatus.Information = 0; IoCompleteRequest(i, 0); return r; }
static NTSTATUS NTAPI ok(PDEVICE_OBJECT d, PIRP i) { return done(i, 0); }
static NTSTATUS NTAPI ctl(PDEVICE_OBJECT d, PIRP i) {
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(i); UCHAR *b = i->AssociatedIrp.SystemBuffer;
    if (s->Parameters.DeviceIoControl.IoControlCode != CODE || !b) return done(i, STATUS_INVALID_DEVICE_REQUEST);
    if (FIXED && s->Parameters.DeviceIoControl.InputBufferLength < 0x204) return done(i, STATUS_BUFFER_TOO_SMALL);
    sink = *(volatile ULONG *)(b + 0x200); return done(i, 0);
}
static NTSTATUS NTAPI power(PDEVICE_OBJECT d, PIRP i) { PoStartNextPowerIrp(i); IoSkipCurrentIrpStackLocation(i); return PoCallDriver(((EXT *)d->DeviceExtension)->next, i); }
static NTSTATUS NTAPI fin(PDEVICE_OBJECT d, PIRP i, PVOID e) { KeSetEvent(e, 0, FALSE); return STATUS_MORE_PROCESSING_REQUIRED; }
static NTSTATUS NTAPI pnp(PDEVICE_OBJECT d, PIRP i) {
    EXT *x = d->DeviceExtension; UCHAR m = IoGetCurrentIrpStackLocation(i)->MinorFunction; NTSTATUS r;
    if (m == IRP_MN_START_DEVICE) {
        KEVENT e; KeInitializeEvent(&e, NotificationEvent, FALSE);
        IoCopyCurrentIrpStackLocationToNext(i); IoSetCompletionRoutine(i, fin, &e, TRUE, TRUE, TRUE);
        if (IoCallDriver(x->next, i) == STATUS_PENDING) KeWaitForSingleObject(&e, Executive, KernelMode, FALSE, 0);
        r = i->IoStatus.Status; if (NT_SUCCESS(r)) IoSetDeviceInterfaceState(&x->link, TRUE);
        return done(i, r);
    }
    if (m == IRP_MN_REMOVE_DEVICE) {
        IoSetDeviceInterfaceState(&x->link, FALSE); i->IoStatus.Status = 0; IoSkipCurrentIrpStackLocation(i); r = IoCallDriver(x->next, i);
        IoDetachDevice(x->next); RtlFreeUnicodeString(&x->link); IoDeleteDevice(d); return r;
    }
    IoSkipCurrentIrpStackLocation(i); return IoCallDriver(x->next, i);
}
static NTSTATUS NTAPI add(PDRIVER_OBJECT o, PDEVICE_OBJECT p) {
    PDEVICE_OBJECT d; NTSTATUS r = IoCreateDevice(o, sizeof(EXT), 0, 0x22, 0, 0, &d); if (r) return r;
    EXT *x = d->DeviceExtension; r = IoRegisterDeviceInterface(p, &HOLYPNP, 0, &x->link);
    if (r || !(x->next = IoAttachDeviceToDeviceStack(d, p))) { IoDeleteDevice(d); return r ? r : STATUS_NO_SUCH_DEVICE; }
    d->Flags &= ~DO_DEVICE_INITIALIZING; return 0;
}
static VOID NTAPI bye(PDRIVER_OBJECT o) {}
NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING p) {
    o->DriverUnload = bye; o->DriverExtension->AddDevice = add; o->MajorFunction[0] = o->MajorFunction[2] = ok;
    o->MajorFunction[14] = ctl; o->MajorFunction[IRP_MJ_POWER] = power; o->MajorFunction[IRP_MJ_PNP] = pnp; return 0;
}
