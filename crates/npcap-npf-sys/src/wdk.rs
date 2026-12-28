#![allow(non_camel_case_types, non_snake_case, dead_code)]
//! Compiler-verified WDK 10.0.26100.0 x64 ABI types, constants, and imports
//! for Windows 11 kernel-mode drivers (`ntoskrnl`, `ndis`, `fwpkclnt`, `netio`).

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

pub type NTSTATUS = i32;
pub type NDIS_STATUS = i32;
pub type HANDLE = *mut c_void;
pub type PVOID = *mut c_void;
pub type NDIS_HANDLE = *mut c_void;
pub type ULONG = u32;
pub type USHORT = u16;
pub type UCHAR = u8;
pub type BOOLEAN = u8;
pub type CCHAR = i8;
pub type KIRQL = u8;
pub type KSPIN_LOCK = usize;
pub type NDIS_SPIN_LOCK = KSPIN_LOCK;
pub type POOL_FLAGS = u64;
pub type SIZE_T = usize;
pub type ULONG_PTR = usize;
pub type ACCESS_MASK = u32;

pub const TRUE: BOOLEAN = 1;
pub const FALSE: BOOLEAN = 0;

// NTSTATUS codes
pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001u32 as i32;
pub const STATUS_NOT_IMPLEMENTED: NTSTATUS = 0xC000_0002u32 as i32;
pub const STATUS_INVALID_HANDLE: NTSTATUS = 0xC000_0008u32 as i32;
pub const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000Du32 as i32;
pub const STATUS_INVALID_DEVICE_REQUEST: NTSTATUS = 0xC000_0010u32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC000_0023u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009Au32 as i32;
pub const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BBu32 as i32;
pub const STATUS_CANCELLED: NTSTATUS = 0xC000_0120u32 as i32;
pub const NDIS_STATUS_SUCCESS: NDIS_STATUS = 0;
pub const NDIS_STATUS_FAILURE: NDIS_STATUS = 0xC000_0001u32 as i32;
pub const NDIS_STATUS_BAD_VERSION: NDIS_STATUS = 0xC001_0004u32 as i32;
pub const NDIS_STATUS_NOT_SUPPORTED: NDIS_STATUS = 0xC000_00BBu32 as i32;

// Pool flags (Windows 10 2004+ / Windows 11 ExAllocatePool2)
pub const POOL_FLAG_NON_PAGED: POOL_FLAGS = 0x0000_0000_0000_0040;
pub const POOL_FLAG_PAGED: POOL_FLAGS = 0x0000_0000_0000_0100;

// Pool tags (little-endian FourCC matching memory_tags.h)
pub const NPF_DRIVER_EXTENSION_TAG: ULONG = u32::from_le_bytes(*b"NpDE");
pub const NPF_UNICODE_BUFFER_TAG: ULONG = u32::from_le_bytes(*b"NpUB");
pub const NPF_BPF_TAG: ULONG = u32::from_le_bytes(*b"NpPF");
pub const NPF_OPEN_TAG: ULONG = u32::from_le_bytes(*b"NpOP");
pub const NPF_FILTMOD_TAG: ULONG = u32::from_le_bytes(*b"NpFM");
pub const NPF_PACKET_DATA_TAG: ULONG = u32::from_le_bytes(*b"NpPD");
pub const NPF_ALLOC_TAG: ULONG = u32::from_le_bytes(*b"NpRS");

// Device types & flags
pub const FILE_DEVICE_TRANSPORT: ULONG = 0x0000_0021;
pub const FILE_DEVICE_SECURE_OPEN: ULONG = 0x0000_0100;
pub const DO_DIRECT_IO: ULONG = 0x0000_0010;
pub const DO_DEVICE_INITIALIZING: ULONG = 0x0000_0080;
pub const IO_NO_INCREMENT: CCHAR = 0;

// IRP major function codes
pub const IRP_MJ_CREATE: usize = 0x00;
pub const IRP_MJ_CLOSE: usize = 0x02;
pub const IRP_MJ_READ: usize = 0x03;
pub const IRP_MJ_WRITE: usize = 0x04;
pub const IRP_MJ_DEVICE_CONTROL: usize = 0x0E;
pub const IRP_MJ_CLEANUP: usize = 0x12;
pub const IRP_MJ_MAXIMUM_FUNCTION: usize = 0x1B;

// NDIS object & filter versions
pub const NDIS_OBJECT_TYPE_DEFAULT: UCHAR = 0x80;
pub const NDIS_OBJECT_TYPE_FILTER_DRIVER_CHARACTERISTICS: UCHAR = 0x8B;
pub const NDIS_OBJECT_TYPE_OID_REQUEST: UCHAR = 0x96;
pub const NDIS_OID_REQUEST_REVISION_1: UCHAR = 1;
pub const NDIS_SIZEOF_OID_REQUEST_REVISION_1: USHORT = 236;
pub const NDIS_REQUEST_QUERY_INFORMATION: i32 = 0;
pub const NDIS_REQUEST_SET_INFORMATION: i32 = 1;
pub const NDIS_REQUEST_METHOD: i32 = 12;
pub const NDIS_CLONE_OID_TAG: ULONG = u32::from_le_bytes(*b"NpCO");
pub const NDIS_STATUS_PENDING: NDIS_STATUS = 0x0000_0103;
pub const NDIS_STATUS_ADAPTER_REMOVED: NDIS_STATUS = 0xC001_0018u32 as i32;
pub const NDIS_PROTOCOL_ID_DEFAULT: UCHAR = 0x00;
pub const NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1: UCHAR = 1;
pub const NDIS_FILTER_CHARACTERISTICS_REVISION_1: UCHAR = 1;
pub const NDIS_FILTER_CHARACTERISTICS_REVISION_2: UCHAR = 2;
pub const NDIS_FILTER_CHARACTERISTICS_REVISION_3: UCHAR = 3;
pub const NDIS_SIZEOF_FILTER_DRIVER_CHARACTERISTICS_REVISION_1: USHORT = 200;
pub const NDIS_SIZEOF_FILTER_DRIVER_CHARACTERISTICS_REVISION_2: USHORT = 224;
pub const NDIS_SIZEOF_FILTER_DRIVER_CHARACTERISTICS_REVISION_3: USHORT = 240;
pub const NDIS_RUNTIME_VERSION_620: ULONG = 0x0006_0014;
pub const NDIS_RUNTIME_VERSION_680: ULONG = 0x0006_0050;
pub const NDIS_RUNTIME_VERSION_685: ULONG = 0x0006_0055;

// Event / wait / MM constants
pub const NOTIFICATION_EVENT: i32 = 0;
pub const NORMAL_PAGE_PRIORITY: ULONG = 16;
pub const MDL_MAPPING_NO_EXECUTE: ULONG = 0x4000_0000;
pub const EVENT_MODIFY_STATE: ACCESS_MASK = 0x0002;
pub const OBJECT_TYPE_ALL_ACCESS: ACCESS_MASK = 0x001F_0003;

// Registry
pub const RTL_REGISTRY_ABSOLUTE: ULONG = 0;
pub const REG_DWORD: ULONG = 4;

// BugCheck code for unrecoverable kernel panic
pub const MANUALLY_INITIATED_CRASH: ULONG = 0x0000_00E2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UnicodeString {
    pub length: USHORT,
    pub maximum_length: USHORT,
    pub buffer: *mut u16,
}

impl UnicodeString {
    pub const fn empty() -> Self {
        Self {
            length: 0,
            maximum_length: 0,
            buffer: ptr::null_mut(),
        }
    }

    /// Construct from a static NUL-terminated UTF-16 slice (excluding trailing NUL in `length`).
    pub const fn from_static_nul(s: &'static [u16]) -> Self {
        let len_bytes = (s.len().saturating_sub(1) * 2) as USHORT;
        let max_bytes = (s.len() * 2) as USHORT;
        Self {
            length: len_bytes,
            maximum_length: max_bytes,
            buffer: s.as_ptr() as *mut u16,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn from_tuple(t: (u32, u16, u16, [u8; 8])) -> Self {
        Self {
            data1: t.0,
            data2: t.1,
            data3: t.2,
            data4: t.3,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LargeInteger {
    pub quad_part: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NdisObjectHeader {
    pub obj_type: UCHAR,
    pub revision: UCHAR,
    pub size: USHORT,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoStatusBlock {
    pub status: NTSTATUS,
    pub _pad: u32,
    pub information: ULONG_PTR,
}

// Opaque kernel objects accessed via compiler-verified offsets below.
#[repr(C)]
pub struct DriverObject {
    _opaque: [u8; 336],
}
#[repr(C)]
pub struct DeviceObject {
    _opaque: [u8; 8],
}
#[repr(C)]
pub struct FileObject {
    _opaque: [u8; 32],
}
#[repr(C)]
pub struct Irp {
    _opaque: [u8; 208],
}
#[repr(C)]
pub struct IoStackLocation {
    _opaque: [u8; 72],
}
#[repr(C)]
pub struct Mdl {
    _opaque: [u8; 48],
}
#[repr(C)]
pub struct NetBuffer {
    _opaque: [u8; 32],
}
#[repr(C)]
pub struct NetBufferList {
    _opaque: [u8; 16],
}
#[repr(C)]
pub struct NdisOidRequest {
    _opaque: [u8; 8],
}
#[repr(C)]
pub struct KEvent {
    _opaque: [u8; 24],
}

#[repr(C)]
pub struct NetBufferListPoolParameters {
    pub header: NdisObjectHeader,
    pub protocol_id: UCHAR,
    pub f_allocate_net_buffer: BOOLEAN,
    pub context_size: USHORT,
    pub pool_tag: ULONG,
    pub data_size: ULONG,
}

const _: () = assert!(size_of::<NetBufferListPoolParameters>() == 16);

#[repr(C)]
pub struct NdisOidRequestBuf {
    pub raw: [u8; 248],
}

impl NdisOidRequestBuf {
    pub fn zeroed() -> Self {
        Self { raw: [0u8; 248] }
    }

    pub unsafe fn init(
        &mut self,
        request_type: i32,
        oid: u32,
        buf: PVOID,
        buf_len: u32,
        ctx_ptr: PVOID,
        magic: usize,
    ) {
        let base = self.raw.as_mut_ptr();
        unsafe {
            let hdr = base.cast::<NdisObjectHeader>();
            (*hdr).obj_type = NDIS_OBJECT_TYPE_OID_REQUEST;
            (*hdr).revision = NDIS_OID_REQUEST_REVISION_1;
            (*hdr).size = NDIS_SIZEOF_OID_REQUEST_REVISION_1;
            base.add(4).cast::<i32>().write(request_type);
            base.add(32).cast::<u32>().write(oid);
            base.add(40).cast::<PVOID>().write(buf);
            base.add(48).cast::<u32>().write(buf_len);
            base.add(216).cast::<PVOID>().write(ctx_ptr);
            base.add(224).cast::<usize>().write(magic);
        }
    }

    pub unsafe fn bytes_processed(&self) -> u32 {
        unsafe { self.raw.as_ptr().add(52).cast::<u32>().read() }
    }

    pub unsafe fn bytes_needed(&self) -> u32 {
        unsafe { self.raw.as_ptr().add(56).cast::<u32>().read() }
    }

    pub unsafe fn source_ctx(&self) -> PVOID {
        unsafe { self.raw.as_ptr().add(216).cast::<PVOID>().read() }
    }
}

#[inline]
pub unsafe fn oid_request_id(req: *const NdisOidRequest) -> PVOID {
    (req as *const u8).add(16).cast::<PVOID>().read()
}

#[inline]
pub unsafe fn oid_set_request_id(req: *mut NdisOidRequest, id: PVOID) {
    (req as *mut u8).add(16).cast::<PVOID>().write(id);
}

#[inline]
pub unsafe fn oid_source_reserved_get(req: *const NdisOidRequest, idx: usize) -> usize {
    (req as *const u8).add(216).cast::<usize>().add(idx).read()
}

#[inline]
pub unsafe fn oid_source_reserved_set(req: *mut NdisOidRequest, idx: usize, val: usize) {
    (req as *mut u8).add(216).cast::<usize>().add(idx).write(val);
}

#[inline]
pub unsafe fn oid_copy_completion(dst: *mut NdisOidRequest, src: *const NdisOidRequest) {
    let sb = src as *const u8;
    let db = dst as *mut u8;
    let req_type = sb.add(4).cast::<i32>().read();
    if req_type == NDIS_REQUEST_METHOD {
        // OutputBufferLength (52), BytesWritten (60), BytesRead (64), BytesNeeded (68)
        db.add(52).cast::<u32>().write(sb.add(52).cast::<u32>().read());
        db.add(60).cast::<u32>().write(sb.add(60).cast::<u32>().read());
        db.add(64).cast::<u32>().write(sb.add(64).cast::<u32>().read());
        db.add(68).cast::<u32>().write(sb.add(68).cast::<u32>().read());
    } else {
        // BytesWritten/BytesRead (52), BytesNeeded (56)
        db.add(52).cast::<u32>().write(sb.add(52).cast::<u32>().read());
        db.add(56).cast::<u32>().write(sb.add(56).cast::<u32>().read());
    }
}

pub const OFF_NBL_SOURCE_HANDLE: usize = 120;
pub const OFF_NBL_STATUS: usize = 140;
pub const OFF_NBL_PROTOCOL_RESERVED: usize = 64;

pub type DriverDispatch =
    Option<unsafe extern "system" fn(device_object: *mut DeviceObject, irp: *mut Irp) -> NTSTATUS>;
pub type DriverUnload = Option<unsafe extern "system" fn(driver_object: *mut DriverObject)>;

// Verified offsets from WDK 10.0.26100.0 x64:
pub const OFF_DEVICE_FLAGS: usize = 48;
pub const OFF_DRIVER_UNLOAD: usize = 104;
pub const OFF_DRIVER_MAJOR_FUNCTION: usize = 112;

pub const OFF_IRP_MDL_ADDRESS: usize = 8;
pub const OFF_IRP_SYSTEM_BUFFER: usize = 24;
pub const OFF_IRP_IO_STATUS: usize = 48;
pub const OFF_IRP_REQUESTOR_MODE: usize = 64;
pub const OFF_IRP_CANCEL: usize = 68;
pub const OFF_IRP_CURRENT_STACK_LOCATION: usize = 184;

pub const OFF_IO_STACK_MAJOR_FUNCTION: usize = 0;
pub const OFF_IO_STACK_READ_LENGTH: usize = 8;
pub const OFF_IO_STACK_WRITE_LENGTH: usize = 8;
pub const OFF_IO_STACK_DIC_OUTPUT_LEN: usize = 8;
pub const OFF_IO_STACK_DIC_INPUT_LEN: usize = 16;
pub const OFF_IO_STACK_DIC_IOCTL_CODE: usize = 24;
pub const OFF_IO_STACK_FILE_OBJECT: usize = 48;

pub const OFF_FILE_OBJECT_FS_CONTEXT: usize = 24;
pub const OFF_FILE_OBJECT_FILE_NAME: usize = 88;

pub const OFF_MDL_NEXT: usize = 0;
pub const OFF_MDL_BYTE_COUNT: usize = 40;
pub const OFF_MDL_BYTE_OFFSET: usize = 44;

pub const OFF_NB_NEXT: usize = 0;
pub const OFF_NB_CURRENT_MDL: usize = 8;
pub const OFF_NB_CURRENT_MDL_OFFSET: usize = 16;
pub const OFF_NB_DATA_LENGTH: usize = 24;

pub const OFF_NBL_NEXT: usize = 0;
pub const OFF_NBL_FIRST_NB: usize = 8;

pub const OFF_ATTACH_FILTER_MODULE_NAME: usize = 16;
pub const OFF_ATTACH_BASE_MINIPORT_NAME: usize = 32;
pub const OFF_ATTACH_MEDIA_TYPE: usize = 72;
pub const OFF_ATTACH_NET_LUID: usize = 136;

// Safe offset helpers
#[inline]
pub unsafe fn device_object_or_flags(dev: *mut DeviceObject, flags: ULONG) {
    let p = (dev as *mut u8).add(OFF_DEVICE_FLAGS).cast::<ULONG>();
    p.write(p.read() | flags);
}

#[inline]
pub unsafe fn set_driver_unload(drv: *mut DriverObject, f: DriverUnload) {
    let p = (drv as *mut u8).add(OFF_DRIVER_UNLOAD).cast::<DriverUnload>();
    p.write(f);
}

#[inline]
pub unsafe fn set_major_function(drv: *mut DriverObject, idx: usize, f: DriverDispatch) {
    let base = (drv as *mut u8)
        .add(OFF_DRIVER_MAJOR_FUNCTION)
        .cast::<DriverDispatch>();
    base.add(idx).write(f);
}

#[inline]
pub unsafe fn irp_current_stack(irp: *mut Irp) -> *mut IoStackLocation {
    let p = (irp as *const u8)
        .add(OFF_IRP_CURRENT_STACK_LOCATION)
        .cast::<*mut IoStackLocation>();
    p.read()
}

#[inline]
pub unsafe fn irp_system_buffer(irp: *mut Irp) -> PVOID {
    (irp as *const u8)
        .add(OFF_IRP_SYSTEM_BUFFER)
        .cast::<PVOID>()
        .read()
}

#[inline]
pub unsafe fn irp_mdl_address(irp: *mut Irp) -> *mut Mdl {
    (irp as *const u8)
        .add(OFF_IRP_MDL_ADDRESS)
        .cast::<*mut Mdl>()
        .read()
}

#[inline]
pub unsafe fn irp_is_cancelled(irp: *mut Irp) -> bool {
    (irp as *const u8).add(OFF_IRP_CANCEL).read() != 0
}

#[inline]
pub unsafe fn irp_requestor_mode(irp: *mut Irp) -> CCHAR {
    (irp as *const u8)
        .add(OFF_IRP_REQUESTOR_MODE)
        .cast::<CCHAR>()
        .read()
}

#[inline]
pub unsafe fn irp_set_io_status(irp: *mut Irp, status: NTSTATUS, info: ULONG_PTR) {
    let ios = (irp as *mut u8)
        .add(OFF_IRP_IO_STATUS)
        .cast::<IoStatusBlock>();
    (*ios).status = status;
    (*ios).information = info;
}

#[inline]
pub unsafe fn stack_file_object(sp: *mut IoStackLocation) -> *mut FileObject {
    (sp as *const u8)
        .add(OFF_IO_STACK_FILE_OBJECT)
        .cast::<*mut FileObject>()
        .read()
}

#[inline]
pub unsafe fn stack_read_len(sp: *mut IoStackLocation) -> ULONG {
    (sp as *const u8)
        .add(OFF_IO_STACK_READ_LENGTH)
        .cast::<ULONG>()
        .read()
}

#[inline]
pub unsafe fn stack_write_len(sp: *mut IoStackLocation) -> ULONG {
    (sp as *const u8)
        .add(OFF_IO_STACK_WRITE_LENGTH)
        .cast::<ULONG>()
        .read()
}

#[inline]
pub unsafe fn stack_dic(sp: *mut IoStackLocation) -> (ULONG, ULONG, ULONG) {
    let base = sp as *const u8;
    let out_len = base.add(OFF_IO_STACK_DIC_OUTPUT_LEN).cast::<ULONG>().read();
    let in_len = base.add(OFF_IO_STACK_DIC_INPUT_LEN).cast::<ULONG>().read();
    let code = base.add(OFF_IO_STACK_DIC_IOCTL_CODE).cast::<ULONG>().read();
    (in_len, out_len, code)
}

#[inline]
pub unsafe fn file_object_fs_context(fo: *mut FileObject) -> PVOID {
    (fo as *const u8)
        .add(OFF_FILE_OBJECT_FS_CONTEXT)
        .cast::<PVOID>()
        .read()
}

#[inline]
pub unsafe fn file_object_set_fs_context(fo: *mut FileObject, ctx: PVOID) {
    (fo as *mut u8)
        .add(OFF_FILE_OBJECT_FS_CONTEXT)
        .cast::<PVOID>()
        .write(ctx);
}

#[inline]
pub unsafe fn file_object_file_name(fo: *mut FileObject) -> *const UnicodeString {
    (fo as *const u8)
        .add(OFF_FILE_OBJECT_FILE_NAME)
        .cast::<UnicodeString>()
}

#[inline]
pub unsafe fn attach_filter_module_guid_name(params: PVOID) -> *const UnicodeString {
    (params as *const u8)
        .add(OFF_ATTACH_FILTER_MODULE_NAME)
        .cast::<*const UnicodeString>()
        .read()
}

#[inline]
pub unsafe fn attach_media_type(params: PVOID) -> u32 {
    (params as *const u8)
        .add(OFF_ATTACH_MEDIA_TYPE)
        .cast::<u32>()
        .read()
}

#[inline]
pub unsafe fn nbl_protocol_reserved_set(nbl: *mut NetBufferList, idx: usize, val: PVOID) {
    (nbl as *mut u8)
        .add(OFF_NBL_PROTOCOL_RESERVED)
        .cast::<PVOID>()
        .add(idx)
        .write(val);
}

#[inline]
pub unsafe fn nbl_protocol_reserved_get(nbl: *mut NetBufferList, idx: usize) -> PVOID {
    (nbl as *const u8)
        .add(OFF_NBL_PROTOCOL_RESERVED)
        .cast::<PVOID>()
        .add(idx)
        .read()
}

#[inline]
pub unsafe fn nbl_source_handle(nbl: *mut NetBufferList) -> NDIS_HANDLE {
    (nbl as *const u8)
        .add(OFF_NBL_SOURCE_HANDLE)
        .cast::<NDIS_HANDLE>()
        .read()
}

#[inline]
pub unsafe fn nbl_set_source_handle(nbl: *mut NetBufferList, handle: NDIS_HANDLE) {
    (nbl as *mut u8)
        .add(OFF_NBL_SOURCE_HANDLE)
        .cast::<NDIS_HANDLE>()
        .write(handle);
}

#[inline]
pub unsafe fn nbl_status(nbl: *mut NetBufferList) -> NDIS_STATUS {
    (nbl as *const u8)
        .add(OFF_NBL_STATUS)
        .cast::<NDIS_STATUS>()
        .read()
}

#[inline]
pub unsafe fn mdl_next(mdl: *mut Mdl) -> *mut Mdl {
    (mdl as *const u8).add(OFF_MDL_NEXT).cast::<*mut Mdl>().read()
}

#[inline]
pub unsafe fn mdl_byte_count(mdl: *mut Mdl) -> ULONG {
    (mdl as *const u8)
        .add(OFF_MDL_BYTE_COUNT)
        .cast::<ULONG>()
        .read()
}

#[inline]
pub unsafe fn nb_next(nb: *mut NetBuffer) -> *mut NetBuffer {
    (nb as *const u8)
        .add(OFF_NB_NEXT)
        .cast::<*mut NetBuffer>()
        .read()
}

#[inline]
pub unsafe fn nb_current_mdl(nb: *mut NetBuffer) -> *mut Mdl {
    (nb as *const u8)
        .add(OFF_NB_CURRENT_MDL)
        .cast::<*mut Mdl>()
        .read()
}

#[inline]
pub unsafe fn nb_current_mdl_offset(nb: *mut NetBuffer) -> ULONG {
    (nb as *const u8)
        .add(OFF_NB_CURRENT_MDL_OFFSET)
        .cast::<ULONG>()
        .read()
}

#[inline]
pub unsafe fn nb_data_length(nb: *mut NetBuffer) -> ULONG {
    (nb as *const u8)
        .add(OFF_NB_DATA_LENGTH)
        .cast::<ULONG>()
        .read()
}

#[inline]
pub unsafe fn nbl_next(nbl: *mut NetBufferList) -> *mut NetBufferList {
    (nbl as *const u8)
        .add(OFF_NBL_NEXT)
        .cast::<*mut NetBufferList>()
        .read()
}

#[inline]
pub unsafe fn nbl_first_nb(nbl: *mut NetBufferList) -> *mut NetBuffer {
    (nbl as *const u8)
        .add(OFF_NBL_FIRST_NB)
        .cast::<*mut NetBuffer>()
        .read()
}

/// Complete `NDIS_FILTER_DRIVER_CHARACTERISTICS` layout matching WDK 10.0.26100.0 x64 (240 bytes).
#[repr(C)]
pub struct NdisFilterDriverCharacteristics {
    pub header: NdisObjectHeader,
    pub major_ndis_version: UCHAR,
    pub minor_ndis_version: UCHAR,
    pub major_driver_version: UCHAR,
    pub minor_driver_version: UCHAR,
    pub flags: ULONG,
    pub friendly_name: UnicodeString,
    pub unique_name: UnicodeString,
    pub service_name: UnicodeString,
    pub set_options_handler: PVOID,
    pub set_filter_module_options_handler: PVOID,
    pub attach_handler: Option<
        unsafe extern "system" fn(
            ndis_filter_handle: NDIS_HANDLE,
            filter_driver_context: NDIS_HANDLE,
            attach_parameters: PVOID,
        ) -> NDIS_STATUS,
    >,
    pub detach_handler: Option<unsafe extern "system" fn(filter_module_context: NDIS_HANDLE)>,
    pub restart_handler: Option<
        unsafe extern "system" fn(
            filter_module_context: NDIS_HANDLE,
            restart_parameters: PVOID,
        ) -> NDIS_STATUS,
    >,
    pub pause_handler: Option<
        unsafe extern "system" fn(
            filter_module_context: NDIS_HANDLE,
            pause_parameters: PVOID,
        ) -> NDIS_STATUS,
    >,
    pub send_nbl_handler: Option<
        unsafe extern "system" fn(
            filter_module_context: NDIS_HANDLE,
            nbls: *mut NetBufferList,
            port_number: ULONG,
            send_flags: ULONG,
        ),
    >,
    pub send_nbl_complete_handler: Option<
        unsafe extern "system" fn(
            filter_module_context: NDIS_HANDLE,
            nbls: *mut NetBufferList,
            send_complete_flags: ULONG,
        ),
    >,
    pub cancel_send_nbl_handler: PVOID,
    pub receive_nbl_handler: Option<
        unsafe extern "system" fn(
            filter_module_context: NDIS_HANDLE,
            nbls: *mut NetBufferList,
            port_number: ULONG,
            number_of_nbls: ULONG,
            receive_flags: ULONG,
        ),
    >,
    pub return_nbl_handler: Option<
        unsafe extern "system" fn(
            filter_module_context: NDIS_HANDLE,
            nbls: *mut NetBufferList,
            return_flags: ULONG,
        ),
    >,
    pub oid_request_handler: Option<
        unsafe extern "system" fn(
            filter_module_context: NDIS_HANDLE,
            oid_request: *mut NdisOidRequest,
        ) -> NDIS_STATUS,
    >,
    pub oid_request_complete_handler: Option<
        unsafe extern "system" fn(
            filter_module_context: NDIS_HANDLE,
            oid_request: *mut NdisOidRequest,
            status: NDIS_STATUS,
        ),
    >,
    pub cancel_oid_request_handler: PVOID,
    pub device_pnp_event_notify_handler: PVOID,
    pub net_pnp_event_handler: PVOID,
    pub status_handler: PVOID,
    // NDIS 6.1+ (rev 2)
    pub direct_oid_request_handler: PVOID,
    pub direct_oid_request_complete_handler: PVOID,
    pub cancel_direct_oid_request_handler: PVOID,
    // NDIS 6.80+ (rev 3)
    pub sync_oid_request_handler: PVOID,
    pub sync_oid_request_complete_handler: PVOID,
}

const _: () = assert!(size_of::<NdisFilterDriverCharacteristics>() == 240);

#[repr(C)]
pub struct RtlQueryRegistryTable {
    pub query_routine: PVOID,
    pub flags: ULONG,
    pub name: *mut u16,
    pub entry_context: PVOID,
    pub default_type: ULONG,
    pub default_data: PVOID,
    pub default_length: ULONG,
}

pub const RTL_QUERY_REGISTRY_DIRECT: ULONG = 0x0000_0020;

// Kernel library imports
#[link(name = "ntoskrnl")]
extern "system" {
    pub fn ExAllocatePool2(flags: POOL_FLAGS, number_of_bytes: SIZE_T, tag: ULONG) -> PVOID;
    pub fn ExFreePoolWithTag(p: PVOID, tag: ULONG);
    pub fn KeBugCheckEx(
        bug_check_code: ULONG,
        p1: ULONG_PTR,
        p2: ULONG_PTR,
        p3: ULONG_PTR,
        p4: ULONG_PTR,
    ) -> !;
    pub fn KeAcquireSpinLockRaiseToDpc(spin_lock: *mut KSPIN_LOCK) -> KIRQL;
    pub fn KeReleaseSpinLock(spin_lock: *mut KSPIN_LOCK, new_irql: KIRQL);
    pub fn KeInitializeSpinLock(spin_lock: *mut KSPIN_LOCK);
    pub fn KeInitializeEvent(event: *mut KEvent, event_type: i32, state: BOOLEAN);
    pub fn KeClearEvent(event: *mut KEvent);
    pub fn KeSetEvent(event: *mut KEvent, increment: i32, wait: BOOLEAN) -> i32;
    pub fn KeWaitForSingleObject(
        object: PVOID,
        wait_reason: i32,
        wait_mode: CCHAR,
        alertable: BOOLEAN,
        timeout: *const LargeInteger,
    ) -> NTSTATUS;
    pub fn IoAllocateMdl(
        virtual_address: PVOID,
        length: ULONG,
        secondary_buffer: BOOLEAN,
        charge_quota: BOOLEAN,
        irp: *mut Irp,
    ) -> *mut Mdl;
    pub fn IoFreeMdl(mdl: *mut Mdl);
    pub fn MmBuildMdlForNonPagedPool(memory_descriptor_list: *mut Mdl);
    pub fn PsGetCurrentProcessId() -> HANDLE;
    pub fn KeQuerySystemTimePrecise(current_time: *mut LargeInteger);
    pub fn IoCreateSymbolicLink(
        symbolic_link_name: *const UnicodeString,
        device_name: *const UnicodeString,
    ) -> NTSTATUS;
    pub fn IoDeleteSymbolicLink(symbolic_link_name: *const UnicodeString) -> NTSTATUS;
    pub fn IoDeleteDevice(device_object: *mut DeviceObject);
    pub fn IofCompleteRequest(irp: *mut Irp, priority_boost: CCHAR);
    pub fn IoIs32bitProcess(irp: *mut Irp) -> BOOLEAN;
    pub fn MmMapLockedPagesSpecifyCache(
        mdl: *mut Mdl,
        access_mode: CCHAR,
        cache_type: i32,
        requested_address: PVOID,
        bug_check_on_failure: ULONG,
        priority: ULONG,
    ) -> PVOID;
    pub fn ObReferenceObjectByHandle(
        handle: HANDLE,
        desired_access: ACCESS_MASK,
        object_type: PVOID,
        access_mode: CCHAR,
        object: *mut PVOID,
        handle_information: PVOID,
    ) -> NTSTATUS;
    pub fn ObfDereferenceObject(object: PVOID) -> isize;
    pub fn RtlCheckRegistryKey(relative_to: ULONG, path: *const u16) -> NTSTATUS;
    pub fn RtlWriteRegistryValue(
        relative_to: ULONG,
        path: *const u16,
        value_name: *const u16,
        value_type: ULONG,
        value_data: PVOID,
        value_length: ULONG,
    ) -> NTSTATUS;
    pub fn RtlQueryRegistryValuesEx(
        relative_to: ULONG,
        path: *const u16,
        query_table: *mut RtlQueryRegistryTable,
        context: PVOID,
        environment: PVOID,
    ) -> NTSTATUS;
    pub fn DbgPrint(format: *const u8, ...) -> ULONG;
    pub static ExEventObjectType: PVOID;
}

#[link(name = "hal")]
extern "system" {
    pub fn KeQueryPerformanceCounter(performance_frequency: *mut LargeInteger) -> LargeInteger;
}

#[link(name = "wdmsec", kind = "static")]
extern "system" {
    #[link_name = "WdmlibIoCreateDeviceSecure"]
    pub fn IoCreateDeviceSecure(
        driver_object: *mut DriverObject,
        device_extension_size: ULONG,
        device_name: *const UnicodeString,
        device_type: ULONG,
        device_characteristics: ULONG,
        exclusive: BOOLEAN,
        default_sddl_string: *const UnicodeString,
        device_class_guid: *const Guid,
        device_object: *mut *mut DeviceObject,
    ) -> NTSTATUS;
}

#[link(name = "ndis")]
extern "system" {
    pub fn NdisGetVersion() -> ULONG;
    pub fn NdisFRegisterFilterDriver(
        driver_object: *mut DriverObject,
        filter_driver_context: NDIS_HANDLE,
        filter_driver_characteristics: *const NdisFilterDriverCharacteristics,
        ndis_filter_driver_handle: *mut NDIS_HANDLE,
    ) -> NDIS_STATUS;
    pub fn NdisFDeregisterFilterDriver(ndis_filter_driver_handle: NDIS_HANDLE);
    pub fn NdisFSendNetBufferLists(
        ndis_filter_handle: NDIS_HANDLE,
        net_buffer_lists: *mut NetBufferList,
        port_number: ULONG,
        send_flags: ULONG,
    );
    pub fn NdisFSendNetBufferListsComplete(
        ndis_filter_handle: NDIS_HANDLE,
        net_buffer_lists: *mut NetBufferList,
        send_complete_flags: ULONG,
    );
    pub fn NdisFIndicateReceiveNetBufferLists(
        ndis_filter_handle: NDIS_HANDLE,
        net_buffer_lists: *mut NetBufferList,
        port_number: ULONG,
        number_of_nbls: ULONG,
        receive_flags: ULONG,
    );
    pub fn NdisFReturnNetBufferLists(
        ndis_filter_handle: NDIS_HANDLE,
        net_buffer_lists: *mut NetBufferList,
        return_flags: ULONG,
    );
    pub fn NdisFOidRequest(
        ndis_filter_handle: NDIS_HANDLE,
        oid_request: *mut NdisOidRequest,
    ) -> NDIS_STATUS;
    pub fn NdisFOidRequestComplete(
        ndis_filter_handle: NDIS_HANDLE,
        oid_request: *mut NdisOidRequest,
        status: NDIS_STATUS,
    );
    pub fn NdisAllocateCloneOidRequest(
        source_handle: NDIS_HANDLE,
        oid_request: *mut NdisOidRequest,
        pool_tag: ULONG,
        cloned_oid_request: *mut *mut NdisOidRequest,
    ) -> NDIS_STATUS;
    pub fn NdisFreeCloneOidRequest(
        source_handle: NDIS_HANDLE,
        request: *mut NdisOidRequest,
    );
    pub fn NdisFSetAttributes(
        ndis_filter_handle: NDIS_HANDLE,
        filter_module_context: NDIS_HANDLE,
        filter_attributes: PVOID,
    ) -> NDIS_STATUS;
    pub fn NdisAllocateNetBufferListPool(
        ndis_handle: NDIS_HANDLE,
        parameters: *const NetBufferListPoolParameters,
    ) -> NDIS_HANDLE;
    pub fn NdisFreeNetBufferListPool(pool_handle: NDIS_HANDLE);
    pub fn NdisAllocateNetBufferAndNetBufferList(
        pool_handle: NDIS_HANDLE,
        context_size: USHORT,
        context_back_fill: USHORT,
        mdl_chain: *mut Mdl,
        data_offset: ULONG,
        data_length: SIZE_T,
    ) -> *mut NetBufferList;
    pub fn NdisFreeNetBufferList(net_buffer_list: *mut NetBufferList);
}

#[link(name = "fwpkclnt")]
extern "system" {
    pub fn FwpsCalloutUnregisterById0(callout_id: u32) -> NTSTATUS;
    pub fn FwpsInjectionHandleCreate0(
        address_family: u16,
        flags: u32,
        injection_handle: *mut HANDLE,
    ) -> NTSTATUS;
    pub fn FwpsInjectionHandleDestroy0(injection_handle: HANDLE) -> NTSTATUS;
}

#[inline]
pub unsafe fn mm_get_system_address_for_mdl_safe(mdl: *mut Mdl) -> *mut u8 {
    // KernelMode = 0, MmCached = 1, NormalPagePriority | MdlMappingNoExecute
    MmMapLockedPagesSpecifyCache(
        mdl,
        0,
        1,
        ptr::null_mut(),
        0,
        NORMAL_PAGE_PRIORITY | MDL_MAPPING_NO_EXECUTE,
    ) as *mut u8
}

/// NUL-terminated UTF-16 string literal helper for `#![no_std]` kernel code.
#[macro_export]
macro_rules! wch {
    ($s:literal) => {{
        const LEN: usize = $s.len() + 1;
        const BUF: [u16; LEN] = {
            let bytes = $s.as_bytes();
            let mut out = [0u16; LEN];
            let mut i = 0;
            while i < bytes.len() {
                out[i] = bytes[i] as u16;
                i += 1;
            }
            out
        };
        &BUF
    }};
}
