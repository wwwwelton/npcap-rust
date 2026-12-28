//! Minimal Win32 FFI bindings for `Packet.dll` (`kernel32`, `advapi32`, `iphlpapi`).
//! Avoids heavy external crate graphs and works identically on both MSVC and MinGW-w64.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use core::ffi::c_void;

pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type DWORD = u32;
pub type ULONG = u32;
pub type UINT = u32;
pub type WORD = u16;
pub type BYTE = u8;
pub type LPSTR = *mut u8;
pub type LPCSTR = *const u8;
pub type LPCWSTR = *const u16;
pub type PVOID = *mut c_void;
pub type LPVOID = *mut c_void;
pub type SC_HANDLE = *mut c_void;

pub const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
pub const FALSE: BOOL = 0;
pub const TRUE: BOOL = 1;

pub const GENERIC_READ: DWORD = 0x8000_0000;
pub const GENERIC_WRITE: DWORD = 0x4000_0000;
pub const FILE_SHARE_READ: DWORD = 0x0000_0001;
pub const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
pub const OPEN_EXISTING: DWORD = 3;
pub const FILE_ATTRIBUTE_NORMAL: DWORD = 0x0000_0080;

pub const WAIT_OBJECT_0: DWORD = 0;
pub const INFINITE: DWORD = 0xFFFF_FFFF;

pub const ERROR_SUCCESS: DWORD = 0;
pub const ERROR_INVALID_PARAMETER: DWORD = 87;
pub const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
pub const ERROR_BUFFER_OVERFLOW: DWORD = 111;
pub const ERROR_NOT_SUPPORTED: DWORD = 50;
pub const ERROR_CALL_NOT_IMPLEMENTED: DWORD = 120;
pub const ERROR_ACCESS_DENIED: DWORD = 5;

pub const SC_MANAGER_CONNECT: DWORD = 0x0001;
pub const SERVICE_STOP: DWORD = 0x0020;
pub const SERVICE_CONTROL_STOP: DWORD = 0x0000_0001;

pub const AF_UNSPEC: ULONG = 0;
pub const GAA_FLAG_SKIP_ANYCAST: ULONG = 0x0002;
pub const GAA_FLAG_SKIP_MULTICAST: ULONG = 0x0004;
pub const GAA_FLAG_SKIP_DNS_SERVER: ULONG = 0x0008;

#[repr(C)]
pub struct SERVICE_STATUS {
    pub dwServiceType: DWORD,
    pub dwCurrentState: DWORD,
    pub dwControlsAccepted: DWORD,
    pub dwWin32ExitCode: DWORD,
    pub dwServiceSpecificExitCode: DWORD,
    pub dwCheckPoint: DWORD,
    pub dwWaitHint: DWORD,
}

#[repr(C)]
pub struct SOCKET_ADDRESS {
    pub lpSockaddr: *mut u8,
    pub iSockaddrLength: i32,
}

#[repr(C)]
pub struct IP_ADAPTER_UNICAST_ADDRESS_LH {
    pub Length: ULONG,
    pub Flags: DWORD,
    pub Next: *mut IP_ADAPTER_UNICAST_ADDRESS_LH,
    pub Address: SOCKET_ADDRESS,
    pub PrefixOrigin: i32,
    pub SuffixOrigin: i32,
    pub DadState: i32,
    pub ValidLifetime: ULONG,
    pub PreferredLifetime: ULONG,
    pub LeaseLifetime: ULONG,
    pub OnLinkPrefixLength: BYTE,
}

#[repr(C)]
pub struct IP_ADAPTER_ADDRESSES_LH {
    pub Length: ULONG,
    pub IfIndex: DWORD,
    pub Next: *mut IP_ADAPTER_ADDRESSES_LH,
    pub AdapterName: LPSTR,
    pub FirstUnicastAddress: *mut IP_ADAPTER_UNICAST_ADDRESS_LH,
    pub FirstAnycastAddress: PVOID,
    pub FirstMulticastAddress: PVOID,
    pub FirstDnsServerAddress: PVOID,
    pub DnsSuffix: *mut u16,
    pub Description: *mut u16,
    pub FriendlyName: *mut u16,
    pub PhysicalAddress: [BYTE; 8],
    pub PhysicalAddressLength: DWORD,
    pub Flags: DWORD,
    pub Mtu: DWORD,
    pub IfType: DWORD,
    pub OperStatus: i32,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateFileW(
        lpFileName: LPCWSTR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: PVOID,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn ReadFile(
        hFile: HANDLE,
        lpBuffer: LPVOID,
        nNumberOfBytesToRead: DWORD,
        lpNumberOfBytesRead: *mut DWORD,
        lpOverlapped: PVOID,
    ) -> BOOL;
    pub fn WriteFile(
        hFile: HANDLE,
        lpBuffer: *const c_void,
        nNumberOfBytesToWrite: DWORD,
        lpNumberOfBytesWritten: *mut DWORD,
        lpOverlapped: PVOID,
    ) -> BOOL;
    pub fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: DWORD,
        lpInBuffer: PVOID,
        nInBufferSize: DWORD,
        lpOutBuffer: LPVOID,
        nOutBufferSize: DWORD,
        lpBytesReturned: *mut DWORD,
        lpOverlapped: PVOID,
    ) -> BOOL;
    pub fn CreateEventW(
        lpEventAttributes: PVOID,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: LPCWSTR,
    ) -> HANDLE;
    pub fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) -> DWORD;
    pub fn SetLastError(dwErrCode: DWORD);
    pub fn GetLastError() -> DWORD;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenSCManagerA(
        lpMachineName: LPCSTR,
        lpDatabaseName: LPCSTR,
        dwDesiredAccess: DWORD,
    ) -> SC_HANDLE;
    pub fn OpenServiceA(
        hSCManager: SC_HANDLE,
        lpServiceName: LPCSTR,
        dwDesiredAccess: DWORD,
    ) -> SC_HANDLE;
    pub fn ControlService(
        hService: SC_HANDLE,
        dwControl: DWORD,
        lpServiceStatus: *mut SERVICE_STATUS,
    ) -> BOOL;
    pub fn CloseServiceHandle(hSCObject: SC_HANDLE) -> BOOL;
}

#[link(name = "iphlpapi")]
extern "system" {
    pub fn GetAdaptersAddresses(
        Family: ULONG,
        Flags: ULONG,
        Reserved: PVOID,
        AdapterAddresses: *mut IP_ADAPTER_ADDRESSES_LH,
        SizePointer: *mut ULONG,
    ) -> ULONG;
}

/// Convert UTF-8 `&str` to NUL-terminated UTF-16 `Vec<u16>`.
pub fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Read a NUL-terminated UTF-16 string pointer into UTF-8 `String`.
pub unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(core::slice::from_raw_parts(ptr, len))
    }
}
