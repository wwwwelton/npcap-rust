//! WFP loopback callout registration & teardown (`packetWin7/npf/npf/Loopback.c`).
//!
//! Uses compiler-verified WDK 10.0.26100.0 x64 layouts to register:
//! - `NPF_FWPM_PROVIDER_GUID`
//! - `NPF_SUBLAYER_GUID`
//! - `NPF_INBOUND_IPPACKET_CALLOUT_V4` on `FWPM_LAYER_INBOUND_IPPACKET_V4`
//! - `NPF_INBOUND_IPPACKET_CALLOUT_V6` on `FWPM_LAYER_INBOUND_IPPACKET_V6`
//!
//! Classify callbacks inspect inbound loopback packets cleanly and always
//! return `FWP_ACTION_CONTINUE` (non-terminating inspection callout).

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

use npcap_common::names::{
    NPF_FWPM_PROVIDER_GUID, NPF_INBOUND_IPPACKET_CALLOUT_V4, NPF_INBOUND_IPPACKET_CALLOUT_V6,
    NPF_SUBLAYER_GUID,
};

use crate::wch;
use crate::wdk::{DeviceObject, Guid, NetBufferList, HANDLE, NTSTATUS, PVOID, STATUS_SUCCESS};

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;
pub const FWPS_INJECTION_TYPE_NETWORK: u32 = 0x0000_0001;
pub const RPC_C_AUTHN_WINNT: u32 = 10;
pub const FWP_EMPTY: u32 = 0;
pub const FWP_ACTION_CALLOUT_INSPECTION: u32 = 0x6004;
pub const FWP_ACTION_CONTINUE: u32 = 0x2006;

const FWPM_LAYER_INBOUND_IPPACKET_V4: Guid = Guid::from_tuple((
    0xc86f_d1bf,
    0x21cd,
    0x497e,
    [0xa0, 0xbb, 0x17, 0x42, 0x5c, 0x88, 0x5c, 0x58],
));
const FWPM_LAYER_INBOUND_IPPACKET_V6: Guid = Guid::from_tuple((
    0xf520_32cb,
    0x991c,
    0x46e7,
    [0x97, 0x1d, 0x26, 0x01, 0x45, 0x9a, 0x91, 0xca],
));

type ClassifyFn2 = Option<
    unsafe extern "system" fn(
        in_fixed_values: PVOID,
        in_meta_values: PVOID,
        layer_data: *mut c_void,
        classify_context: PVOID,
        filter: PVOID,
        flow_context: u64,
        classify_out: *mut FwpsClassifyOut0,
    ),
>;

type NotifyFn2 =
    Option<unsafe extern "system" fn(notify_type: u32, filter_key: *const Guid, filter: PVOID) -> NTSTATUS>;

#[repr(C)]
struct FwpsCallout2 {
    callout_key: Guid,
    flags: u32,
    classify_fn: ClassifyFn2,
    notify_fn: NotifyFn2,
    flow_delete_fn: PVOID,
}
const _: () = assert!(size_of::<FwpsCallout2>() == 48);

#[repr(C)]
struct FwpsClassifyOut0 {
    action_type: u32,
    _reserved: [u8; 20],
    rights: u32,
    flags: u32,
    _pad: [u8; 8],
}
const _: () = assert!(size_of::<FwpsClassifyOut0>() == 40);

#[repr(C)]
struct FwpmDisplayData0 {
    name: *mut u16,
    description: *mut u16,
}
const _: () = assert!(size_of::<FwpmDisplayData0>() == 16);

#[repr(C)]
struct FwpmProvider0 {
    provider_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    _tail: [u8; 28],
}
const _: () = assert!(size_of::<FwpmProvider0>() == 64);

#[repr(C)]
struct FwpmSubLayer0 {
    sub_layer_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    _pad0: u32,
    provider_key: *mut Guid,
    _provider_data: [u8; 16],
    weight: u16,
    _pad1: [u8; 6],
}
const _: () = assert!(size_of::<FwpmSubLayer0>() == 72);

#[repr(C)]
struct FwpmCallout0 {
    callout_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    _pad0: u32,
    provider_key: *mut Guid,
    _provider_data: [u8; 16],
    applicable_layer: Guid,
    callout_id: u32,
    _pad1: u32,
}
const _: () = assert!(size_of::<FwpmCallout0>() == 88);

#[repr(C)]
struct FwpValue0 {
    value_type: u32,
    _pad: u32,
    uint8_val: u64,
}
const _: () = assert!(size_of::<FwpValue0>() == 16);

#[repr(C)]
struct FwpmAction0 {
    action_type: u32,
    callout_key: Guid,
}
const _: () = assert!(size_of::<FwpmAction0>() == 20);

#[repr(C)]
struct FwpmFilter0 {
    filter_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    _pad0: u32,
    provider_key: *mut Guid,
    _provider_data: [u8; 16],
    layer_key: Guid,
    sub_layer_key: Guid,
    weight: FwpValue0,
    num_filter_conditions: u32,
    _pad1: u32,
    filter_condition: PVOID,
    action: FwpmAction0,
    _pad2: u32,
    raw_context: u64,
    _tail: [u8; 40],
}
const _: () = assert!(size_of::<FwpmFilter0>() == 200);

#[link(name = "fwpkclnt")]
extern "system" {
    fn FwpsCalloutRegister2(
        device_object: PVOID,
        callout: *const FwpsCallout2,
        callout_id: *mut u32,
    ) -> NTSTATUS;
    fn FwpsCalloutUnregisterById0(callout_id: u32) -> NTSTATUS;
    fn FwpsInjectionHandleCreate0(
        address_family: u16,
        flags: u32,
        injection_handle: *mut HANDLE,
    ) -> NTSTATUS;
    fn FwpsInjectionHandleDestroy0(injection_handle: HANDLE) -> NTSTATUS;
    fn FwpmEngineOpen0(
        server_name: *const u16,
        authn_service: u32,
        auth_identity: PVOID,
        session: PVOID,
        engine_handle: *mut HANDLE,
    ) -> NTSTATUS;
    fn FwpmEngineClose0(engine_handle: HANDLE) -> NTSTATUS;
    fn FwpmProviderAdd0(
        engine_handle: HANDLE,
        provider: *const FwpmProvider0,
        sd: PVOID,
    ) -> NTSTATUS;
    fn FwpmProviderDeleteByKey0(engine_handle: HANDLE, key: *const Guid) -> NTSTATUS;
    fn FwpmSubLayerAdd0(
        engine_handle: HANDLE,
        sub_layer: *const FwpmSubLayer0,
        sd: PVOID,
    ) -> NTSTATUS;
    fn FwpmSubLayerDeleteByKey0(engine_handle: HANDLE, key: *const Guid) -> NTSTATUS;
    fn FwpmCalloutAdd0(
        engine_handle: HANDLE,
        callout: *const FwpmCallout0,
        sd: PVOID,
        id: *mut u32,
    ) -> NTSTATUS;
    fn FwpmCalloutDeleteById0(engine_handle: HANDLE, id: u32) -> NTSTATUS;
    fn FwpmFilterAdd0(
        engine_handle: HANDLE,
        filter: *const FwpmFilter0,
        sd: PVOID,
        id: *mut u64,
    ) -> NTSTATUS;
    fn FwpmFilterDeleteById0(engine_handle: HANDLE, id: u64) -> NTSTATUS;
}

unsafe extern "system" fn loopback_notify_fn(
    _notify_type: u32,
    _filter_key: *const Guid,
    _filter: PVOID,
) -> NTSTATUS {
    STATUS_SUCCESS
}

unsafe extern "system" fn loopback_classify_v4(
    _in_fixed_values: PVOID,
    _in_meta_values: PVOID,
    layer_data: *mut c_void,
    _classify_context: PVOID,
    _filter: PVOID,
    _flow_context: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    if !layer_data.is_null() {
        unsafe { crate::on_loopback_nbl(true, layer_data.cast::<NetBufferList>()) };
    }
    if !classify_out.is_null() {
        unsafe { (*classify_out).action_type = FWP_ACTION_CONTINUE };
    }
}

unsafe extern "system" fn loopback_classify_v6(
    _in_fixed_values: PVOID,
    _in_meta_values: PVOID,
    layer_data: *mut c_void,
    _classify_context: PVOID,
    _filter: PVOID,
    _flow_context: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    if !layer_data.is_null() {
        unsafe { crate::on_loopback_nbl(false, layer_data.cast::<NetBufferList>()) };
    }
    if !classify_out.is_null() {
        unsafe { (*classify_out).action_type = FWP_ACTION_CONTINUE };
    }
}

pub struct WfpLoopbackState {
    pub initialized: bool,
    pub engine_handle: HANDLE,
    pub inject_v4: HANDLE,
    pub inject_v6: HANDLE,
    pub callout_reg_v4: u32,
    pub callout_reg_v6: u32,
    pub callout_mgmt_v4: u32,
    pub callout_mgmt_v6: u32,
    pub filter_id_v4: u64,
    pub filter_id_v6: u64,
}

impl WfpLoopbackState {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            engine_handle: ptr::null_mut(),
            inject_v4: ptr::null_mut(),
            inject_v6: ptr::null_mut(),
            callout_reg_v4: 0,
            callout_reg_v6: 0,
            callout_mgmt_v4: 0,
            callout_mgmt_v6: 0,
            filter_id_v4: 0,
            filter_id_v6: 0,
        }
    }

    /// Initialize WFP injection handles, provider, sublayer, and IPv4/IPv6 loopback callouts.
    pub unsafe fn init(&mut self, device_object: *mut DeviceObject) -> NTSTATUS {
        if self.initialized {
            return STATUS_SUCCESS;
        }
        let st4 = unsafe {
            FwpsInjectionHandleCreate0(AF_INET, FWPS_INJECTION_TYPE_NETWORK, &mut self.inject_v4)
        };
        if st4 < 0 {
            return st4;
        }
        let st6 = unsafe {
            FwpsInjectionHandleCreate0(AF_INET6, FWPS_INJECTION_TYPE_NETWORK, &mut self.inject_v6)
        };
        if st6 < 0 {
            unsafe { self.teardown() };
            return st6;
        }

        // Open WFP engine session
        let eng_st = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut self.engine_handle,
            )
        };
        if eng_st < 0 || self.engine_handle.is_null() {
            unsafe { self.teardown() };
            return eng_st;
        }

        let mut prov_key = Guid::from_tuple(NPF_FWPM_PROVIDER_GUID);
        let sub_key = Guid::from_tuple(NPF_SUBLAYER_GUID);
        let key_v4 = Guid::from_tuple(NPF_INBOUND_IPPACKET_CALLOUT_V4);
        let key_v6 = Guid::from_tuple(NPF_INBOUND_IPPACKET_CALLOUT_V6);

        let prov_name = wch!("Npcap-Rust Provider");
        let prov_desc = wch!("Npcap-Rust WFP Loopback Capture Provider");
        let provider = FwpmProvider0 {
            provider_key: prov_key,
            display_data: FwpmDisplayData0 {
                name: prov_name.as_ptr() as *mut u16,
                description: prov_desc.as_ptr() as *mut u16,
            },
            flags: 0,
            _tail: [0u8; 28],
        };
        let _ = unsafe { FwpmProviderAdd0(self.engine_handle, &provider, ptr::null_mut()) };

        let sub_name = wch!("Npcap-Rust Sublayer");
        let sub_desc = wch!("Npcap-Rust WFP Loopback Sublayer");
        let sublayer = FwpmSubLayer0 {
            sub_layer_key: sub_key,
            display_data: FwpmDisplayData0 {
                name: sub_name.as_ptr() as *mut u16,
                description: sub_desc.as_ptr() as *mut u16,
            },
            flags: 0,
            _pad0: 0,
            provider_key: &mut prov_key,
            _provider_data: [0u8; 16],
            weight: 0,
            _pad1: [0u8; 6],
        };
        let _ = unsafe { FwpmSubLayerAdd0(self.engine_handle, &sublayer, ptr::null_mut()) };

        // Register kernel callouts
        let co_v4 = FwpsCallout2 {
            callout_key: key_v4,
            flags: 0,
            classify_fn: Some(loopback_classify_v4),
            notify_fn: Some(loopback_notify_fn),
            flow_delete_fn: ptr::null_mut(),
        };
        let _ = unsafe {
            FwpsCalloutRegister2(device_object.cast(), &co_v4, &mut self.callout_reg_v4)
        };

        let co_v6 = FwpsCallout2 {
            callout_key: key_v6,
            flags: 0,
            classify_fn: Some(loopback_classify_v6),
            notify_fn: Some(loopback_notify_fn),
            flow_delete_fn: ptr::null_mut(),
        };
        let _ = unsafe {
            FwpsCalloutRegister2(device_object.cast(), &co_v6, &mut self.callout_reg_v6)
        };

        // Add management callout objects & inspection filters
        let c4_name = wch!("Npcap-Rust Loopback IPv4 Callout");
        let mco_v4 = FwpmCallout0 {
            callout_key: key_v4,
            display_data: FwpmDisplayData0 {
                name: c4_name.as_ptr() as *mut u16,
                description: c4_name.as_ptr() as *mut u16,
            },
            flags: 0,
            _pad0: 0,
            provider_key: &mut prov_key,
            _provider_data: [0u8; 16],
            applicable_layer: FWPM_LAYER_INBOUND_IPPACKET_V4,
            callout_id: 0,
            _pad1: 0,
        };
        let _ = unsafe {
            FwpmCalloutAdd0(
                self.engine_handle,
                &mco_v4,
                ptr::null_mut(),
                &mut self.callout_mgmt_v4,
            )
        };

        let c6_name = wch!("Npcap-Rust Loopback IPv6 Callout");
        let mco_v6 = FwpmCallout0 {
            callout_key: key_v6,
            display_data: FwpmDisplayData0 {
                name: c6_name.as_ptr() as *mut u16,
                description: c6_name.as_ptr() as *mut u16,
            },
            flags: 0,
            _pad0: 0,
            provider_key: &mut prov_key,
            _provider_data: [0u8; 16],
            applicable_layer: FWPM_LAYER_INBOUND_IPPACKET_V6,
            callout_id: 0,
            _pad1: 0,
        };
        let _ = unsafe {
            FwpmCalloutAdd0(
                self.engine_handle,
                &mco_v6,
                ptr::null_mut(),
                &mut self.callout_mgmt_v6,
            )
        };

        let f4_name = wch!("Npcap-Rust Loopback IPv4 Filter");
        let filter_v4 = FwpmFilter0 {
            filter_key: Guid::from_tuple((0, 0, 0, [0; 8])),
            display_data: FwpmDisplayData0 {
                name: f4_name.as_ptr() as *mut u16,
                description: f4_name.as_ptr() as *mut u16,
            },
            flags: 0,
            _pad0: 0,
            provider_key: &mut prov_key,
            _provider_data: [0u8; 16],
            layer_key: FWPM_LAYER_INBOUND_IPPACKET_V4,
            sub_layer_key: sub_key,
            weight: FwpValue0 {
                value_type: FWP_EMPTY,
                _pad: 0,
                uint8_val: 0,
            },
            num_filter_conditions: 0,
            _pad1: 0,
            filter_condition: ptr::null_mut(),
            action: FwpmAction0 {
                action_type: FWP_ACTION_CALLOUT_INSPECTION,
                callout_key: key_v4,
            },
            _pad2: 0,
            raw_context: 0,
            _tail: [0u8; 40],
        };
        let _ = unsafe {
            FwpmFilterAdd0(
                self.engine_handle,
                &filter_v4,
                ptr::null_mut(),
                &mut self.filter_id_v4,
            )
        };

        let f6_name = wch!("Npcap-Rust Loopback IPv6 Filter");
        let filter_v6 = FwpmFilter0 {
            filter_key: Guid::from_tuple((0, 0, 0, [0; 8])),
            display_data: FwpmDisplayData0 {
                name: f6_name.as_ptr() as *mut u16,
                description: f6_name.as_ptr() as *mut u16,
            },
            flags: 0,
            _pad0: 0,
            provider_key: &mut prov_key,
            _provider_data: [0u8; 16],
            layer_key: FWPM_LAYER_INBOUND_IPPACKET_V6,
            sub_layer_key: sub_key,
            weight: FwpValue0 {
                value_type: FWP_EMPTY,
                _pad: 0,
                uint8_val: 0,
            },
            num_filter_conditions: 0,
            _pad1: 0,
            filter_condition: ptr::null_mut(),
            action: FwpmAction0 {
                action_type: FWP_ACTION_CALLOUT_INSPECTION,
                callout_key: key_v6,
            },
            _pad2: 0,
            raw_context: 0,
            _tail: [0u8; 40],
        };
        let _ = unsafe {
            FwpmFilterAdd0(
                self.engine_handle,
                &filter_v6,
                ptr::null_mut(),
                &mut self.filter_id_v6,
            )
        };

        self.initialized = true;
        STATUS_SUCCESS
    }

    /// Cleanly delete filters, callouts, sublayer, provider, engine handle, and injection handles.
    pub unsafe fn teardown(&mut self) {
        if !self.engine_handle.is_null() {
            if self.filter_id_v4 != 0 {
                unsafe { FwpmFilterDeleteById0(self.engine_handle, self.filter_id_v4) };
                self.filter_id_v4 = 0;
            }
            if self.filter_id_v6 != 0 {
                unsafe { FwpmFilterDeleteById0(self.engine_handle, self.filter_id_v6) };
                self.filter_id_v6 = 0;
            }
            if self.callout_mgmt_v4 != 0 {
                unsafe { FwpmCalloutDeleteById0(self.engine_handle, self.callout_mgmt_v4) };
                self.callout_mgmt_v4 = 0;
            }
            if self.callout_mgmt_v6 != 0 {
                unsafe { FwpmCalloutDeleteById0(self.engine_handle, self.callout_mgmt_v6) };
                self.callout_mgmt_v6 = 0;
            }
            let sub_key = Guid::from_tuple(NPF_SUBLAYER_GUID);
            let prov_key = Guid::from_tuple(NPF_FWPM_PROVIDER_GUID);
            unsafe {
                FwpmSubLayerDeleteByKey0(self.engine_handle, &sub_key);
                FwpmProviderDeleteByKey0(self.engine_handle, &prov_key);
                FwpmEngineClose0(self.engine_handle);
            }
            self.engine_handle = ptr::null_mut();
        }
        if self.callout_reg_v4 != 0 {
            unsafe { FwpsCalloutUnregisterById0(self.callout_reg_v4) };
            self.callout_reg_v4 = 0;
        }
        if self.callout_reg_v6 != 0 {
            unsafe { FwpsCalloutUnregisterById0(self.callout_reg_v6) };
            self.callout_reg_v6 = 0;
        }
        if !self.inject_v4.is_null() {
            unsafe { FwpsInjectionHandleDestroy0(self.inject_v4) };
            self.inject_v4 = ptr::null_mut();
        }
        if !self.inject_v6.is_null() {
            unsafe { FwpsInjectionHandleDestroy0(self.inject_v6) };
            self.inject_v6 = ptr::null_mut();
        }
        self.initialized = false;
    }
}
