//! Driver/device/service/registry names from `Common/WpcapNames.h`.

pub const NPF_DRIVER_NAME: &str = "NPCAP";
pub const NPF_DRIVER_NAME_SMALL: &str = "npcap";
pub const NPF_DRIVER_NAME_SMALL_WIFI: &str = "npcap_wifi";
pub const NPF_DRIVER_NAME_NORMAL: &str = "Npcap";
pub const NPF_SOFT_REGISTRY_NAME: &str = "NPCAP";
pub const NPF_ORGAN_NAME: &str = "nmap";

pub const NDISLWF_SERVICE_PNP_DEVICE_ID: &str = "nmap_npcap";
pub const NDISLWF_SERVICE_PNP_DEVICE_ID_WIFI: &str = "nmap_npcap_WIFI";
pub const NDISLWF_SERVICE_INF_FILE: &str = "NPCAP";
pub const WFP_CALLOUT_INF_FILE: &str = "NPCAP_wfp";

pub const NPF_DEVICE_NAMES_PREFIX: &str = "NPCAP\\";
pub const NPF_DEVICE_NAMES_TAG_WIFI: &str = "WIFI_";
pub const NPF_DEVICE_NAMES_PREFIX_WIFI: &str = "NPCAP\\WIFI_";

pub const FAKE_LOOPBACK_ADAPTER_NAME: &str = "\\Device\\NPCAP\\Loopback";
pub const FAKE_LOOPBACK_ADAPTER_DESCRIPTION: &str = "Adapter for loopback traffic capture";

pub const NPF_SERVICE_DESC: &str = "Npcap Packet Driver (NPCAP)";
pub const NPF_SERVICE_DESC_WIFI: &str = "Npcap Packet Driver (NPCAP) (WiFi version)";

pub const NPF_DRIVER_COMPLETE_DEVICE_PREFIX: &str = "\\Device\\NPCAP\\";
pub const NPF_DRIVER_COMPLETE_PATH: &str = "system32\\drivers\\NPCAP.sys";
pub const NPF_DOS_DEVICE_PATH: &str = "\\\\.\\NPCAP";
pub const NPF_DEVICE_SYMLINK: &str = "\\DosDevices\\NPCAP";
pub const NPF_KERNEL_DEVICE_PATH: &str = "\\Device\\NPCAP";

pub const FILTER_UNIQUE_NAME: &str = "{7daf2ac8-e9f6-4765-a842-f1f5d2501341}";
pub const FILTER_UNIQUE_NAME_WIFI: &str = "{7daf2ac8-e9f6-4765-a842-f1f5d2501351}";

/// Default SDDL granting full access only to SYSTEM and Administrators.
pub const SDDL_ALLOW_ALL_SYSTEM_ADMIN: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// Npcap device class GUID `{26e0d1e0-8189-12e0-9914-080022301904}`.
pub const GUID_CLASS_NPF: [u8; 16] = [
    0xe0, 0xd1, 0xe0, 0x26, // 0x26e0d1e0
    0x89, 0x81, // 0x8189
    0xe0, 0x12, // 0x12e0
    0x99, 0x14, 0x08, 0x00, 0x22, 0x30, 0x19, 0x04,
];

/// WFP Provider GUID `af617412-ce10-4058-8996-abc79fd805ff`.
pub const NPF_FWPM_PROVIDER_GUID: (u32, u16, u16, [u8; 8]) = (
    0xaf61_7412,
    0xce10,
    0x4058,
    [0x89, 0x96, 0xab, 0xc7, 0x9f, 0xd8, 0x05, 0xff],
);

/// WFP Inbound IPv4 callout GUID `ed7e5eb2-6b09-4783-961c-5495eaad361f`.
pub const NPF_INBOUND_IPPACKET_CALLOUT_V4: (u32, u16, u16, [u8; 8]) = (
    0xed7e_5eb2,
    0x6b09,
    0x4783,
    [0x96, 0x1c, 0x54, 0x95, 0xea, 0xad, 0x36, 0x1f],
);

/// WFP Inbound IPv6 callout GUID `21022f40-9578-4c39-98a5-c97b8d834e28`.
pub const NPF_INBOUND_IPPACKET_CALLOUT_V6: (u32, u16, u16, [u8; 8]) = (
    0x2102_2f40,
    0x9578,
    0x4c39,
    [0x98, 0xa5, 0xc9, 0x7b, 0x8d, 0x83, 0x4e, 0x28],
);

/// WFP Sublayer GUID `2f32c254-a054-469b-b99b-3e8810275a72`.
pub const NPF_SUBLAYER_GUID: (u32, u16, u16, [u8; 8]) = (
    0x2f32_c254,
    0xa054,
    0x469b,
    [0xb9, 0x9b, 0x3e, 0x88, 0x10, 0x27, 0x5a, 0x72],
);

pub const NPF_SERVICES_REG_KEY: &str = "SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters";
pub const WINPCAP_GLOBAL_KEY: &str = "SOFTWARE\\CaceTech\\WinPcapOem";
pub const WINPCAP_INSTANCE_KEY: &str = "SOFTWARE\\CaceTech\\WinPcapOem\\NPCAP";
