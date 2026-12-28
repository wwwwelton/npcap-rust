//! `WlanHelper.exe` ported from `packetWin7/WlanHelper/WlanHelper/WlanHelper.cpp`.
//!
//! Uses Windows Native WiFi API (`wlanapi.dll`) to enumerate wireless
//! interfaces, query/set operation mode (`managed`/`monitor`/`master`/WFD),
//! channel, and frequency.

use npcap_common::radiotap::wifi_channel_to_freq_mhz;

const DOT11_OPERATION_MODE_EXTENSIBLE_STATION: u32 = 0x0000_0004;
const DOT11_OPERATION_MODE_NETWORK_MONITOR: u32 = 0x8000_0000;
const DOT11_OPERATION_MODE_EXTENSIBLE_AP: u32 = 0x0000_0008;
const DOT11_OPERATION_MODE_WFD_DEVICE: u32 = 0x0000_0010;
const DOT11_OPERATION_MODE_WFD_GROUP_OWNER: u32 = 0x0000_0020;
const DOT11_OPERATION_MODE_WFD_CLIENT: u32 = 0x0000_0040;

fn parse_operation_mode(name: &str) -> Option<u32> {
    match name.to_ascii_lowercase().as_str() {
        "managed" => Some(DOT11_OPERATION_MODE_EXTENSIBLE_STATION),
        "monitor" => Some(DOT11_OPERATION_MODE_NETWORK_MONITOR),
        "master" => Some(DOT11_OPERATION_MODE_EXTENSIBLE_AP),
        "wfd_device" => Some(DOT11_OPERATION_MODE_WFD_DEVICE),
        "wfd_owner" => Some(DOT11_OPERATION_MODE_WFD_GROUP_OWNER),
        "wfd_client" => Some(DOT11_OPERATION_MODE_WFD_CLIENT),
        _ => None,
    }
}

fn operation_mode_str(mode: u32) -> &'static str {
    match mode {
        DOT11_OPERATION_MODE_EXTENSIBLE_STATION => "managed",
        DOT11_OPERATION_MODE_NETWORK_MONITOR => "monitor",
        DOT11_OPERATION_MODE_EXTENSIBLE_AP => "master",
        DOT11_OPERATION_MODE_WFD_DEVICE => "wfd_device",
        DOT11_OPERATION_MODE_WFD_GROUP_OWNER => "wfd_owner",
        DOT11_OPERATION_MODE_WFD_CLIENT => "wfd_client",
        _ => "unknown",
    }
}

fn print_usage() {
    println!("WlanHelper (npcap-rust) - Manage Wi-Fi adapter monitor mode & channel");
    println!("Usage: WlanHelper <interface-name-or-guid> <command> [value]");
    println!("       WlanHelper list");
    println!("Commands:");
    println!("  list          List wireless interfaces");
    println!("  mode [managed|monitor|master|wfd_device|wfd_owner|wfd_client]");
    println!("  modes");
    println!("  channel [1-14|36-196]");
    println!("  freq [VALUE]");
    println!("  -h            Print this help");
}

#[cfg(windows)]
mod wlan {
    use core::ffi::c_void;
    use core::ptr;

    const WLAN_INTF_OPCODE_CURRENT_OPERATION_MODE: u32 = 12;
    const WLAN_INTF_OPCODE_CHANNEL_NUMBER: u32 = 8;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    impl Guid {
        pub fn to_string(&self) -> String {
            format!(
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                self.data1,
                self.data2,
                self.data3,
                self.data4[0],
                self.data4[1],
                self.data4[2],
                self.data4[3],
                self.data4[4],
                self.data4[5],
                self.data4[6],
                self.data4[7]
            )
        }
    }

    #[repr(C)]
    struct WlanInterfaceInfo {
        interface_guid: Guid,
        description: [u16; 256],
        state: u32,
    }

    #[repr(C)]
    struct WlanInterfaceInfoList {
        number_of_items: u32,
        index: u32,
        interface_info: [WlanInterfaceInfo; 1],
    }

    #[link(name = "wlanapi")]
    extern "system" {
        fn WlanOpenHandle(
            client_version: u32,
            reserved: *mut c_void,
            negotiated_version: *mut u32,
            client_handle: *mut *mut c_void,
        ) -> u32;
        fn WlanCloseHandle(client_handle: *mut c_void, reserved: *mut c_void) -> u32;
        fn WlanEnumInterfaces(
            client_handle: *mut c_void,
            reserved: *mut c_void,
            interface_list: *mut *mut WlanInterfaceInfoList,
        ) -> u32;
        fn WlanQueryInterface(
            client_handle: *mut c_void,
            interface_guid: *const Guid,
            op_code: u32,
            reserved: *mut c_void,
            data_size: *mut u32,
            data: *mut *mut c_void,
            value_type: *mut u32,
        ) -> u32;
        fn WlanSetInterface(
            client_handle: *mut c_void,
            interface_guid: *const Guid,
            op_code: u32,
            data_size: u32,
            data: *const c_void,
            reserved: *mut c_void,
        ) -> u32;
        fn WlanFreeMemory(mem: *mut c_void);
    }

    pub struct WlanSession(*mut c_void);

    impl WlanSession {
        pub fn open() -> Result<Self, u32> {
            let mut neg: u32 = 0;
            let mut h: *mut c_void = ptr::null_mut();
            let rc = unsafe { WlanOpenHandle(2, ptr::null_mut(), &mut neg, &mut h) };
            if rc != 0 {
                Err(rc)
            } else {
                Ok(Self(h))
            }
        }

        pub fn list_interfaces(&self) -> Result<Vec<(Guid, String)>, u32> {
            let mut list: *mut WlanInterfaceInfoList = ptr::null_mut();
            let rc = unsafe { WlanEnumInterfaces(self.0, ptr::null_mut(), &mut list) };
            if rc != 0 {
                return Err(rc);
            }
            let mut out = Vec::new();
            unsafe {
                let count = (*list).number_of_items as usize;
                let base = (*list).interface_info.as_ptr();
                for i in 0..count {
                    let info = &*base.add(i);
                    let end = info.description.iter().position(|&c| c == 0).unwrap_or(256);
                    let desc = String::from_utf16_lossy(&info.description[..end]);
                    out.push((info.interface_guid, desc));
                }
                WlanFreeMemory(list.cast());
            }
            Ok(out)
        }

        pub fn query_u32(&self, guid: &Guid, opcode: u32) -> Result<u32, u32> {
            let mut sz: u32 = 0;
            let mut data: *mut c_void = ptr::null_mut();
            let mut vtype: u32 = 0;
            let rc = unsafe {
                WlanQueryInterface(self.0, guid, opcode, ptr::null_mut(), &mut sz, &mut data, &mut vtype)
            };
            if rc != 0 {
                return Err(rc);
            }
            let val = if !data.is_null() && sz >= 4 {
                unsafe { *(data as *const u32) }
            } else {
                0
            };
            unsafe { WlanFreeMemory(data) };
            Ok(val)
        }

        pub fn set_u32(&self, guid: &Guid, opcode: u32, value: u32) -> Result<(), u32> {
            let rc = unsafe {
                WlanSetInterface(
                    self.0,
                    guid,
                    opcode,
                    4,
                    (&value as *const u32).cast(),
                    ptr::null_mut(),
                )
            };
            if rc == 0 { Ok(()) } else { Err(rc) }
        }

        pub fn query_mode(&self, guid: &Guid) -> Result<u32, u32> {
            self.query_u32(guid, WLAN_INTF_OPCODE_CURRENT_OPERATION_MODE)
        }

        pub fn set_mode(&self, guid: &Guid, mode: u32) -> Result<(), u32> {
            self.set_u32(guid, WLAN_INTF_OPCODE_CURRENT_OPERATION_MODE, mode)
        }

        pub fn query_channel(&self, guid: &Guid) -> Result<u32, u32> {
            self.query_u32(guid, WLAN_INTF_OPCODE_CHANNEL_NUMBER)
        }

        pub fn set_channel(&self, guid: &Guid, channel: u32) -> Result<(), u32> {
            self.set_u32(guid, WLAN_INTF_OPCODE_CHANNEL_NUMBER, channel)
        }
    }

    impl Drop for WlanSession {
        fn drop(&mut self) {
            unsafe { WlanCloseHandle(self.0, ptr::null_mut()) };
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return;
    }

    #[cfg(windows)]
    {
        let session = match wlan::WlanSession::open() {
            Ok(s) => s,
            Err(code) => {
                eprintln!("WlanOpenHandle failed: 0x{:08x}", code);
                std::process::exit(1);
            }
        };
        let ifaces = match session.list_interfaces() {
            Ok(v) => v,
            Err(code) => {
                eprintln!("WlanEnumInterfaces failed: 0x{:08x}", code);
                std::process::exit(1);
            }
        };

        if args[0] == "list" {
            for (guid, desc) in &ifaces {
                println!("{} ({})", guid.to_string(), desc);
            }
            return;
        }

        if args.len() < 2 {
            print_usage();
            std::process::exit(1);
        }

        let needle = args[0].to_ascii_lowercase();
        let Some((guid, _desc)) = ifaces.iter().find(|(g, d)| {
            g.to_string().contains(&needle) || d.to_ascii_lowercase().contains(&needle)
        }) else {
            eprintln!("Error: wireless interface '{}' not found", args[0]);
            std::process::exit(1);
        };

        match args[1].as_str() {
            "mode" => {
                if args.len() == 2 {
                    match session.query_mode(guid) {
                        Ok(m) => println!("{}", operation_mode_str(m)),
                        Err(e) => {
                            eprintln!("Query mode failed: 0x{:08x}", e);
                            std::process::exit(1);
                        }
                    }
                } else {
                    let Some(m) = parse_operation_mode(&args[2]) else {
                        eprintln!("Error: unknown mode '{}'", args[2]);
                        std::process::exit(1);
                    };
                    if let Err(e) = session.set_mode(guid, m) {
                        eprintln!("Set mode failed: 0x{:08x}", e);
                        std::process::exit(1);
                    }
                }
            }
            "modes" => println!("managed,monitor,master,wfd_device,wfd_owner,wfd_client"),
            "channel" => {
                if args.len() == 2 {
                    match session.query_channel(guid) {
                        Ok(ch) => println!("{}", ch),
                        Err(e) => {
                            eprintln!("Query channel failed: 0x{:08x}", e);
                            std::process::exit(1);
                        }
                    }
                } else {
                    let Ok(ch) = args[2].parse::<u32>() else {
                        eprintln!("Error: invalid channel '{}'", args[2]);
                        std::process::exit(1);
                    };
                    if wifi_channel_to_freq_mhz(ch).is_none() {
                        eprintln!("Error: unsupported Wi-Fi channel '{}'", ch);
                        std::process::exit(1);
                    }
                    if let Err(e) = session.set_channel(guid, ch) {
                        eprintln!("Set channel failed: 0x{:08x}", e);
                        std::process::exit(1);
                    }
                }
            }
            "freq" => match session.query_channel(guid) {
                Ok(ch) => match wifi_channel_to_freq_mhz(ch) {
                    Some(mhz) => println!("{}", mhz),
                    None => println!("unknown (channel {})", ch),
                },
                Err(e) => {
                    eprintln!("Query channel/freq failed: 0x{:08x}", e);
                    std::process::exit(1);
                }
            },
            other => {
                eprintln!("Error: unknown command '{}'", other);
                std::process::exit(1);
            }
        }
    }
    #[cfg(not(windows))]
    {
        if args.len() == 3 && args[1] == "channel" {
            let _ = wifi_channel_to_freq_mhz(args[2].parse::<u32>().unwrap_or(0));
        }
        eprintln!("WlanHelper requires Windows 11 Native WiFi API (wlanapi.dll).");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_roundtrip() {
        assert_eq!(
            parse_operation_mode("monitor"),
            Some(DOT11_OPERATION_MODE_NETWORK_MONITOR)
        );
        assert_eq!(
            operation_mode_str(DOT11_OPERATION_MODE_NETWORK_MONITOR),
            "monitor"
        );
        assert_eq!(parse_operation_mode("invalid"), None);
    }
}
