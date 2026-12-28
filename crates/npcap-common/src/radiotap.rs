//! IEEE 802.11 Radiotap header definitions from `packetWin7/npf/npf/ieee80211_radiotap.h`.

use core::mem::size_of;

pub const DLT_IEEE802_11_RADIO: u32 = 127;

pub const IEEE80211_RADIOTAP_TSFT: u32 = 0;
pub const IEEE80211_RADIOTAP_FLAGS: u32 = 1;
pub const IEEE80211_RADIOTAP_RATE: u32 = 2;
pub const IEEE80211_RADIOTAP_CHANNEL: u32 = 3;
pub const IEEE80211_RADIOTAP_FHSS: u32 = 4;
pub const IEEE80211_RADIOTAP_DBM_ANTSIGNAL: u32 = 5;
pub const IEEE80211_RADIOTAP_DBM_ANTNOISE: u32 = 6;
pub const IEEE80211_RADIOTAP_LOCK_QUALITY: u32 = 7;
pub const IEEE80211_RADIOTAP_TX_ATTENUATION: u32 = 8;
pub const IEEE80211_RADIOTAP_DB_TX_ATTENUATION: u32 = 9;
pub const IEEE80211_RADIOTAP_DBM_TX_POWER: u32 = 10;
pub const IEEE80211_RADIOTAP_ANTENNA: u32 = 11;
pub const IEEE80211_RADIOTAP_DB_ANTSIGNAL: u32 = 12;
pub const IEEE80211_RADIOTAP_DB_ANTNOISE: u32 = 13;
pub const IEEE80211_RADIOTAP_RX_FLAGS: u32 = 14;
pub const IEEE80211_RADIOTAP_MCS: u32 = 19;
pub const IEEE80211_RADIOTAP_AMPDU_STATUS: u32 = 20;
pub const IEEE80211_RADIOTAP_VHT: u32 = 21;

pub const IEEE80211_CHAN_TURBO: u16 = 0x0010;
pub const IEEE80211_CHAN_CCK: u16 = 0x0020;
pub const IEEE80211_CHAN_OFDM: u16 = 0x0040;
pub const IEEE80211_CHAN_2GHZ: u16 = 0x0080;
pub const IEEE80211_CHAN_5GHZ: u16 = 0x0100;
pub const IEEE80211_CHAN_PASSIVE: u16 = 0x0200;
pub const IEEE80211_CHAN_DYN: u16 = 0x0400;
pub const IEEE80211_CHAN_GFSK: u16 = 0x0800;
pub const IEEE80211_CHAN_STURBO: u16 = 0x2000;

pub const IEEE80211_RADIOTAP_F_CFP: u8 = 0x01;
pub const IEEE80211_RADIOTAP_F_SHORTPRE: u8 = 0x02;
pub const IEEE80211_RADIOTAP_F_WEP: u8 = 0x04;
pub const IEEE80211_RADIOTAP_F_FRAG: u8 = 0x08;
pub const IEEE80211_RADIOTAP_F_FCS: u8 = 0x10;
pub const IEEE80211_RADIOTAP_F_DATAPAD: u8 = 0x20;
pub const IEEE80211_RADIOTAP_F_BADFCS: u8 = 0x40;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Ieee80211RadiotapHeader {
    pub it_version: u8,
    pub it_pad: u8,
    pub it_len: u16,
    pub it_present: u32,
}

const _: () = assert!(size_of::<Ieee80211RadiotapHeader>() == 8);

/// Maximum size of a synthesized radiotap header matching Npcap's `SIZEOF_RADIOTAP_BUFFER`.
pub const SIZEOF_RADIOTAP_BUFFER: usize =
    size_of::<Ieee80211RadiotapHeader>() + 8 + 1 + 1 + 4 + 1 + 3 + 12;

/// Convert a Wi-Fi channel number to its center frequency in MHz (2.4 GHz & 5 GHz).
pub const fn wifi_channel_to_freq_mhz(channel: u32) -> Option<u16> {
    match channel {
        1..=13 => Some((2407 + channel * 5) as u16),
        14 => Some(2484),
        32..=196 => Some((5000 + channel * 5) as u16),
        _ => None,
    }
}
