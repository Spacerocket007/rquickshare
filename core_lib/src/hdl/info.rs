use std::fs::File;
use std::path::PathBuf;

use crate::sharing_nearby::wifi_credentials_metadata::SecurityType;
use crate::utils::RemoteDeviceInfo;

use super::TextPayloadType;

#[derive(Debug)]
pub struct InternalFileInfo {
    pub payload_id: i64,
    pub file_url: PathBuf,
    pub bytes_transferred: i64,
    pub total_size: i64,
    pub file: Option<File>,
}

#[derive(Debug, Clone)]
pub enum TransferPayload {
    Files(Vec<String>),
    Text(String),
    Url(String),
    Wifi {
        ssid: String,
        password: String,
        security_type: SecurityType,
    },
}

#[derive(Debug, Clone)]
pub enum TransferPayloadKind {
    Files,
    Text,
    Url,
    WiFi,
}

impl TransferPayload {
    pub fn text_type(&self) -> Option<TextPayloadType> {
        match self {
            TransferPayload::Text(_) => Some(TextPayloadType::Text),
            TransferPayload::Url(_) => Some(TextPayloadType::Url),
            TransferPayload::Wifi {
                ssid: _,
                password: _,
                security_type: _,
            } => Some(TextPayloadType::Wifi),
            TransferPayload::Files(_items) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransferMetadata {
    pub id: String,
    pub source: Option<RemoteDeviceInfo>,
    pub pin_code: Option<String>,

    // This exists since the client may want to know
    // the type before receiving the complete payload
    pub payload_kind: TransferPayloadKind,
    /// Only exists for Text data
    pub payload_preview: Option<String>,
    pub payload: Option<TransferPayload>,

    pub total_bytes: u64,
    pub ack_bytes: u64,
    /// What the connection is doing, for a Bluetooth transfer moving to
    /// direct Wi-Fi. None for one that came in over the local network.
    pub link: Option<TransferLink>,
    /// Set once a send on direct Wi-Fi turns out far slower than normal,
    /// with why, so the app can say what helps.
    pub slow: Option<SlowSend>,
}

/// A send on direct Wi-Fi far below normal speed, measured 10 s in (the first seconds can stall).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlowSend {
    pub cause: SlowCause,
    /// At the speed measured, about how long the rest takes.
    pub secs_left: u64,
}

/// Why a send on direct Wi-Fi runs far below its normal tens of MB/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlowCause {
    /// The phone only takes a few KB at a time. Android sizes its network
    /// buffers for the phone's internet connection, and a weak mobile signal
    /// (2G) gets tiny ones (35 KB): that caps every transfer at 6-8 MB/s, even
    /// without any Wi-Fi. Fast again once the phone is on Wi-Fi or a better
    /// signal.
    PhoneWeakSignal,
    /// The link itself is slow while the Wi-Fi here is on a radar channel:
    /// most likely the phone is on that Wi-Fi, can't put the direct link on
    /// that channel, and its radio switches back and forth between the two.
    PhoneOnRadarWifi,
    /// The link itself is slow for another reason (distance, a busy channel).
    SlowLink,
}

/// Where a transfer's connection stands, so the UI can say why it waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferLink {
    /// On Bluetooth, with no faster link offered.
    Bluetooth,
    /// Starting the direct Wi-Fi hotspot.
    PreparingWifi,
    /// The hotspot is up, waiting for the phone to join it.
    WaitingForPhone,
    /// The phone joined, closing the Bluetooth channel.
    SwitchingToWifi,
    /// Moved to direct Wi-Fi on this frequency (MHz).
    DirectWifi { mhz: i32 },
    /// Direct Wi-Fi didn't work, staying on Bluetooth (slow).
    WifiFailed,
}
