use std::collections::HashMap;

use info::{InternalFileInfo, TransferMetadata};
use p256::{PublicKey, SecretKey};

use crate::securegcm::ukey2_client_init::CipherCommitment;
use crate::sharing_nearby::wifi_credentials_metadata::SecurityType;
use crate::utils::RemoteDeviceInfo;

/// Number of sends in progress. While one runs, the "nearby device is sharing"
/// beacon and the Bluetooth phone scan pause: the phone shows a notification
/// for the beacon, and the scan competes with the transfer for the radio.
pub static SENDS_ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub struct SendGuard;

impl SendGuard {
    pub fn new() -> Self {
        SENDS_ACTIVE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        SendGuard
    }
}

impl Drop for SendGuard {
    fn drop(&mut self) {
        SENDS_ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

pub fn sending() -> bool {
    SENDS_ACTIVE.load(std::sync::atomic::Ordering::SeqCst) > 0
}

mod ble;
#[cfg(feature = "experimental")]
pub use ble::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod blea;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use blea::*;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub mod ble_gatt;
#[cfg(all(feature = "experimental", target_os = "linux"))]
mod bluetooth;
#[cfg(all(feature = "experimental", target_os = "linux"))]
pub use bluetooth::*;
mod inbound;
pub use inbound::*;
mod hotspot;
pub use hotspot::PacketWifi;

/// Undoes what a previous run that crashed may have left: Packet's hotspot
/// on (the computer's own Wi-Fi paused), or the computer still on a phone's
/// network. Call once at startup.
pub async fn clean_up_previous_run() {
    hotspot::stop_leftover().await;
    phone_link::leave_leftover().await;
}
mod phone_link;
mod wifi_direct;

/// A connection the receiver can read from and write to:
/// a TCP socket (Wi-Fi) or an RFCOMM stream (Bluetooth).
/// Sync is needed because InboundRequest is shared across await points.
pub trait RqsStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync> RqsStream for T {}
pub mod info;
mod mdns_discovery;
pub use mdns_discovery::*;
mod mdns;
pub use mdns::*;
mod outbound;
pub use outbound::*;

#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq)]
pub enum TransferState {
    #[default]
    Initial,
    ReceivedConnectionRequest,
    SentUkeyServerInit,
    SentUkeyClientInit,
    SentUkeyClientFinish,
    SentPairedKeyEncryption,
    ReceivedUkeyClientFinish,
    SentConnectionResponse,
    SentPairedKeyResult,
    SentIntroduction,
    ReceivedPairedKeyResult,
    WaitingForUserConsent,
    ReceivingFiles,
    SendingFiles,
    Disconnected,
    Rejected,
    Cancelled,
    Finished,
}

#[derive(Debug, Default)]
pub struct InnerState {
    pub id: String,
    pub server_seq: i32,
    pub client_seq: i32,
    pub encryption_done: bool,

    // Subject to be used-facing for progress, ...
    pub state: TransferState,
    pub remote_device_info: Option<RemoteDeviceInfo>,
    pub pin_code: Option<String>,
    pub transfer_metadata: Option<TransferMetadata>,
    pub transferred_files: HashMap<i64, InternalFileInfo>,

    // Everything needed for encryption/decryption/verif
    pub cipher_commitment: Option<CipherCommitment>,
    pub private_key: Option<SecretKey>,
    pub public_key: Option<PublicKey>,
    pub server_init_data: Option<Vec<u8>>,
    pub client_init_msg_data: Option<Vec<u8>>,
    pub ukey_client_finish_msg_data: Option<Vec<u8>>,
    pub decrypt_key: Option<Vec<u8>>,
    pub recv_hmac_key: Option<Vec<u8>>,
    pub encrypt_key: Option<Vec<u8>>,
    pub send_hmac_key: Option<Vec<u8>>,

    // Used to handle/track ingress transfer
    pub text_payload: Option<TextPayloadInfo>,
    // pub text_payload_id: i64,
    // pub text_is_url: bool,
    // pub wifi_ssid: Option<String>,
    pub payload_buffers: HashMap<i64, Vec<u8>>,

    // Wi-Fi Direct experiment: whether we already told the remote our mediums.
    pub sent_bwu_retry: bool,
}

#[derive(Debug, Clone)]
pub enum TextPayloadInfo {
    Url(i64),
    Text(i64),
    Wifi((i64, String, SecurityType)), // id, ssid, security type
}

#[derive(Debug, Clone, PartialEq)]
pub enum TextPayloadType {
    Url,
    Text,
    Wifi,
}

impl TextPayloadInfo {
    pub fn get_i64_value(&self) -> i64 {
        match self {
            TextPayloadInfo::Url(value)
            | TextPayloadInfo::Text(value)
            | TextPayloadInfo::Wifi((value, _, _)) => value.to_owned(),
        }
    }

    pub fn from_type(text_type: &TextPayloadType, payload_id: i64) -> Self {
        match text_type {
            TextPayloadType::Url => TextPayloadInfo::Url(payload_id),
            TextPayloadType::Text => TextPayloadInfo::Text(payload_id),
            TextPayloadType::Wifi => TextPayloadInfo::Wifi((
                payload_id,
                String::new(),
                SecurityType::UnknownSecurityType,
            )),
        }
    }
}

impl TextPayloadType {
    pub fn to_proto_type(&self) -> crate::sharing_nearby::text_metadata::Type {
        match self {
            TextPayloadType::Url => crate::sharing_nearby::text_metadata::Type::Url,
            TextPayloadType::Text => crate::sharing_nearby::text_metadata::Type::Text,
            TextPayloadType::Wifi => crate::sharing_nearby::text_metadata::Type::Unknown,
        }
    }
}
