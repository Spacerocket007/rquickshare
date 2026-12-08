use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use anyhow::anyhow;

use crate::hdl::info::{SlowCause, SlowSend, TransferLink};
use bytes::Bytes;
use hmac::{Hmac, Mac};
use libaes::{AES_256_KEY_LEN, Cipher};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey};
use prost::Message;
use rand::Rng;
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast::error::TryRecvError;
use tokio::sync::broadcast::{Receiver, Sender};

use super::inbound::{BwuHost, b_label, bwu_frame};
use super::info::{InternalFileInfo, TransferMetadata, TransferPayload, TransferPayloadKind};
use super::{InnerState, RqsStream, TextPayloadInfo, TextPayloadType, TransferState};
use crate::channel::{self, ChannelMessage, MessageClient, TransferAction, TransferKind};
use crate::location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::Medium;
use crate::location_nearby_connections::connection_response_frame::ResponseStatus;
use crate::location_nearby_connections::payload_transfer_frame::{
    PacketType, PayloadChunk, PayloadHeader, payload_header,
};
use crate::location_nearby_connections::{KeepAliveFrame, OfflineFrame, PayloadTransferFrame};
use crate::securegcm::ukey2_alert::AlertType;
use crate::securegcm::ukey2_client_init::CipherCommitment;
use crate::securegcm::{
    DeviceToDeviceMessage, GcmMetadata, Type, Ukey2Alert, Ukey2ClientFinished, Ukey2ClientInit,
    Ukey2HandshakeCipher, Ukey2Message, Ukey2ServerInit, ukey2_message,
};
use crate::securemessage::{
    EcP256PublicKey, EncScheme, GenericPublicKey, Header, HeaderAndBody, PublicKeyType,
    SecureMessage, SigScheme,
};
use crate::sharing_nearby::{
    FileMetadata, IntroductionFrame, TextMetadata, file_metadata, paired_key_result_frame,
};
use crate::utils::{
    DeviceType, RemoteDeviceInfo, create_text_preview, encode_point, gen_ecdsa_keypair, gen_random,
    hkdf_extract_expand, stream_read_exact, to_four_digit_string,
};
use crate::{DEVICE_NAME, location_nearby_connections, sharing_nearby};

type HmacSha256 = Hmac<Sha256>;

const SANE_FRAME_LENGTH: i32 = 5 * 1024 * 1024;
const SANITY_DURATION: Duration = Duration::from_micros(10);

#[derive(Debug, Clone)]
pub enum OutboundPayload {
    Files(Vec<String>),
    Text {
        text: String,
        /// Doesn't support WiFi outbound payload yet due to default SSID and SecurityType
        text_type: TextPayloadType,
    },
}

pub struct OutboundRequest {
    endpoint_id: [u8; 4],
    socket: Box<dyn RqsStream>,
    pub state: InnerState,
    sender: Sender<ChannelMessage>,
    receiver: Receiver<ChannelMessage>,
    payload: OutboundPayload,
    // Frame length prefix read so far (read() is cancel-safe, read_exact()
    // is not).
    header: [u8; 4],
    header_len: usize,
    // The phone dropped the extra encryption layer on the fast link (it's
    // already WPA-encrypted): frames there go as plain OfflineFrames.
    phone_plain: bool,
    // Send just this much of the file now: over Bluetooth, while the phone
    // sets up its Wi-Fi, so it leaves its "waiting for sender" state (Samsung
    // shows that as a second "wants to share" prompt).
    prime_chunk: Option<usize>,
    plain_frames: bool,
    // Connected over Bluetooth LE: the files move to our hotspot.
    via_ble: bool,
    bwu: Option<Box<BwuHost>>,
    bwu_attempted: bool,
    // The phone accepted while the move to the hotspot was still going on:
    // send once it's done (or given up).
    pending_send: bool,
    // Over Bluetooth LE, wait this long after the phone accepts for its offer
    // of a fast link before sending over Bluetooth.
    send_after: Option<tokio::time::Instant>,
    // Joining the network the phone offered, in the background.
    bwu_join: Option<tokio::sync::oneshot::Receiver<Result<JoinedLink, anyhow::Error>>>,
    // LAST_WRITE / SAFE_TO_CLOSE that came while the join was finishing.
    early_last_write: bool,
    early_safe_to_close: bool,
    // The connection on direct Wi-Fi (owned by `socket`), for its speed
    // numbers, and since when it carries the files.
    wifi_fd: Option<i32>,
    wifi_since: Option<tokio::time::Instant>,
    // The speed on direct Wi-Fi was checked (once per send).
    speed_checked: bool,
    // The Wi-Fi here was on a radar channel when we joined the phone's.
    radar_here: bool,
}

/// The phone's network, joined, with a connection to the phone on it.
struct JoinedLink {
    // None when the phone is reached over the network we're already on.
    link: Option<super::phone_link::PhoneLink>,
    stream: tokio::net::TcpStream,
    label: String,
    mhz: i32,
    // The Wi-Fi we left for it was on a radar channel.
    radar: bool,
}

// Written by hand because the connection itself has no Debug output.
impl std::fmt::Debug for OutboundRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundRequest")
            .field("state", &self.state)
            .field("via_ble", &self.via_ble)
            .finish_non_exhaustive()
    }
}

impl OutboundRequest {
    pub fn new(
        endpoint_id: [u8; 4],
        socket: Box<dyn RqsStream>,
        id: String,
        sender: Sender<ChannelMessage>,
        payload: OutboundPayload,
        rdi: RemoteDeviceInfo,
        via_ble: bool,
    ) -> Self {
        let receiver = sender.subscribe();

        let transfer_metadata = match &payload {
            OutboundPayload::Files(files) => TransferMetadata {
                source: Some(rdi),
                payload_kind: TransferPayloadKind::Files,
                payload: Some(TransferPayload::Files(files.to_vec())),
                id: Default::default(),
                pin_code: Default::default(),
                payload_preview: Default::default(),
                total_bytes: Default::default(),
                ack_bytes: Default::default(),
                link: None,
                slow: None,
            },
            OutboundPayload::Text { text, text_type } => {
                let (payload_kind, transfer_payload) = match text_type {
                    TextPayloadType::Url => {
                        (TransferPayloadKind::Url, TransferPayload::Url(text.clone()))
                    }
                    TextPayloadType::Text => (
                        TransferPayloadKind::Text,
                        TransferPayload::Text(text.clone()),
                    ),
                    TextPayloadType::Wifi => (
                        TransferPayloadKind::Text,
                        TransferPayload::Text(text.clone()),
                    ),
                };
                TransferMetadata {
                    source: Some(rdi),
                    payload_kind,
                    payload: Some(transfer_payload),
                    id: Default::default(),
                    pin_code: Default::default(),
                    payload_preview: Some(create_text_preview(text, 32).clone()),
                    total_bytes: text.len() as u64,
                    ack_bytes: Default::default(),
                    link: None,
                    slow: None,
                }
            }
        };

        Self {
            endpoint_id,
            socket,
            state: InnerState {
                id,
                server_seq: 0,
                client_seq: 0,
                state: TransferState::Initial,
                encryption_done: true,
                transfer_metadata: Some(transfer_metadata),
                ..Default::default()
            },
            sender,
            receiver,
            payload,
            header: [0; 4],
            header_len: 0,
            phone_plain: false,
            prime_chunk: None,
            plain_frames: false,
            via_ble,
            bwu: None,
            bwu_attempted: false,
            pending_send: false,
            send_after: None,
            bwu_join: None,
            early_last_write: false,
            early_safe_to_close: false,
            wifi_fd: None,
            wifi_since: None,
            speed_checked: false,
            radar_here: false,
        }
    }

    pub async fn handle(&mut self) -> Result<(), anyhow::Error> {
        let listener = self.bwu.as_ref().and_then(|b| b.listener.as_ref());
        let join_deadline = self.bwu.as_ref().map(|b| b.join_deadline);
        let send_after = self.send_after;
        let has_join = self.bwu_join.is_some();
        let join = self.bwu_join.as_mut();
        tokio::select! {
            _ = async { tokio::time::sleep_until(join_deadline.unwrap()).await }, if listener.is_some() => {
                warn!("BandwidthUpgrade: the phone didn't connect over Wi-Fi, staying on Bluetooth");
                self.bwu = None;
                self.set_link(TransferLink::WifiFailed).await;
            },
            joined = async move { join.unwrap().await }, if has_join => {
                self.bwu_join = None;
                match joined {
                    Ok(Ok(j)) => self.on_joined(j).await?,
                    Ok(Err(e)) => {
                        warn!("BandwidthUpgrade: couldn't join the phone's network, staying on Bluetooth: {e}");
                        self.set_link(TransferLink::WifiFailed).await;
                        self.encrypt_and_send(&bwu_frame(
                            location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType::UpgradeFailure,
                        ))
                        .await?;
                    }
                    Err(_) => warn!("BandwidthUpgrade: the join task ended"),
                }
            },
            _ = async move { tokio::time::sleep_until(send_after.unwrap()).await }, if send_after.is_some() => {
                info!("BandwidthUpgrade: the phone offered no faster link, sending over Bluetooth");
                self.send_after = None;
                self.set_link(TransferLink::Bluetooth).await;
            },
            conn = async { listener.unwrap().accept().await }, if listener.is_some() => {
                match conn {
                    Ok((stream, addr)) => {
                        info!("BandwidthUpgrade: phone connected over Wi-Fi from {addr}");
                        if let Err(e) = self.on_bwu_connection(stream).await {
                            error!("BandwidthUpgrade: new channel failed, staying on the current one: {e}");
                            self.bwu = None;
                        }
                    }
                    Err(e) => {
                        error!("BandwidthUpgrade: accept failed: {e}");
                        self.bwu = None;
                    }
                }
            },
            i = self.receiver.recv() => {
                match i {
                    Ok(channel_msg) => {
                        if channel_msg.id != self.state.id {
                            return Ok(());
                        }

                        if let channel::Message::Lib { action }  = &channel_msg.msg {
                            debug!("outbound: got: {:?}", channel_msg);
                            match action {
                                TransferAction::TransferCancel => {
                                    return self.cancelled().await;
                                },
                                _ => {}
                            }
                        }
                    }
                    Err(e) => {
                        error!("inbound: channel error: {}", e);
                    }
                }
            },
            h = self.socket.read(&mut self.header[self.header_len..]) => {
                let n = h?;
                if n == 0 {
                    return Err(anyhow!("connection closed by remote"));
                }
                self.header_len += n;
                if self.header_len == self.header.len() {
                    self.header_len = 0;
                    let length_buf = self.header;
                    self._handle(length_buf).await?
                }
            }
        }

        // The phone accepted during the move to the hotspot: send now that
        // it's over.
        if self.pending_send && !self.bwu_busy() && self.send_after.is_none() {
            self.pending_send = false;
            self.send_accepted().await?;
        }

        Ok(())
    }

    /// An upgrade started and the switch hasn't happened yet.
    fn bwu_busy(&self) -> bool {
        self.bwu
            .as_ref()
            .is_some_and(|b| b.listener.is_some() || b.new_socket.is_some())
            || self.bwu_join.is_some()
    }

    /// Over Bluetooth LE, start the hotspot as soon as the phone has the
    /// introduction: the phone joins while its user reads the request.
    #[allow(dead_code)]
    async fn start_upgrade(&mut self) -> Result<(), anyhow::Error> {
        if self.bwu_attempted || !self.via_ble {
            return Ok(());
        }
        if !matches!(self.payload, OutboundPayload::Files(_)) {
            return Ok(());
        }
        self.bwu_attempted = true;
        if let Err(e) = self.start_bwu_host(true).await {
            warn!("BandwidthUpgrade: staying on Bluetooth: {e}");
            self.bwu = None;
        }
        Ok(())
    }

    pub async fn _handle(&mut self, length_buf: [u8; 4]) -> Result<(), anyhow::Error> {
        let msg_length = u32::from_be_bytes(length_buf) as usize;
        // Ensure the message length is not unreasonably big to avoid allocation attacks
        if msg_length > SANE_FRAME_LENGTH as usize {
            error!("Message length too big");
            return Err(anyhow!("value"));
        }

        // Allocate buffer for the actual message and read it
        let mut frame_data = vec![0u8; msg_length];
        stream_read_exact(&mut self.socket, &mut frame_data).await?;

        let current_state = &self.state;
        // Now determine what will be the request type based on current state
        match current_state.state {
            TransferState::SentUkeyClientInit => {
                debug!("Handling State::SentUkeyClientInit frame");
                let msg = Ukey2Message::decode(&*frame_data)?;
                self.update_state(
                    |e| {
                        e.server_init_data = Some(frame_data);
                    },
                    false,
                )
                .await;
                self.process_ukey2_server_init(&msg).await?;

                // Advance current state
                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::SentUkeyClientFinish;
                        e.encryption_done = true;
                    },
                    false,
                )
                .await;
            }
            TransferState::SentUkeyClientFinish => {
                debug!("Handling State::SentUkeyClientFinish frame");
                let frame = location_nearby_connections::OfflineFrame::decode(&*frame_data)?;
                // The phone may send a KeepAlive while it gets its answer
                // ready (seen after 5 s): answer it and keep waiting.
                if frame.v1.as_ref().is_some_and(|v| {
                    v.r#type() == location_nearby_connections::v1_frame::FrameType::KeepAlive
                }) {
                    debug!("KeepAlive while waiting for the connection response");
                    self.send_keepalive(true).await?;
                    return Ok(());
                }
                self.process_connection_response(&frame).await?;

                // Advance current state
                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::SentPairedKeyEncryption;
                        e.server_init_data = Some(frame_data);
                        e.encryption_done = true;
                    },
                    false,
                )
                .await;
            }
            _ => {
                debug!("Handling SecureMessage frame");
                if self.plain_frames {
                    let offline = location_nearby_connections::OfflineFrame::decode(&*frame_data)?;
                    self.process_offline_frame(offline).await?;
                } else {
                    let smsg = SecureMessage::decode(&*frame_data)?;
                    self.decrypt_and_process_secure_message(&smsg).await?;
                }
            }
        }

        Ok(())
    }

    pub async fn send_connection_request(&mut self) -> Result<(), anyhow::Error> {
        let device_name = DEVICE_NAME.read().unwrap().clone();
        let over_2g = crate::config::send_over_2g();
        let packet_wifi = super::hotspot::packet_wifi_info();
        if self.via_ble {
            if let Some(w) = &packet_wifi {
                info!("ConnectionRequest: asking the phone to move to Packet's Wi-Fi ({}, {} MHz)", w.bssid, w.mhz);
            }
        }
        let request = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::ConnectionRequest.into(),
                ),
                connection_request: Some(location_nearby_connections::ConnectionRequestFrame {
                    endpoint_id: Some(String::from_utf8_lossy(&self.endpoint_id).to_string()),
                    endpoint_name: Some(device_name.clone().into()),
                    endpoint_info: Some(
                        RemoteDeviceInfo {
                            name: device_name.clone().into(),
                            device_type: DeviceType::Laptop,
                        }
                        .serialize(),
                    ),
                    // Over Bluetooth LE, tell the phone what our Wi-Fi can do:
                    // without it the phone assumes 2.4 GHz only and starts its
                    // network there (a few MB/s instead of tens).
                    medium_metadata: self
                        .via_ble
                        .then(|| our_medium_metadata(over_2g, packet_wifi.as_ref())),
                    // What the phone may offer to move the transfer to. With
                    // "Always Use Direct Wi-Fi", not the shared network. With
                    // the phone on Packet's own Wi-Fi: only that network.
                    mediums: if self.via_ble && packet_wifi.is_some() {
                        vec![Medium::WifiLan.into()]
                    } else if self.via_ble && !crate::config::announce_on_network() {
                        vec![Medium::WifiHotspot.into(), Medium::WifiDirect.into()]
                    } else if self.via_ble {
                        vec![
                            Medium::WifiHotspot.into(),
                            Medium::WifiDirect.into(),
                            Medium::WifiLan.into(),
                        ]
                    } else {
                        vec![Medium::WifiLan.into()]
                    },
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        self.send_frame(request.encode_to_vec()).await?;

        Ok(())
    }

    pub async fn send_ukey2_client_init(&mut self) -> Result<(), anyhow::Error> {
        let (secret_key, public_key) = gen_ecdsa_keypair();

        let encoded_point = public_key.to_encoded_point(false);
        let x = encoded_point.x().unwrap();
        let y = encoded_point.y().unwrap();

        let pkey = GenericPublicKey {
            r#type: PublicKeyType::EcP256.into(),
            ec_p256_public_key: Some(EcP256PublicKey {
                x: encode_point(Bytes::from(x.to_vec()))?,
                y: encode_point(Bytes::from(y.to_vec()))?,
            }),
            ..Default::default()
        };

        let finish_frame = Ukey2Message {
            message_type: Some(ukey2_message::Type::ClientFinish.into()),
            message_data: Some(
                Ukey2ClientFinished {
                    public_key: Some(pkey.encode_to_vec()),
                }
                .encode_to_vec(),
            ),
        };

        let sha512 = Sha512::digest(finish_frame.encode_to_vec());
        let frame = Ukey2Message {
            message_type: Some(ukey2_message::Type::ClientInit.into()),
            message_data: Some(
                Ukey2ClientInit {
                    version: Some(1),
                    random: Some(gen_random(32)),
                    next_protocol: Some(String::from("AES_256_CBC-HMAC_SHA256")),
                    cipher_commitments: vec![CipherCommitment {
                        handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512.into()),
                        commitment: Some(sha512.to_vec()),
                    }],
                }
                .encode_to_vec(),
            ),
        };

        self.send_frame(frame.encode_to_vec()).await?;

        self.update_state(
            |e| {
                e.state = TransferState::SentUkeyClientInit;
                e.private_key = Some(secret_key);
                e.public_key = Some(public_key);
                e.client_init_msg_data = Some(frame.encode_to_vec());
                e.ukey_client_finish_msg_data = Some(finish_frame.encode_to_vec());
            },
            false,
        )
        .await;

        Ok(())
    }

    async fn process_ukey2_server_init(&mut self, msg: &Ukey2Message) -> Result<(), anyhow::Error> {
        if msg.message_type() != ukey2_message::Type::ServerInit {
            self.send_ukey2_alert(AlertType::BadMessageType).await?;
            return Err(anyhow!(
                "UKey2: message_type({:?}) != ServerInit",
                msg.message_type
            ));
        }

        let server_init = match Ukey2ServerInit::decode(msg.message_data()) {
            Ok(uk2si) => uk2si,
            Err(e) => {
                return Err(anyhow!("UKey2: Ukey2ClientFinished::decode: {}", e));
            }
        };

        if server_init.version() != 1 {
            self.send_ukey2_alert(AlertType::BadVersion).await?;
            return Err(anyhow!("UKey2: server_init.version != 1"));
        }

        if server_init.random().len() != 32 {
            self.send_ukey2_alert(AlertType::BadRandom).await?;
            return Err(anyhow!("UKey2: server_init.random.len != 32"));
        }

        if server_init.handshake_cipher() != Ukey2HandshakeCipher::P256Sha512 {
            self.send_ukey2_alert(AlertType::BadHandshakeCipher).await?;
            return Err(anyhow!("UKey2: handshake_cipher != P256Sha512"));
        }

        let server_public_key = match GenericPublicKey::decode(server_init.public_key()) {
            Ok(spk) => spk,
            Err(e) => {
                return Err(anyhow!("UKey2: GenericPublicKey::decode: {}", e));
            }
        };

        self.finalize_key_exchange(server_public_key).await?;
        self.send_frame(self.state.ukey_client_finish_msg_data.clone().unwrap())
            .await?;

        let frame = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::ConnectionResponse.into(),
                ),
                connection_response: Some(location_nearby_connections::ConnectionResponseFrame {
					response: Some(location_nearby_connections::connection_response_frame::ResponseStatus::Accept.into()),
					os_info: Some(location_nearby_connections::OsInfo {
						r#type: Some(location_nearby_connections::os_info::OsType::Linux.into())
					}),
					..Default::default()
				}),
                ..Default::default()
            }),
        };

        self.send_frame(frame.encode_to_vec()).await?;

        Ok(())
    }

    async fn process_connection_response(
        &mut self,
        frame: &location_nearby_connections::OfflineFrame,
    ) -> Result<(), anyhow::Error> {
        let v1_frame = frame
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        if v1_frame.r#type() != location_nearby_connections::v1_frame::FrameType::ConnectionResponse
        {
            return Err(anyhow!(format!(
                "Unexpected frame type: {:?}",
                v1_frame.r#type()
            )));
        }

        if v1_frame.connection_response.is_none() {
            return Err(anyhow!(format!("Unexpected None connection_response",)));
        }

        if v1_frame.connection_response.as_ref().unwrap().response() != ResponseStatus::Accept {
            return Err(anyhow!(format!("Connection rejected by third party",)));
        }

        let paired_encryption = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::PairedKeyEncryption.into()),
                paired_key_encryption: Some(sharing_nearby::PairedKeyEncryptionFrame {
                    secret_id_hash: Some(gen_random(6)),
                    signed_data: Some(gen_random(72)),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&paired_encryption).await?;

        Ok(())
    }

    async fn decrypt_and_process_secure_message(
        &mut self,
        smsg: &SecureMessage,
    ) -> Result<(), anyhow::Error> {
        let mut hmac = HmacSha256::new_from_slice(self.state.recv_hmac_key.as_ref().unwrap())?;
        hmac.update(&smsg.header_and_body);
        if !hmac
            .finalize()
            .into_bytes()
            .as_slice()
            .eq(smsg.signature.as_slice())
        {
            return Err(anyhow!("hmac!=signature"));
        }

        let header_and_body = HeaderAndBody::decode(&*smsg.header_and_body)?;

        let msg_data = header_and_body.body;
        let key = self.state.decrypt_key.as_ref().unwrap();

        let mut cipher = Cipher::new_256(key[..AES_256_KEY_LEN].try_into()?);
        cipher.set_auto_padding(true);
        let decrypted = cipher.cbc_decrypt(header_and_body.header.iv(), &msg_data);

        let d2d_msg = DeviceToDeviceMessage::decode(&*decrypted)?;

        let seq = self.get_client_seq_inc().await;
        if d2d_msg.sequence_number() != seq {
            return Err(anyhow!(
                "Error d2d_msg.sequence_number invalid ({} vs {})",
                d2d_msg.sequence_number(),
                seq
            ));
        }

        let offline = location_nearby_connections::OfflineFrame::decode(d2d_msg.message())?;
        self.process_offline_frame(offline).await
    }

    async fn process_offline_frame(
        &mut self,
        offline: location_nearby_connections::OfflineFrame,
    ) -> Result<(), anyhow::Error> {
        let v1_frame = offline
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;
        match v1_frame.r#type() {
            location_nearby_connections::v1_frame::FrameType::PayloadTransfer => {
                trace!("Received FrameType::PayloadTransfer");
                let payload_transfer = v1_frame
                    .payload_transfer
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing required fields"))?;

                let header = payload_transfer
                    .payload_header
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing required fields"))?;
                let chunk = payload_transfer
                    .payload_chunk
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing required fields"))?;

                match header.r#type() {
                    payload_header::PayloadType::Bytes => {
                        info!("Processing PayloadType::Bytes");
                        let payload_id = header.id();

                        if header.total_size() > SANE_FRAME_LENGTH.into() {
                            self.state.payload_buffers.remove(&payload_id);
                            return Err(anyhow!(
                                "Payload too large: {} bytes",
                                header.total_size()
                            ));
                        }

                        self.state
                            .payload_buffers
                            .entry(payload_id)
                            .or_insert_with(|| Vec::with_capacity(header.total_size() as usize));

                        // Get the current length of the buffer, if it exists, without holding a mutable borrow.
                        let buffer_len = self.state.payload_buffers.get(&payload_id).unwrap().len();
                        if chunk.offset() != buffer_len as i64 {
                            self.state.payload_buffers.remove(&payload_id);
                            return Err(anyhow!(
                                "Unexpected chunk offset: {}, expected: {}",
                                chunk.offset(),
                                buffer_len
                            ));
                        }

                        let buffer = self.state.payload_buffers.get_mut(&payload_id).unwrap();
                        if let Some(body) = &chunk.body {
                            buffer.extend(body);
                        }

                        if (chunk.flags() & 1) == 1 {
                            debug!("Chunk flags & 1 == 1 ?? End of data ??");

                            let inner_frame = sharing_nearby::Frame::decode(buffer.as_slice())?;
                            self.process_transfer_setup(&inner_frame).await?;
                        }
                    }
                    payload_header::PayloadType::File => {
                        error!("Unhandled PayloadType::File: {:?}", header.r#type())
                    }
                    payload_header::PayloadType::Stream => {
                        error!("Unhandled PayloadType::Stream: {:?}", header.r#type())
                    }
                    payload_header::PayloadType::UnknownPayloadType => {
                        error!(
                            "Invalid PayloadType::UnknownPayloadType: {:?}",
                            header.r#type()
                        )
                    }
                }
            }
            location_nearby_connections::v1_frame::FrameType::KeepAlive => {
                trace!("Sending keepalive");
                self.send_keepalive(true).await?;
            }
            location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation => {
                let event = v1_frame
                    .bandwidth_upgrade_negotiation
                    .as_ref()
                    .map(|b| b.event_type());
                info!("BandwidthUpgradeNegotiation: event {event:?}");
                self.on_bwu_negotiation(v1_frame).await?;
            }
            _ => {
                error!("Unhandled offline frame encrypted: {:?}", offline);
            }
        }

        Ok(())
    }

    async fn process_transfer_setup(
        &mut self,
        frame: &sharing_nearby::Frame,
    ) -> Result<(), anyhow::Error> {
        let v1_frame = frame
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        if v1_frame.r#type() == sharing_nearby::v1_frame::FrameType::Cancel {
            info!("Transfer canceled");
            self.update_state(
                |e| {
                    e.state = TransferState::Cancelled;
                },
                true,
            )
            .await;
            self.disconnection().await?;
            return Err(anyhow!(crate::errors::AppError::NotAnError));
        }

        match self.state.state {
            TransferState::SentPairedKeyEncryption => {
                debug!("Processing State::SentPairedKeyEncryption");
                self.process_paired_key_encryption_frame(v1_frame).await?;
                self.update_state(
                    |e| {
                        e.state = TransferState::SentPairedKeyResult;
                    },
                    false,
                )
                .await;
            }
            TransferState::SentPairedKeyResult => {
                debug!("Processing State::SentPairedKeyResult");
                self.process_paired_key_result(v1_frame).await?;
                self.update_state(
                    |e| {
                        e.state = TransferState::SentIntroduction;
                    },
                    true,
                )
                .await;
            }
            TransferState::SentIntroduction => {
                debug!("Processing State::SentIntroduction");
                self.process_consent(v1_frame).await?;
            }
            TransferState::SendingFiles => {
                info!("The phone sent {:?}: {:?}", v1_frame.r#type(), v1_frame);
            }
            _ => {
                info!(
                    "Unhandled connection state in process_transfer_setup: {:?}",
                    self.state.state
                );
            }
        }

        Ok(())
    }

    async fn process_paired_key_encryption_frame(
        &mut self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if v1_frame.paired_key_encryption.is_none() {
            return Err(anyhow!("Missing required fields"));
        }

        let paired_result = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::PairedKeyResult.into()),
                paired_key_result: Some(sharing_nearby::PairedKeyResultFrame {
                    status: Some(paired_key_result_frame::Status::Unable.into()),
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&paired_result).await?;

        Ok(())
    }

    async fn process_paired_key_result(
        &mut self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if v1_frame.paired_key_result.is_none() {
            return Err(anyhow!("Missing required fields"));
        }

        let mut file_metadata: Vec<FileMetadata> = vec![];
        let mut text_metadata: Vec<TextMetadata> = vec![];
        let mut transferred_files: HashMap<i64, InternalFileInfo> = HashMap::new();
        let mut total_to_send: u64 = 0;
        let mut text_payload_info: Option<TextPayloadInfo> = None;

        match &self.payload {
            OutboundPayload::Files(files) => {
                for f in files {
                    let path = Path::new(f);
                    if !path.is_file() {
                        warn!("Path is not a file: {}", f);
                        continue;
                    }

                    let file = match File::open(f) {
                        Ok(_f) => _f,
                        Err(e) => {
                            error!("Failed to open file: {f}: {:?}", e);
                            continue;
                        }
                    };
                    let fmetadata = match file.metadata() {
                        Ok(_fm) => _fm,
                        Err(e) => {
                            error!("Failed to get metadata for: {f}: {:?}", e);
                            continue;
                        }
                    };

                    let ftype = mime_guess::from_path(path)
                        .first_or_octet_stream()
                        .to_string();

                    let meta_type = if ftype.starts_with("image/") {
                        file_metadata::Type::Image
                    } else if ftype.starts_with("video/") {
                        file_metadata::Type::Video
                    } else if ftype.starts_with("audio/") {
                        file_metadata::Type::Audio
                    } else if path.extension().unwrap_or_default() == "apk" {
                        file_metadata::Type::App
                    } else {
                        file_metadata::Type::Unknown
                    };

                    info!("File type to send: {}", ftype);
                    let fname = path
                        .file_name()
                        .ok_or_else(|| anyhow!("Failed to get file_name for {f}"))?;
                    let fmeta = FileMetadata {
                        payload_id: Some(rand::rng().random::<i64>()),
                        name: Some(fname.to_os_string().into_string().unwrap()),
                        size: Some(fmetadata.size() as i64),
                        mime_type: Some(ftype),
                        r#type: Some(meta_type.into()),
                        ..Default::default()
                    };
                    transferred_files.insert(
                        fmeta.payload_id(),
                        InternalFileInfo {
                            payload_id: fmeta.payload_id(),
                            file_url: path.to_path_buf(),
                            bytes_transferred: 0,
                            total_size: fmeta.size(),
                            file: Some(file),
                        },
                    );
                    file_metadata.push(fmeta);
                    total_to_send += fmetadata.size();
                }
            }
            OutboundPayload::Text { text, text_type } => {
                let payload_id = rand::rng().random::<i64>();
                let text_bytes = text.as_bytes();
                total_to_send = text_bytes.len() as u64;

                text_payload_info = Some(TextPayloadInfo::from_type(text_type, payload_id));

                let tmeta = TextMetadata {
                    text_title: None,
                    r#type: Some(text_type.to_proto_type().into()),
                    payload_id: Some(payload_id),
                    size: Some(text_bytes.len() as i64),
                    id: Some(payload_id),
                };
                text_metadata.push(tmeta);

                info!(
                    "Text type to send: {:?}, size: {}",
                    text_type,
                    text_bytes.len()
                );
            }
        }

        self.update_state(
            |e| {
                if let Some(tmd) = e.transfer_metadata.as_mut() {
                    tmd.total_bytes = total_to_send;
                }
                e.transferred_files = transferred_files;
                if text_payload_info.is_some() {
                    e.text_payload = text_payload_info;
                }
            },
            false,
        )
        .await;

        let intro_frame = if text_metadata.is_empty() {
            IntroductionFrame {
                file_metadata,
                ..Default::default()
            }
        } else {
            IntroductionFrame {
                file_metadata,
                text_metadata,
                ..Default::default()
            }
        };

        let introduction = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::Introduction.into()),
                introduction: Some(intro_frame),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&introduction).await?;

        Ok(())
    }

    async fn process_consent(
        &mut self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if v1_frame.r#type() != sharing_nearby::v1_frame::FrameType::Response
            || v1_frame.connection_response.is_none()
        {
            return Err(anyhow!("Missing required fields"));
        }

        match v1_frame.connection_response.as_ref().unwrap().status() {
            sharing_nearby::connection_response_frame::Status::Accept => {
                info!("State is now State::SendingFiles");
                self.update_state(
                    |e| {
                        e.state = TransferState::SendingFiles;
                    },
                    true,
                )
                .await;
                if self.bwu_busy() {
                    info!("Waiting for the move to the phone's Wi-Fi to finish");
                    self.pending_send = true;
                } else if self.via_ble
                    && self.bwu.is_none()
                    && matches!(self.payload, OutboundPayload::Files(_))
                {
                    // The phone offers its fast link around now: give it a
                    // moment rather than starting over Bluetooth.
                    self.prime_chunk = Some(4096);
                    self.send_accepted().await?;
                    self.prime_chunk = None;
                    self.set_link(TransferLink::PreparingWifi).await;
                    self.pending_send = true;
                    self.send_after = Some(tokio::time::Instant::now() + Duration::from_secs(6));
                } else {
                    self.send_accepted().await?;
                }
            }
            sharing_nearby::connection_response_frame::Status::Reject
            | sharing_nearby::connection_response_frame::Status::NotEnoughSpace
            | sharing_nearby::connection_response_frame::Status::UnsupportedAttachmentType
            | sharing_nearby::connection_response_frame::Status::TimedOut => {
                warn!(
                    "Cannot process: consent denied: {:?}",
                    v1_frame.connection_response.as_ref().unwrap().status()
                );
                self.update_state(
                    |e| {
                        e.state = TransferState::Disconnected;
                    },
                    true,
                )
                .await;
                self.disconnection().await?;
                return Err(anyhow!(crate::errors::AppError::NotAnError));
            }
            sharing_nearby::connection_response_frame::Status::Unknown => {
                error!("Unknown consent type: aborting");
                self.update_state(
                    |e| {
                        e.state = TransferState::Disconnected;
                    },
                    true,
                )
                .await;
                self.disconnection().await?;
                return Err(anyhow!(crate::errors::AppError::NotAnError));
            }
        }

        Ok(())
    }

    /// The phone accepted: send the text or the files.
    async fn send_accepted(&mut self) -> Result<(), anyhow::Error> {
        // Handle sending Text
        if let Some(ref text_payload_info) = self.state.text_payload {
            let payload_id = text_payload_info.get_i64_value();

            if let OutboundPayload::Text { ref text, .. } = self.payload {
                let text_bytes = text.as_bytes().to_vec();
                let text_len = text_bytes.len() as i64;

                info!("Sending text payload, size: {}", text_len);

                let payload_header = PayloadHeader {
                    id: Some(payload_id),
                    r#type: Some(payload_header::PayloadType::Bytes.into()),
                    total_size: Some(text_len),
                    is_sensitive: Some(false),
                    ..Default::default()
                };

                // Send the text content
                let wrapper = location_nearby_connections::OfflineFrame {
                    version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
                    v1: Some(location_nearby_connections::V1Frame {
                        r#type: Some(
                            location_nearby_connections::v1_frame::FrameType::PayloadTransfer
                                .into(),
                        ),
                        payload_transfer: Some(PayloadTransferFrame {
                            packet_type: Some(PacketType::Data.into()),
                            payload_chunk: Some(PayloadChunk {
                                offset: Some(0),
                                flags: Some(0),
                                body: Some(text_bytes.clone()),
                            }),
                            payload_header: Some(payload_header.clone()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                };

                self.encrypt_and_send(&wrapper).await?;

                // Send lastChunk marker
                let wrapper = location_nearby_connections::OfflineFrame {
                    version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
                    v1: Some(location_nearby_connections::V1Frame {
                        r#type: Some(
                            location_nearby_connections::v1_frame::FrameType::PayloadTransfer
                                .into(),
                        ),
                        payload_transfer: Some(PayloadTransferFrame {
                            packet_type: Some(PacketType::Data.into()),
                            payload_chunk: Some(PayloadChunk {
                                offset: Some(text_len),
                                flags: Some(1), // lastChunk
                                body: Some(vec![]),
                            }),
                            payload_header: Some(payload_header),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                };

                self.encrypt_and_send(&wrapper).await?;

                // Update progress
                self.update_state(
                    |e| {
                        if let Some(tmd) = e.transfer_metadata.as_mut() {
                            tmd.ack_bytes = text_len as u64;
                        }
                    },
                    true,
                )
                .await;

                // Mark as finished
                info!("Text transfer finished");
                self.update_state(
                    |e| {
                        e.state = TransferState::Finished;
                    },
                    true,
                )
                .await;
                self.disconnection().await?;
                return Ok(());
            }
        }

        // Handle sending Files
        let ids: Vec<i64> = self.state.transferred_files.keys().cloned().collect();
        info!("We are sending: {:?}", ids);
        let mut ids_iter = ids.into_iter();

        // Loop through all files
        loop {
            let current = match ids_iter.next() {
                Some(i) => i,
                None => {
                    info!("All files have been transferred");
                    // "Sent" only means handed to the network: wait for the
                    // phone to take everything before the link (maybe the
                    // phone's own Wi-Fi) goes away.
                    // Don't say goodbye first: a Disconnection frame makes
                    // the phone drop data it hasn't written yet. It closes
                    // the connection itself once the file is saved.
                    if !self.wait_for_remote_close().await {
                        let _ = self.disconnection().await;
                    }
                    self.update_state(
                        |e| {
                            e.state = TransferState::Finished;
                        },
                        true,
                    )
                    .await;
                    return Err(anyhow!(crate::errors::AppError::NotAnError));
                }
            };

            // Loop until we reached end of file
            loop {
                // Since this task's runtime is blocked with the outer loop,
                // OutboundRequest::handle() will not be called again.
                // Thus, we need to check for cancellation here.
                match self.receiver.try_recv() {
                    Ok(channel_msg) => {
                        if channel_msg.id == self.state.id {
                            // TODO: if-let chains will be available in 1.88
                            if let channel::Message::Lib { action } = &channel_msg.msg {
                                debug!("outbound: got: {:?}", channel_msg);
                                match action {
                                    TransferAction::TransferCancel => {
                                        return self.cancelled().await;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Err(e) => {
                        match e {
                            TryRecvError::Empty => {}
                            e => {
                                error!("inbound: channel error: {}", e)
                            }
                        };
                    }
                };

                // Workaround to limit scope of the immutable borrow on self
                let (curr_state, buffer, bytes_read) = {
                    let curr_state = match self.state.transferred_files.get(&current) {
                        Some(s) => s,
                        None => break,
                    };

                    info!("> Currently sending {:?}", curr_state.file_url);
                    if curr_state.bytes_transferred == curr_state.total_size {
                        debug!("File {current} finished");
                        self.update_state(
                            |e| {
                                e.transferred_files.remove(&current);
                            },
                            false,
                        )
                        .await;
                        break;
                    }

                    if curr_state.file.is_none() {
                        warn!("File {current} is none");
                        break;
                    }

                    // Small blocks on Bluetooth, so Cancel is checked about
                    // every second. Big ones on Wi-Fi (direct or a network):
                    // the phone does some work for every block, and at 32 KB
                    // that capped a send over Packet's Wi-Fi at ~23 MB/s.
                    let on_wifi = matches!(
                        self.state.transfer_metadata.as_ref().and_then(|t| t.link.as_ref()),
                        Some(TransferLink::DirectWifi { .. })
                    );
                    let chunk = if self.via_ble && !on_wifi {
                        32 * 1024
                    } else {
                        512 * 1024
                    };
                    let mut buffer = vec![0u8; self.prime_chunk.unwrap_or(chunk)];
                    let bytes_read = curr_state.file.as_ref().unwrap().read(&mut buffer)?;

                    (
                        InternalFileInfo {
                            payload_id: curr_state.payload_id,
                            file_url: curr_state.file_url.clone(),
                            bytes_transferred: curr_state.bytes_transferred,
                            total_size: curr_state.total_size,
                            file: None,
                        },
                        buffer,
                        bytes_read,
                    )
                };

                let sending_buffer = buffer[..bytes_read].to_vec();
                info!(
                    "> File ready: {bytes_read} bytes && {} && left to send: {} with current offset: {}",
                    sending_buffer.len(),
                    curr_state.total_size - curr_state.bytes_transferred,
                    curr_state.bytes_transferred
                );

                let payload_header = PayloadHeader {
                    id: Some(current),
                    r#type: Some(payload_header::PayloadType::File.into()),
                    total_size: Some(curr_state.total_size),
                    is_sensitive: Some(false),
                    file_name: curr_state
                        .file_url
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned()),
                    ..Default::default()
                };

                let wrapper = location_nearby_connections::OfflineFrame {
                    version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
                    v1: Some(location_nearby_connections::V1Frame {
                        r#type: Some(
                            location_nearby_connections::v1_frame::FrameType::PayloadTransfer
                                .into(),
                        ),
                        payload_transfer: Some(PayloadTransferFrame {
                            packet_type: Some(PacketType::Data.into()),
                            payload_chunk: Some(PayloadChunk {
                                offset: Some(curr_state.bytes_transferred),
                                flags: Some(0),
                                body: Some(buffer[..bytes_read].to_vec()),
                            }),
                            payload_header: Some(payload_header.clone()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                };

                self.encrypt_and_send(&wrapper).await?;
                self.update_state(
                    |e| {
                        if let Some(mu) = e.transferred_files.get_mut(&current) {
                            mu.bytes_transferred += bytes_read as i64;
                        }

                        if let Some(tmd) = e.transfer_metadata.as_mut() {
                            tmd.ack_bytes += bytes_read as u64;
                        }
                    },
                    true,
                )
                .await;
                if !self.speed_checked {
                    self.check_send_speed().await;
                }

                // If we just sent the last bytes of the file, mark it as finished
                if curr_state.bytes_transferred + bytes_read as i64 == curr_state.total_size {
                    debug!(
                        "File {current} finished, curr offset: {} over total: {}",
                        curr_state.bytes_transferred + bytes_read as i64,
                        curr_state.total_size
                    );

                    let wrapper = location_nearby_connections::OfflineFrame {
                        version: Some(
                            location_nearby_connections::offline_frame::Version::V1.into(),
                        ),
                        v1: Some(location_nearby_connections::V1Frame {
                            r#type: Some(
                                location_nearby_connections::v1_frame::FrameType::PayloadTransfer
                                    .into(),
                            ),
                            payload_transfer: Some(PayloadTransferFrame {
                                packet_type: Some(PacketType::Data.into()),
                                payload_chunk: Some(PayloadChunk {
                                    offset: Some(curr_state.total_size),
                                    flags: Some(1), // lastChunk
                                    body: Some(vec![]),
                                }),
                                payload_header: Some(payload_header),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }),
                    };

                    self.encrypt_and_send(&wrapper).await?;
                    break;
                }

                if self.prime_chunk.take().is_some() {
                    info!("Sent the first {bytes_read} bytes; the rest follows on the fast link");
                    return Ok(());
                }
            }
        }

        Ok(())
    }

    /// Starts a Wi-Fi link the phone can join (RQS_BWU=hotspot: a hotspot
    /// run by NetworkManager; RQS_BWU=host: a Wi-Fi Direct group) and offers
    /// it with UPGRADE_PATH_AVAILABLE.
    #[allow(dead_code)]
    async fn start_bwu_host(&mut self, hotspot: bool) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            EventType, UpgradePathInfo, upgrade_path_info,
        };

        // Listen on IPv6 and IPv4 at once (Linux sockets accept IPv4 too
        // unless net.ipv6.bindv6only is set).
        let socket = tokio::net::TcpSocket::new_v6()?;
        socket.bind(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            0,
            0,
            0,
        )))?;
        let listener = socket.listen(1)?;
        let port = listener.local_addr()?.port();

        let mut mhz = 0;
        let (link, label, info): (Box<dyn Send + Sync>, String, UpgradePathInfo) = if hotspot {
            info!("BandwidthUpgrade: starting a hotspot");
            let h = super::hotspot::Hotspot::start().await?;
            mhz = h.frequency;
            let info = UpgradePathInfo {
                medium: Some(upgrade_path_info::Medium::WifiHotspot.into()),
                wifi_hotspot_credentials: Some(upgrade_path_info::WifiHotspotCredentials {
                    ssid: Some(h.ssid.clone()),
                    password: Some(h.password.clone()),
                    port: Some(port as i32),
                    gateway: Some(h.gateway.clone()),
                    frequency: Some(h.frequency),
                    ..Default::default()
                }),
                supports_disabling_encryption: Some(false),
                supports_client_introduction_ack: Some(true),
                ..Default::default()
            };
            let label = format!("hotspot {} ({} MHz, {})", h.ssid, h.frequency, h.iface);
            (Box::new(h), label, info)
        } else {
            info!("BandwidthUpgrade: starting a Wi-Fi Direct group");
            let g = super::wifi_direct::WifiDirectGroup::start().await?;
            let info = UpgradePathInfo {
                medium: Some(upgrade_path_info::Medium::WifiDirect.into()),
                wifi_direct_credentials: Some(upgrade_path_info::WifiDirectCredentials {
                    ssid: Some(g.ssid.clone()),
                    password: Some(g.passphrase.clone()),
                    port: Some(port as i32),
                    frequency: Some(g.frequency),
                    ip_v6_address: g.ipv6_link_local.map(|a| a.to_vec()),
                    ..Default::default()
                }),
                supports_disabling_encryption: Some(false),
                supports_client_introduction_ack: Some(true),
                ..Default::default()
            };
            let label = format!("Wi-Fi Direct {} ({} MHz)", g.ssid, g.frequency);
            (Box::new(g), label, info)
        };
        info!("BandwidthUpgrade: listening on port {port} for {label}");

        let frame = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
                        .into(),
                ),
                bandwidth_upgrade_negotiation: Some(
                    location_nearby_connections::BandwidthUpgradeNegotiationFrame {
                        event_type: Some(EventType::UpgradePathAvailable.into()),
                        upgrade_path_info: Some(info),
                        ..Default::default()
                    },
                ),
                ..Default::default()
            }),
        };

        self.bwu = Some(Box::new(BwuHost {
            _link: link,
            label,
            mhz,
            listener: Some(listener),
            join_deadline: tokio::time::Instant::now() + Duration::from_secs(20),
            new_socket: None,
            sent_last_write: false,
            got_last_write: false,
            sent_safe_to_close: false,
            got_safe_to_close: false,
            pending: Vec::new(),
        }));

        info!("BandwidthUpgrade: offering it to the phone (UPGRADE_PATH_AVAILABLE)");
        self.encrypt_and_send(&frame).await
    }

    /// The phone connected over Wi-Fi Direct: read its CLIENT_INTRODUCTION
    /// (sent unencrypted on the new channel), acknowledge it, then announce
    /// LAST_WRITE on the old channel.
    async fn on_bwu_connection(
        &mut self,
        mut stream: tokio::net::TcpStream,
    ) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;

        stream.set_nodelay(true)?;

        let mut len = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len)).await??;
        let len = u32::from_be_bytes(len) as usize;
        if len > SANE_FRAME_LENGTH as usize {
            return Err(anyhow!("introduction frame too large ({len})"));
        }
        let mut data = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut data)).await??;

        let frame = OfflineFrame::decode(&*data)?;
        let bwu = frame
            .v1
            .as_ref()
            .and_then(|v| v.bandwidth_upgrade_negotiation.as_ref())
            .ok_or_else(|| anyhow!("first frame on the new channel is not a BWU frame"))?;
        if bwu.event_type() != EventType::ClientIntroduction {
            return Err(anyhow!(
                "expected CLIENT_INTRODUCTION, got {:?}",
                bwu.event_type()
            ));
        }
        info!(
            "BandwidthUpgrade: CLIENT_INTRODUCTION {:?}",
            bwu.client_introduction
        );

        let ack = bwu_frame(EventType::ClientIntroductionAck);
        let ack = ack.encode_to_vec();
        stream.write_all(&(ack.len() as u32).to_be_bytes()).await?;
        stream.write_all(&ack).await?;
        stream.flush().await?;

        {
            let b = self
                .bwu
                .as_mut()
                .ok_or_else(|| anyhow!("no upgrade in progress"))?;
            b.listener = None;
            b.new_socket = Some(stream);
            b.sent_last_write = true;
        }
        info!("BandwidthUpgrade: sending LAST_WRITE_TO_PRIOR_CHANNEL on the old channel");
        self.encrypt_and_send(&bwu_frame(EventType::LastWriteToPriorChannel))
            .await?;
        self.bwu_progress().await
    }

    /// LAST_WRITE / SAFE_TO_CLOSE / UPGRADE_FAILURE from the phone.
    async fn on_bwu_negotiation(
        &mut self,
        v1_frame: &location_nearby_connections::V1Frame,
    ) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;

        let Some(frame) = v1_frame.bandwidth_upgrade_negotiation.as_ref() else {
            return Ok(());
        };
        if frame.event_type() == EventType::UpgradePathRequest {
            return self.on_phone_request(frame).await;
        }
        if frame.event_type() == EventType::UpgradePathAvailable {
            let r = self.on_phone_offer(frame);
            if self.bwu_join.is_some() {
                self.set_link(TransferLink::SwitchingToWifi).await;
            }
            return r;
        }
        if self.bwu.is_none() && self.bwu_join.is_some() {
            match frame.event_type() {
                EventType::LastWriteToPriorChannel => self.early_last_write = true,
                EventType::SafeToClosePriorChannel => self.early_safe_to_close = true,
                _ => {}
            }
            return Ok(());
        }
        let Some(b) = self.bwu.as_mut() else {
            return Ok(());
        };
        match frame.event_type() {
            EventType::LastWriteToPriorChannel => b.got_last_write = true,
            EventType::SafeToClosePriorChannel => b.got_safe_to_close = true,
            EventType::UpgradeFailure => {
                warn!(
                    "BandwidthUpgrade: the phone reported UPGRADE_FAILURE, staying on the current connection"
                );
                self.bwu = None;
                return Ok(());
            }
            _ => return Ok(()),
        }
        self.bwu_progress().await
    }

    /// Moves the close handshake forward, and switches to the new channel once
    /// both sides are done with the old one. Frames on the old channel use up
    /// sequence numbers, so it must be drained before reading the new one.
    async fn bwu_progress(&mut self) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;

        let Some(b) = self.bwu.as_mut() else {
            return Ok(());
        };
        if b.sent_last_write && b.got_last_write && !b.sent_safe_to_close {
            b.sent_safe_to_close = true;
            info!("BandwidthUpgrade: sending SAFE_TO_CLOSE_PRIOR_CHANNEL");
            self.encrypt_and_send(&bwu_frame(EventType::SafeToClosePriorChannel))
                .await?;
        }

        let Some(b) = self.bwu.as_mut() else {
            return Ok(());
        };
        if b.sent_safe_to_close && b.got_safe_to_close {
            if let Some(new_socket) = b.new_socket.take() {
                // Like Nearby: say goodbye on the old channel with an
                // unencrypted DISCONNECTION frame. The phone waits to read
                // one frame on the old channel before it closes it and
                // resumes sending on the new one.
                let bye = location_nearby_connections::OfflineFrame {
                    version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
                    v1: Some(location_nearby_connections::V1Frame {
                        r#type: Some(
                            location_nearby_connections::v1_frame::FrameType::Disconnection.into(),
                        ),
                        disconnection: Some(location_nearby_connections::DisconnectionFrame {
                            request_safe_to_disconnect: Some(false),
                            ack_safe_to_disconnect: Some(false),
                        }),
                        ..Default::default()
                    }),
                };
                if let Err(e) = self.send_frame(bye.encode_to_vec()).await {
                    debug!("BandwidthUpgrade: DISCONNECTION on the old channel: {e}");
                }
                let _ = self.socket.flush().await;
                // Read the phone's own DISCONNECTION (or the close) so ours
                // gets delivered before the old channel goes away.
                let mut buf = [0u8; 512];
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), self.socket.read(&mut buf)).await;

                info!("BandwidthUpgrade: switched to {}", b_label(&self.bwu));
                let mhz = self.bwu.as_ref().map_or(0, |b| b.mhz);
                self.set_link(TransferLink::DirectWifi { mhz }).await;

                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    self.wifi_fd = Some(new_socket.as_raw_fd());
                }
                self.wifi_since = Some(tokio::time::Instant::now());
                let mut old = std::mem::replace(&mut self.socket, Box::new(new_socket));
                self.header_len = 0;
                self.plain_frames = self.phone_plain;
                let _ = old.shutdown().await;
                drop(old);
                let pending = self
                    .bwu
                    .as_mut()
                    .map(|b| std::mem::take(&mut b.pending))
                    .unwrap_or_default();
                for frame in pending {
                    self.encrypt_and_send(&frame).await?;
                }
            }
        }
        Ok(())
    }

    /// The phone asks us to start the move to a faster link instead of
    /// offering one itself (UPGRADE_PATH_REQUEST): it does this when it
    /// can't take connections, e.g. Quick Share isn't open on it. With the
    /// phone on Packet's own Wi-Fi, offer a connection to us there; the
    /// phone connects out to it, which it always can.
    async fn on_phone_request(
        &mut self,
        frame: &location_nearby_connections::BandwidthUpgradeNegotiationFrame,
    ) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            EventType, UpgradePathInfo, upgrade_path_info,
        };

        let request = frame
            .upgrade_path_info
            .as_ref()
            .and_then(|p| p.upgrade_path_request.as_ref());
        info!("BandwidthUpgrade: the phone asks us to start the move: {request:?}");
        if self.bwu.is_some() || self.bwu_join.is_some() {
            info!("BandwidthUpgrade: already moving, ignoring the request");
            return Ok(());
        }
        let Some(w) = super::hotspot::packet_wifi_info() else {
            info!("BandwidthUpgrade: Packet's Wi-Fi isn't on, nothing to offer");
            return Ok(());
        };
        let takes_lan = request
            .is_none_or(|r| r.mediums.is_empty() || r.mediums.contains(&(Medium::WifiLan as i32)));
        if !takes_lan {
            info!(
                "BandwidthUpgrade: the phone doesn't ask for the local network, nothing to offer"
            );
            return Ok(());
        }
        let ip = std::net::Ipv4Addr::from(w.ip);
        if ip.is_unspecified() {
            info!("BandwidthUpgrade: no address on Packet's Wi-Fi, nothing to offer");
            return Ok(());
        }
        let listener = match tokio::net::TcpListener::bind((ip, 0)).await {
            Ok(l) => l,
            Err(e) => {
                warn!("BandwidthUpgrade: can't listen on Packet's Wi-Fi ({ip}): {e}");
                return Ok(());
            }
        };
        let port = listener.local_addr()?.port();

        let info = UpgradePathInfo {
            medium: Some(Medium::WifiLan.into()),
            wifi_lan_socket: Some(upgrade_path_info::WifiLanSocket {
                ip_address: Some(w.ip.to_vec()),
                wifi_port: Some(port as i32),
                ..Default::default()
            }),
            supports_disabling_encryption: Some(false),
            supports_client_introduction_ack: Some(true),
            ..Default::default()
        };
        let offer = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
                        .into(),
                ),
                bandwidth_upgrade_negotiation: Some(
                    location_nearby_connections::BandwidthUpgradeNegotiationFrame {
                        event_type: Some(EventType::UpgradePathAvailable.into()),
                        upgrade_path_info: Some(info),
                        ..Default::default()
                    },
                ),
                ..Default::default()
            }),
        };

        self.bwu = Some(Box::new(BwuHost {
            _link: Box::new(()),
            label: format!("Packet's Wi-Fi ({} MHz)", w.mhz),
            mhz: w.mhz,
            listener: Some(listener),
            join_deadline: tokio::time::Instant::now() + Duration::from_secs(20),
            new_socket: None,
            sent_last_write: false,
            got_last_write: false,
            sent_safe_to_close: false,
            got_safe_to_close: false,
            pending: Vec::new(),
        }));
        // The fast link is on its way: don't start over Bluetooth meanwhile.
        self.send_after = None;
        self.set_link(TransferLink::PreparingWifi).await;
        info!("BandwidthUpgrade: offering Packet's Wi-Fi at {ip}:{port} (UPGRADE_PATH_AVAILABLE)");
        self.encrypt_and_send(&offer).await
    }

    /// The phone (receiving, so hosting the fast link) offers its network:
    /// join it in the background.
    fn on_phone_offer(
        &mut self,
        frame: &location_nearby_connections::BandwidthUpgradeNegotiationFrame,
    ) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::Medium as M;

        let Some(path) = frame.upgrade_path_info.as_ref() else {
            return Ok(());
        };
        self.phone_plain = path.supports_disabling_encryption();
        info!("BandwidthUpgrade: the phone drops the extra encryption on the fast link: {}", self.phone_plain);
        if self.bwu.is_some() || self.bwu_join.is_some() {
            info!("BandwidthUpgrade: already moving, ignoring another offer");
            return Ok(());
        }
        if path.medium() == M::WifiLan {
            let Some(c) = path.wifi_lan_socket.as_ref() else {
                return Ok(());
            };
            let ip = c.ip_address();
            if ip.len() != 4 {
                info!(
                    "BandwidthUpgrade: the phone offers the local network at an address we can't use"
                );
                return Ok(());
            }
            let addr = std::net::SocketAddr::from((
                std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
                c.wifi_port() as u16,
            ));
            info!("BandwidthUpgrade: the phone offers the local network at {addr}");
            self.send_after = None;
            let endpoint_id = String::from_utf8_lossy(&self.endpoint_id).to_string();
            let wants_ack = path.supports_client_introduction_ack();
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.bwu_join = Some(rx);
            tokio::spawn(async move {
                let result = async {
                    let stream = connect_and_introduce(addr, endpoint_id, wants_ack).await?;
                    Ok::<JoinedLink, anyhow::Error>(JoinedLink {
                        link: None,
                        stream,
                        label: format!("the local network ({addr})"),
                        mhz: 0,
                        radar: false,
                    })
                }
                .await;
                let _ = tx.send(result);
            });
            return Ok(());
        }
        let (ssid, password, port, gateway, mhz) = match path.medium() {
            M::WifiHotspot => {
                let Some(c) = path.wifi_hotspot_credentials.as_ref() else {
                    return Ok(());
                };
                (
                    c.ssid().to_string(),
                    c.password().to_string(),
                    c.port(),
                    c.gateway().to_string(),
                    c.frequency(),
                )
            }
            // A Wi-Fi Direct group owner also takes plain Wi-Fi clients.
            M::WifiDirect => {
                let Some(c) = path.wifi_direct_credentials.as_ref() else {
                    return Ok(());
                };
                (
                    c.ssid().to_string(),
                    c.password().to_string(),
                    c.port(),
                    c.gateway().to_string(),
                    c.frequency(),
                )
            }
            other => {
                info!("BandwidthUpgrade: the phone offers {other:?}, which we can't join");
                return Ok(());
            }
        };
        info!(
            "BandwidthUpgrade: the phone offers {:?} {ssid} ({mhz} MHz, port {port}, gateway {gateway})",
            path.medium()
        );
        // An offer came: no need to wait for one any more.
        self.send_after = None;

        let endpoint_id = String::from_utf8_lossy(&self.endpoint_id).to_string();
        let wants_ack = path.supports_client_introduction_ack();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.bwu_join = Some(rx);
        tokio::spawn(async move {
            let result = async {
                // Before joining takes us off it: is the Wi-Fi here on a
                // radar channel? Tells a slow send's likely cause later.
                let radar = wifi_radar_channel().await.is_some();
                let link = super::phone_link::PhoneLink::join(&ssid, &password, mhz).await?;
                let ip: std::net::Ipv4Addr = match gateway.parse() {
                    Ok(ip) if ip != std::net::Ipv4Addr::UNSPECIFIED => ip,
                    _ => link
                        .gateway()
                        .await
                        .ok_or_else(|| anyhow!("no address for the phone on its network"))?,
                };
                let addr = std::net::SocketAddr::from((ip, port as u16));
                let stream = connect_and_introduce(addr, endpoint_id, wants_ack).await?;
                Ok::<JoinedLink, anyhow::Error>(JoinedLink {
                    link: Some(link),
                    stream,
                    label: format!("the phone's Wi-Fi {ssid} ({mhz} MHz)"),
                    mhz,
                    radar,
                })
            }
            .await;
            let _ = tx.send(result);
        });
        Ok(())
    }

    /// Joined the phone's network: close the Bluetooth channel the same way
    /// as when the phone joins ours.
    async fn on_joined(&mut self, j: JoinedLink) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType;

        self.radar_here = j.radar;
        self.bwu = Some(Box::new(BwuHost {
            _link: Box::new(j.link),
            label: j.label,
            mhz: j.mhz,
            listener: None,
            join_deadline: tokio::time::Instant::now(),
            new_socket: Some(j.stream),
            sent_last_write: true,
            got_last_write: std::mem::take(&mut self.early_last_write),
            sent_safe_to_close: false,
            got_safe_to_close: std::mem::take(&mut self.early_safe_to_close),
            pending: Vec::new(),
        }));
        info!("BandwidthUpgrade: sending LAST_WRITE_TO_PRIOR_CHANNEL on the old channel");
        self.encrypt_and_send(&bwu_frame(EventType::LastWriteToPriorChannel))
            .await?;
        self.bwu_progress().await
    }

    /// Waits (up to 20 s) for the phone to close the connection, which it
    /// does once it has read everything, including our DISCONNECTION frame.
    async fn wait_for_remote_close(&mut self) -> bool {
        let _ = self.socket.flush().await;
        let started = std::time::Instant::now();
        // Keep reading (and answering keep-alives) so we see what the phone
        // says about the file; it closes the connection once it's saved.
        let closed = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let mut len = [0u8; 4];
                if stream_read_exact(&mut self.socket, &mut len).await.is_err() {
                    break;
                }
                let n = u32::from_be_bytes(len) as usize;
                if n > SANE_FRAME_LENGTH as usize {
                    break;
                }
                let mut data = vec![0u8; n];
                if stream_read_exact(&mut self.socket, &mut data).await.is_err() {
                    break;
                }
                match self.decrypt_offline(&data).await {
                    Ok(f) => self.log_after_send(f).await,
                    Err(e) => info!("After the file, unreadable frame: {e}"),
                }
            }
        })
        .await
        .is_ok();
        info!(
            "The phone {} after {:.1}s",
            if closed {
                "closed the connection"
            } else {
                "kept the connection open"
            },
            started.elapsed().as_secs_f32()
        );
        closed
    }

    /// Decrypt one frame without acting on it (used after the file is sent).
    async fn decrypt_offline(
        &mut self,
        data: &[u8],
    ) -> Result<location_nearby_connections::OfflineFrame, anyhow::Error> {
        if self.plain_frames {
            return Ok(location_nearby_connections::OfflineFrame::decode(data)?);
        }
        let smsg = SecureMessage::decode(data)?;
        let mut hmac = HmacSha256::new_from_slice(self.state.recv_hmac_key.as_ref().unwrap())?;
        hmac.update(&smsg.header_and_body);
        if !hmac
            .finalize()
            .into_bytes()
            .as_slice()
            .eq(smsg.signature.as_slice())
        {
            return Err(anyhow!("hmac!=signature"));
        }
        let header_and_body = HeaderAndBody::decode(&*smsg.header_and_body)?;
        let key = self.state.decrypt_key.as_ref().unwrap();
        let mut cipher = Cipher::new_256(key[..AES_256_KEY_LEN].try_into()?);
        cipher.set_auto_padding(true);
        let decrypted = cipher.cbc_decrypt(header_and_body.header.iv(), &header_and_body.body);
        let d2d_msg = DeviceToDeviceMessage::decode(&*decrypted)?;
        let _ = self.get_client_seq_inc().await;
        Ok(location_nearby_connections::OfflineFrame::decode(
            d2d_msg.message(),
        )?)
    }

    async fn log_after_send(&mut self, offline: location_nearby_connections::OfflineFrame) {
        let Some(v1) = offline.v1.as_ref() else {
            return;
        };
        use location_nearby_connections::v1_frame::FrameType;
        match v1.r#type() {
            FrameType::KeepAlive => {
                let _ = self.send_keepalive(true).await;
            }
            FrameType::PayloadTransfer => {
                let pt = v1.payload_transfer.as_ref();
                let body = pt
                    .and_then(|p| p.payload_chunk.as_ref())
                    .and_then(|c| c.body.as_ref());
                match body.map(|b| sharing_nearby::Frame::decode(b.as_slice())) {
                    Some(Ok(f)) => info!("The phone says: {:?}", f.v1),
                    _ => info!("The phone sent a payload frame: {:?}", pt),
                }
            }
            t => info!("The phone sent {:?}: {:?}", t, v1),
        }
    }

    async fn disconnection(&mut self) -> Result<(), anyhow::Error> {
        let frame = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::Disconnection.into(),
                ),
                disconnection: Some(location_nearby_connections::DisconnectionFrame {
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        if self.state.encryption_done {
            self.encrypt_and_send(&frame).await
        } else {
            self.send_frame(frame.encode_to_vec()).await
        }
    }

    async fn finalize_key_exchange(
        &mut self,
        raw_peer_key: GenericPublicKey,
    ) -> Result<(), anyhow::Error> {
        let peer_p256_key = raw_peer_key
            .ec_p256_public_key
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        // The phone sends each coordinate as a big-endian integer: 33 bytes
        // when the top bit is set (a leading 0 for the sign), but fewer than
        // 32 when it starts with zero bytes (about 1 in 128 handshakes).
        // Exactly 32 bytes each: cut the sign byte, pad the short ones.
        fn coord32(v: &[u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            let v = &v[v.len().saturating_sub(32)..];
            out[32 - v.len()..].copy_from_slice(v);
            out
        }
        let mut bytes = vec![0x04];
        bytes.extend_from_slice(&coord32(&peer_p256_key.x));
        bytes.extend_from_slice(&coord32(&peer_p256_key.y));

        let encoded_point = EncodedPoint::from_bytes(bytes)?;
        let peer_key = Option::<PublicKey>::from(PublicKey::from_encoded_point(&encoded_point))
            .ok_or_else(|| anyhow!("the phone's key isn't a valid P-256 point"))?;
        let priv_key = self.state.private_key.as_ref().unwrap();

        let dhs = diffie_hellman(priv_key.to_nonzero_scalar(), peer_key.as_affine());
        let derived_secret = Sha256::digest(dhs.raw_secret_bytes());

        let mut ukey_info: Vec<u8> = vec![];
        ukey_info.extend_from_slice(self.state.client_init_msg_data.as_ref().unwrap());
        ukey_info.extend_from_slice(self.state.server_init_data.as_ref().unwrap());

        let auth_label = "UKEY2 v1 auth".as_bytes();
        let next_label = "UKEY2 v1 next".as_bytes();

        let auth_string = hkdf_extract_expand(auth_label, &derived_secret, &ukey_info, 32)?;
        let next_secret = hkdf_extract_expand(next_label, &derived_secret, &ukey_info, 32)?;

        let salt_hex = "82AA55A0D397F88346CA1CEE8D3909B95F13FA7DEB1D4AB38376B8256DA85510";
        let salt =
            hex::decode(salt_hex).map_err(|e| anyhow!("Failed to decode salt_hex: {}", e))?;

        let d2d_client = hkdf_extract_expand(&salt, &next_secret, "client".as_bytes(), 32)?;
        let d2d_server = hkdf_extract_expand(&salt, &next_secret, "server".as_bytes(), 32)?;

        let key_salt_hex = "BF9D2A53C63616D75DB0A7165B91C1EF73E537F2427405FA23610A4BE657642E";
        let key_salt = hex::decode(key_salt_hex)
            .map_err(|e| anyhow!("Failed to decode key_salt_hex: {}", e))?;

        let client_key = hkdf_extract_expand(&key_salt, &d2d_client, "ENC:2".as_bytes(), 32)?;
        let client_hmac_key = hkdf_extract_expand(&key_salt, &d2d_client, "SIG:1".as_bytes(), 32)?;
        let server_key = hkdf_extract_expand(&key_salt, &d2d_server, "ENC:2".as_bytes(), 32)?;
        let server_hmac_key = hkdf_extract_expand(&key_salt, &d2d_server, "SIG:1".as_bytes(), 32)?;

        self.update_state(
            |e| {
                e.decrypt_key = Some(server_key);
                e.recv_hmac_key = Some(server_hmac_key);
                e.encrypt_key = Some(client_key);
                e.send_hmac_key = Some(client_hmac_key);
                e.pin_code = Some(to_four_digit_string(&auth_string));
                e.encryption_done = true;

                if let Some(ref mut tm) = e.transfer_metadata {
                    tm.pin_code = Some(to_four_digit_string(&auth_string));
                }
            },
            true,
        )
        .await;

        info!("Pin code: {:?}", self.state.pin_code);

        Ok(())
    }

    async fn send_ukey2_alert(&mut self, atype: AlertType) -> Result<(), anyhow::Error> {
        let alert = Ukey2Alert {
            r#type: Some(atype.into()),
            error_message: None,
        };

        let data = Ukey2Message {
            message_type: Some(atype.into()),
            message_data: Some(alert.encode_to_vec()),
        };

        self.send_frame(data.encode_to_vec()).await
    }

    async fn send_encrypted_frame(
        &mut self,
        frame: &sharing_nearby::Frame,
    ) -> Result<(), anyhow::Error> {
        let frame_data = frame.encode_to_vec();
        let body_size = frame_data.len();

        let payload_header = PayloadHeader {
            id: Some(rand::rng().random_range(i64::MIN..i64::MAX)),
            r#type: Some(payload_header::PayloadType::Bytes.into()),
            total_size: Some(body_size as i64),
            is_sensitive: Some(false),
            ..Default::default()
        };

        let transfer = PayloadTransferFrame {
            packet_type: Some(PacketType::Data.into()),
            payload_chunk: Some(PayloadChunk {
                offset: Some(0),
                flags: Some(0),
                body: Some(frame_data),
            }),
            payload_header: Some(payload_header.clone()),
            ..Default::default()
        };

        let wrapper = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::PayloadTransfer.into(),
                ),
                payload_transfer: Some(transfer),
                ..Default::default()
            }),
        };

        // Encrypt and send offline
        self.encrypt_and_send(&wrapper).await?;

        // Send lastChunk
        let transfer = PayloadTransferFrame {
            packet_type: Some(PacketType::Data.into()),
            payload_chunk: Some(PayloadChunk {
                offset: Some(body_size as i64),
                flags: Some(1), // lastChunk
                body: Some(vec![]),
            }),
            payload_header: Some(payload_header),
            ..Default::default()
        };

        let wrapper = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::PayloadTransfer.into(),
                ),
                payload_transfer: Some(transfer),
                ..Default::default()
            }),
        };

        // Encrypt and send offline
        self.encrypt_and_send(&wrapper).await?;

        Ok(())
    }

    async fn encrypt_and_send(&mut self, frame: &OfflineFrame) -> Result<(), anyhow::Error> {
        let is_bwu = frame.v1.as_ref().is_some_and(|v| {
            v.r#type()
                == location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
        });
        if let Some(b) = self.bwu.as_mut() {
            if b.sent_last_write && b.new_socket.is_some() && !is_bwu {
                b.pending.push(frame.clone());
                return Ok(());
            }
        }
        if self.plain_frames {
            return self.send_frame(frame.encode_to_vec()).await;
        }
        let d2d_msg = DeviceToDeviceMessage {
            sequence_number: Some(self.get_server_seq_inc().await),
            message: Some(frame.encode_to_vec()),
        };

        let key = self.state.encrypt_key.as_ref().unwrap();
        let msg_data = d2d_msg.encode_to_vec();
        let iv = gen_random(16);

        let mut cipher = Cipher::new_256(&key[..AES_256_KEY_LEN].try_into().unwrap());
        cipher.set_auto_padding(true);
        let encrypted = cipher.cbc_encrypt(&iv, &msg_data);

        let hb = HeaderAndBody {
            body: encrypted,
            header: Header {
                encryption_scheme: EncScheme::Aes256Cbc.into(),
                signature_scheme: SigScheme::HmacSha256.into(),
                iv: Some(iv),
                public_metadata: Some(
                    GcmMetadata {
                        r#type: Type::DeviceToDeviceMessage.into(),
                        version: Some(1),
                    }
                    .encode_to_vec(),
                ),
                ..Default::default()
            },
        };

        let mut hmac = HmacSha256::new_from_slice(self.state.send_hmac_key.as_ref().unwrap())?;
        hmac.update(&hb.encode_to_vec());
        let result = hmac.finalize();

        let smsg = SecureMessage {
            header_and_body: hb.encode_to_vec(),
            signature: result.into_bytes().to_vec(),
        };

        self.send_frame(smsg.encode_to_vec()).await?;

        Ok(())
    }

    async fn send_keepalive(&mut self, ack: bool) -> Result<(), anyhow::Error> {
        let ack_frame = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(location_nearby_connections::v1_frame::FrameType::KeepAlive.into()),
                keep_alive: Some(KeepAliveFrame { ack: Some(ack) }),
                ..Default::default()
            }),
        };

        if self.state.encryption_done {
            self.encrypt_and_send(&ack_frame).await
        } else {
            self.send_frame(ack_frame.encode_to_vec()).await
        }
    }

    async fn send_frame(&mut self, data: Vec<u8>) -> Result<(), anyhow::Error> {
        let length = data.len();

        // Prepare length prefix in big-endian format
        let length_bytes = [
            (length >> 24) as u8,
            (length >> 16) as u8,
            (length >> 8) as u8,
            length as u8,
        ];

        let mut prefixed_length = Vec::with_capacity(length + 4);
        prefixed_length.extend_from_slice(&length_bytes);
        prefixed_length.extend_from_slice(&data);

        self.socket.write_all(&prefixed_length).await?;
        self.socket.flush().await?;

        Ok(())
    }

    async fn get_server_seq_inc(&mut self) -> i32 {
        self.update_state(
            |e| {
                e.server_seq += 1;
            },
            false,
        )
        .await;

        self.state.server_seq
    }

    async fn get_client_seq_inc(&mut self) -> i32 {
        self.update_state(
            |e| {
                e.client_seq += 1;
            },
            false,
        )
        .await;

        self.state.client_seq
    }

    /// Once, 10 s into sending on direct Wi-Fi: is it far below normal (tens
    /// of MB/s), and if so, why. The app hears it through the transfer's
    /// metadata and tells the user what helps.
    async fn check_send_speed(&mut self) {
        let (Some(fd), Some(since)) = (self.wifi_fd, self.wifi_since) else {
            return;
        };
        let secs = since.elapsed().as_secs_f64();
        if secs < 10.0 {
            return;
        }
        self.speed_checked = true;
        let Some(s) = tcp_stats(fd) else {
            info!("Sending: no speed numbers for the direct Wi-Fi connection");
            return;
        };
        let rate = s.bytes_acked as f64 / secs;
        let held_pct = (s.rwnd_limited_us * 100).checked_div(s.busy_us).unwrap_or(0);
        info!(
            "Sending: {:.1} MB/s on direct Wi-Fi; the phone takes {} KB at a time, held us back {held_pct}% of the time, round trip {:.1} ms",
            rate / 1e6,
            s.snd_wnd / 1024,
            s.rtt_us as f64 / 1000.0
        );
        let left = self
            .state
            .transfer_metadata
            .as_ref()
            .map_or(0, |m| m.total_bytes.saturating_sub(m.ack_bytes));
        let secs_left = (left as f64 / rate.max(1.0)) as u64;
        // Normal is 30-60 MB/s, 2-8 MB/s when something's wrong. Not worth
        // a word when it's done within half a minute anyway.
        if rate >= 15e6 || secs_left < 30 {
            return;
        }
        // A phone with tiny network buffers lets only a few KB through at a
        // time and makes us wait for it nearly all the time; otherwise the
        // link itself is slow.
        let cause = if s.snd_wnd > 0 && s.snd_wnd < 128 * 1024 && (held_pct >= 50 || s.busy_us == 0) {
            SlowCause::PhoneWeakSignal
        } else if self.radar_here {
            SlowCause::PhoneOnRadarWifi
        } else {
            SlowCause::SlowLink
        };
        info!("Sending slowly: {cause:?}, about {secs_left} s left");
        self.update_state(
            |e| {
                if let Some(m) = e.transfer_metadata.as_mut() {
                    m.slow = Some(SlowSend { cause, secs_left });
                }
            },
            true,
        )
        .await;
    }

    /// The send was cancelled: says goodbye, leaves the phone's network (or
    /// stops our hotspot) and only then tells the UI, so whatever comes next
    /// (Packet's own Wi-Fi) finds the Wi-Fi free. Ends the send.
    async fn cancelled(&mut self) -> Result<(), anyhow::Error> {
        let _ = self.disconnection().await;
        if let Some(bwu) = self.bwu.take() {
            let link = bwu._link;
            let _ = tokio::task::spawn_blocking(move || drop(link)).await;
        }
        self.update_state(
            |e| {
                e.state = TransferState::Cancelled;
            },
            true,
        )
        .await;
        Err(anyhow!(crate::errors::AppError::NotAnError))
    }

    /// Tells the UI what the connection is doing, so a send that waits for
    /// the fast link doesn't look stuck.
    async fn set_link(&mut self, link: TransferLink) {
        self.update_state(
            |e| {
                if let Some(t) = e.transfer_metadata.as_mut() {
                    t.link = Some(link);
                }
            },
            true,
        )
        .await;
    }

    async fn update_state<F>(&mut self, f: F, inform: bool)
    where
        F: FnOnce(&mut InnerState),
    {
        f(&mut self.state);

        if !inform {
            return;
        }

        let _ = self.sender.send(ChannelMessage {
            id: self.state.id.clone(),
            msg: channel::Message::Client(MessageClient {
                kind: TransferKind::Outbound,
                state: Some(self.state.state.clone()),
                metadata: self.state.transfer_metadata.clone(),
            }),
        });
        // Add a small sleep timer to allow the Tokio runtime to have
        // some spare time to process channel's message. Otherwise it
        // get spammed by new requests. Currently set to 10 micro secs.
        tokio::time::sleep(SANITY_DURATION).await;
    }
}

/// Connects to the phone on the new link and sends CLIENT_INTRODUCTION
/// (unencrypted), then reads its ACK if the phone sends one.
async fn connect_and_introduce(
    addr: std::net::SocketAddr,
    endpoint_id: String,
    wants_ack: bool,
) -> Result<tokio::net::TcpStream, anyhow::Error> {
    let mut stream = None;
    for _ in 0..10 {
        match tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
            .await
        {
            Ok(Ok(s)) => {
                stream = Some(s);
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
    let mut stream = stream.ok_or_else(|| anyhow!("couldn't connect to the phone at {addr}"))?;
    stream.set_nodelay(true)?;
    info!("BandwidthUpgrade: connected to the phone at {addr}");

    use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
        ClientIntroduction, EventType,
    };
    let intro = location_nearby_connections::OfflineFrame {
        version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
        v1: Some(location_nearby_connections::V1Frame {
            r#type: Some(
                location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
                    .into(),
            ),
            bandwidth_upgrade_negotiation: Some(
                location_nearby_connections::BandwidthUpgradeNegotiationFrame {
                    event_type: Some(EventType::ClientIntroduction.into()),
                    client_introduction: Some(ClientIntroduction {
                        endpoint_id: Some(endpoint_id.clone()),
                        supports_disabling_encryption: Some(false),
                        last_endpoint_id: Some(endpoint_id),
                    }),
                    ..Default::default()
                },
            ),
            ..Default::default()
        }),
    }
    .encode_to_vec();
    stream
        .write_all(&(intro.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&intro).await?;
    stream.flush().await?;
    if wants_ack {
        let mut len = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len)).await??;
        let len = u32::from_be_bytes(len) as usize;
        if len > SANE_FRAME_LENGTH as usize {
            return Err(anyhow!("introduction ack too large ({len})"));
        }
        let mut data = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut data)).await??;
        info!("BandwidthUpgrade: the phone acknowledged the introduction");
    }
    Ok(stream)
}

/// Channels (MHz) our Wi-Fi can join: 5 GHz without radar checks first,
/// then 2.4 GHz.
const CLIENT_CHANNELS: [i32; 20] = [
    5745, 5765, 5785, 5805, 5825, 5180, 5200, 5220, 5240, 2412, 2417, 2422, 2427, 2432, 2437, 2442,
    2447, 2452, 2457, 2462,
];

const CHANNELS_2_4: [i32; 11] = [
    2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462,
];

/// The kernel's numbers for a TCP connection we send on (TCP_INFO).
struct TcpStats {
    /// How much the phone lets us send before it confirms (its window).
    snd_wnd: u32,
    rtt_us: u32,
    /// Time spent sending, and the part of it the phone's window held us back.
    busy_us: u64,
    rwnd_limited_us: u64,
    bytes_acked: u64,
}

#[cfg(target_os = "linux")]
fn tcp_stats(fd: i32) -> Option<TcpStats> {
    // struct tcp_info from <linux/tcp.h>; snd_wnd came with Linux 5.4.
    let mut buf = [0u8; 256];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: fd is the open socket `self.socket` owns, buf and len are ours.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if r != 0 || (len as usize) < 232 {
        return None;
    }
    let u32_at = |o: usize| u32::from_ne_bytes(buf[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_ne_bytes(buf[o..o + 8].try_into().unwrap());
    Some(TcpStats {
        rtt_us: u32_at(68),
        bytes_acked: u64_at(120),
        busy_us: u64_at(168),
        rwnd_limited_us: u64_at(176),
        snd_wnd: u32_at(228),
    })
}

#[cfg(not(target_os = "linux"))]
fn tcp_stats(_fd: i32) -> Option<TcpStats> {
    None
}

/// The laptop's Wi-Fi frequency (MHz) and network name, if it's on a radar
/// (DFS) channel.
///
/// A phone on such a network can't put its direct link on the same channel
/// (phone makers don't allow it there), so its radio switches between its
/// Wi-Fi and the transfer: much slower. Laptop and phone are usually on the
/// same network, so the laptop's channel is a good guess for the phone's.
pub async fn wifi_radar_channel() -> Option<(i32, String)> {
    let iface = super::wifi_direct::wireless_iface()?;
    let out = super::wifi_direct::run(&[
        "nmcli", "-t", "-f", "IN-USE,FREQ,SSID", "device", "wifi", "list", "--rescan", "no",
        "ifname", &iface,
    ])
    .await
    .ok()?;
    // "*:5560 MHz:eduroam", with ":" and "\" in the name escaped by "\".
    let (freq, ssid) = out.lines().find_map(|l| l.strip_prefix("*:")?.split_once(':'))?;
    let mhz: i32 = freq.split_whitespace().next()?.parse().ok()?;
    let ssid = ssid.replace("\\:", ":").replace("\\\\", "\\");
    (5250..=5730).contains(&mhz).then_some((mhz, ssid))
}

/// `over_2g`: tell the phone we only do 2.4 GHz, so it puts the transfer
/// there (the other band from its radar-channel Wi-Fi: no switching).
fn our_medium_metadata(
    over_2g: bool,
    lan: Option<&super::hotspot::PacketWifiInfo>,
) -> location_nearby_connections::MediumMetadata {
    let channels = if over_2g {
        CHANNELS_2_4.to_vec()
    } else {
        CLIENT_CHANNELS.to_vec()
    };
    use location_nearby_connections::{
        AvailableChannels, MediumMetadata, MediumRole, WifiDirectCliUsableChannels,
        WifiHotspotStaUsableChannels, medium_metadata::WifiDirectAuthType,
    };
    MediumMetadata {
        supports_5_ghz: Some(!over_2g),
        supports_6_ghz: Some(false),
        mobile_radio: Some(false),
        available_channels: Some(AvailableChannels {
            channels: channels.clone(),
        }),
        wifi_direct_cli_usable_channels: Some(WifiDirectCliUsableChannels {
            channels: channels.clone(),
        }),
        wifi_hotspot_sta_usable_channels: Some(WifiHotspotStaUsableChannels { channels }),
        medium_role: Some(MediumRole {
            support_wifi_direct_group_owner: Some(false),
            support_wifi_direct_group_client: Some(true),
            support_wifi_hotspot_host: Some(false),
            support_wifi_hotspot_client: Some(true),
            ..Default::default()
        }),
        supported_wifi_direct_auth_types: vec![WifiDirectAuthType::WifiDirectWithPassword.into()],
        // On Packet's own Wi-Fi: the network we share with the phone.
        bssid: lan.map(|l| l.bssid.clone()),
        ip_address: lan.map(|l| l.ip.to_vec()),
        ap_frequency: lan.map(|l| l.mhz),
        ..Default::default()
    }
}
