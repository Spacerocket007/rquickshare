use std::fs::File;

use crate::hdl::info::TransferLink;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, anyhow};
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
use tokio::sync::broadcast::{Receiver, Sender};

use super::{InnerState, RqsStream, TransferState};
use crate::channel::{self, ChannelMessage, MessageClient, TransferAction, TransferKind};
use crate::hdl::TextPayloadInfo;
use crate::hdl::info::{InternalFileInfo, TransferMetadata, TransferPayload, TransferPayloadKind};
use crate::location_nearby_connections::payload_transfer_frame::{
    PacketType, PayloadChunk, PayloadHeader, payload_header,
};
use crate::location_nearby_connections::{KeepAliveFrame, OfflineFrame, PayloadTransferFrame};
use crate::securegcm::ukey2_alert::AlertType;
use crate::securegcm::{
    DeviceToDeviceMessage, GcmMetadata, Type, Ukey2Alert, Ukey2ClientFinished, Ukey2ClientInit,
    Ukey2HandshakeCipher, Ukey2Message, Ukey2ServerInit, ukey2_message,
};
use crate::securemessage::{
    EcP256PublicKey, EncScheme, GenericPublicKey, Header, HeaderAndBody, PublicKeyType,
    SecureMessage, SigScheme,
};
use crate::sharing_nearby::wifi_credentials_metadata::SecurityType;
use crate::sharing_nearby::{paired_key_result_frame, text_metadata};
use crate::utils::{
    DeviceType, RemoteDeviceInfo, encode_point, gen_ecdsa_keypair, gen_random, get_download_dir,
    hkdf_extract_expand, stream_read_exact, to_four_digit_string,
};
use crate::{location_nearby_connections, sharing_nearby};

type HmacSha256 = Hmac<Sha256>;

const SANE_FRAME_LENGTH: i32 = 5 * 1024 * 1024;
const SANITY_DURATION: Duration = Duration::from_micros(10);

pub struct InboundRequest {
    socket: Box<dyn RqsStream>,
    pub state: InnerState,
    sender: Sender<ChannelMessage>,
    receiver: Receiver<ChannelMessage>,
    // Length prefix of the next frame, kept across calls to handle(): if a
    // channel message wins the select! halfway through the prefix, the bytes
    // already read must not be lost.
    header: [u8; 4],
    header_len: usize,
    // Wi-Fi Direct upgrade in progress (RQS_BWU=host), if any.
    bwu: Option<Box<BwuHost>>,
    // When the UI was last told about file progress.
    last_progress: Option<std::time::Instant>,
    // Came in over Bluetooth (and may move to a hotspot).
    pub(crate) via_bluetooth: bool,
    // The move to a faster link was already started (or tried).
    bwu_attempted: bool,
}

/// State of a bandwidth upgrade where the laptop hosts a Wi-Fi Direct group.
/// The phone connects to `listener`, we read its CLIENT_INTRODUCTION, then both
/// sides close the old (Bluetooth) channel with LAST_WRITE / SAFE_TO_CLOSE and
/// we switch `socket` over to the new one. Encryption keys and sequence
/// numbers carry over unchanged.
pub(super) struct BwuHost {
    // Kept alive for the rest of the transfer; dropping it stops the link.
    pub(super) _link: Box<dyn Send + Sync>,
    pub(super) label: String,
    pub(super) mhz: i32,
    pub(super) listener: Option<tokio::net::TcpListener>,
    // Give up on the phone joining after this (Wi-Fi off on the phone, out
    // of range...), so a paused Wi-Fi connection comes back.
    pub(super) join_deadline: tokio::time::Instant,
    pub(super) new_socket: Option<tokio::net::TcpStream>,
    pub(super) sent_last_write: bool,
    pub(super) got_last_write: bool,
    pub(super) sent_safe_to_close: bool,
    pub(super) got_safe_to_close: bool,
    // Frames to send once on the new link: after LAST_WRITE nothing else may
    // go over the old one.
    pub(super) pending: Vec<OfflineFrame>,
}

// Written by hand because the connection itself has no Debug output.
impl std::fmt::Debug for InboundRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundRequest")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl InboundRequest {
    pub fn new<S: RqsStream + 'static>(socket: S, id: String, sender: Sender<ChannelMessage>) -> Self {
        let receiver = sender.subscribe();

        Self {
            socket: Box::new(socket),
            state: InnerState {
                id,
                server_seq: 0,
                client_seq: 0,
                state: TransferState::Initial,
                encryption_done: true,
                ..Default::default()
            },
            sender,
            receiver,
            header: [0u8; 4],
            header_len: 0,
            bwu: None,
            last_progress: None,
            via_bluetooth: false,
            bwu_attempted: false,
        }
    }

    pub async fn handle(&mut self) -> Result<(), anyhow::Error> {
        let listener = self.bwu.as_ref().and_then(|b| b.listener.as_ref());
        let join_deadline = self.bwu.as_ref().map(|b| b.join_deadline);
        tokio::select! {
            _ = async { tokio::time::sleep_until(join_deadline.unwrap()).await }, if listener.is_some() => {
                warn!("BandwidthUpgrade: the phone didn't join the hotspot, staying on Bluetooth");
                self.bwu = None;
                self.set_link(TransferLink::WifiFailed).await;
            },
            i = self.receiver.recv() => {
                match i {
                    Ok(channel_msg) => {
                        if channel_msg.id != self.state.id {
                            return Ok(());
                        }

                        if let channel::Message::Lib { action } = &channel_msg.msg {
                            debug!("inbound: got: {:?}", channel_msg);
                            match action {
                                TransferAction::ConsentAccept => {
                                    self.accept_transfer().await?;
                                },
                                TransferAction::ConsentDecline => {
                                    self.update_state(
                                        |e| {
                                            e.state = TransferState::Rejected;
                                        },
                                        true,
                                    ).await;

                                    self.reject_transfer(Some(
                                        sharing_nearby::connection_response_frame::Status::Reject
                                    )).await?;
                                    return Err(anyhow!(crate::errors::AppError::NotAnError));
                                },
                                TransferAction::TransferCancel => {
                                    self.update_state(
                                        |e| {
                                            e.state = TransferState::Cancelled;
                                        },
                                        true,
                                    ).await;
                                    self.disconnection().await?;
                                    return Err(anyhow!(crate::errors::AppError::NotAnError));
                                },
                            }
                        }

                    }
                    Err(e) => {
                        error!("inbound: channel error: {}", e);
                    }
                }
            },
            // The phone joining our Wi-Fi Direct group (RQS_BWU=host).
            conn = async { listener.unwrap().accept().await }, if listener.is_some() => {
                match conn {
                    Ok((stream, addr)) => {
                        info!("BandwidthUpgrade: phone connected over Wi-Fi from {addr}");
                        self.set_link(TransferLink::SwitchingToWifi).await;
                        if let Err(e) = self.on_bwu_connection(stream).await {
                            error!("BandwidthUpgrade: new channel failed, staying on the current one: {e}");
                            self.bwu = None;
                            self.set_link(TransferLink::WifiFailed).await;
                        }
                    }
                    Err(e) => {
                        error!("BandwidthUpgrade: accept failed: {e}");
                        self.bwu = None;
                        self.set_link(TransferLink::WifiFailed).await;
                    }
                }
            },
            // read() is cancel-safe, read_exact() is not.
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
            TransferState::Initial => {
                debug!("Handling State::Initial frame");
                let frame = location_nearby_connections::OfflineFrame::decode(&*frame_data)
                    .map_err(|e| {
                        anyhow!(
                            "{e} (frame of {} bytes, starts {})",
                            frame_data.len(),
                            hex::encode(&frame_data[..frame_data.len().min(32)])
                        )
                    })?;
                let rdi = self.process_connection_request(&frame)?;
                info!("RemoteDeviceInfo: {:?}", &rdi);

                // Advance current state
                // Tell the UI right away who is connecting: the phone shows
                // "Connecting" as soon as the user taps this device, and the
                // request with the PIN only follows after the key exchange.
                // The full metadata replaces this one at the consent step.
                let early = TransferMetadata {
                    id: self.state.id.clone(),
                    source: Some(rdi.clone()),
                    pin_code: None,
                    payload_kind: TransferPayloadKind::Files,
                    payload_preview: None,
                    payload: None,
                    total_bytes: 0,
                    ack_bytes: 0,
                    link: None,
                    slow: None,
                };
                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::ReceivedConnectionRequest;
                        e.remote_device_info = Some(rdi);
                        e.transfer_metadata = Some(early);
                    },
                    true,
                )
                .await;
            }
            TransferState::ReceivedConnectionRequest => {
                debug!("Handling State::ReceivedConnectionRequest frame");
                let msg = Ukey2Message::decode(&*frame_data)?;
                self.process_ukey2_client_init(&msg).await?;

                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::SentUkeyServerInit;
                        e.client_init_msg_data = Some(frame_data);
                    },
                    false,
                )
                .await;
            }
            TransferState::SentUkeyServerInit => {
                debug!("Handling State::SentUkeyServerInit frame");
                let msg = Ukey2Message::decode(&*frame_data)?;
                self.process_ukey2_client_finish(&msg, &frame_data).await?;

                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::ReceivedUkeyClientFinish;
                    },
                    false,
                )
                .await;
            }
            TransferState::ReceivedUkeyClientFinish => {
                debug!("Handling State::ReceivedUkeyClientFinish frame");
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

                self.update_state(
                    |e: &mut InnerState| {
                        e.state = TransferState::SentConnectionResponse;
                    },
                    false,
                )
                .await;
            }
            _ => {
                trace!("Handling SecureMessage frame");
                let smsg = SecureMessage::decode(&*frame_data)?;
                self.decrypt_and_process_secure_message(&smsg).await?;
            }
        }

        Ok(())
    }

    fn process_connection_request(
        &self,
        frame: &location_nearby_connections::OfflineFrame,
    ) -> Result<RemoteDeviceInfo, anyhow::Error> {
        let v1_frame = frame
            .v1
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        if v1_frame.r#type() != location_nearby_connections::v1_frame::FrameType::ConnectionRequest
        {
            return Err(anyhow!(format!(
                "Unexpected frame type: {:?}",
                v1_frame.r#type()
            )));
        }

        let connection_request = v1_frame
            .connection_request
            .as_ref()
            .ok_or_else(|| anyhow!("Missing required fields"))?;

        // Wi-Fi Direct experiment: what the phone says it can upgrade to.
        info!(
            "ConnectionRequest: remote can upgrade to {:?}",
            connection_request.mediums().collect::<Vec<_>>()
        );
        debug!(
            "ConnectionRequest: medium_metadata {:?}",
            connection_request.medium_metadata
        );
        if let Some(meta) = connection_request.medium_metadata.as_ref() {
            info!(
                "ConnectionRequest: remote medium_role {:?}, wifi_direct_auth_types {:?}",
                meta.medium_role,
                meta.supported_wifi_direct_auth_types().collect::<Vec<_>>()
            );
        }

        let endpoint_info = connection_request
            .endpoint_info
            .as_ref()
            .ok_or_else(|| anyhow!("Missing endpoint info"))?;

        // Check if endpoint info length is greater than 17
        if endpoint_info.len() <= 17 {
            return Err(anyhow!("Endpoint info too short"));
        }

        let device_name_length = endpoint_info[17] as usize;
        // Validate length including device name
        if endpoint_info.len() < device_name_length + 18 {
            return Err(anyhow!(
                "Endpoint info too short to contain the device name"
            ));
        }

        // Extract and validate device name based on length
        let device_name = std::str::from_utf8(&endpoint_info[18..(18 + device_name_length)])
            .map_err(|_| anyhow!("Device name is not valid UTF-8"))?;

        // Parsing the device type
        let raw_device_type = (endpoint_info[0] & 7) >> 1_usize;

        Ok(RemoteDeviceInfo {
            name: device_name.to_string(),
            device_type: DeviceType::from_raw_value(raw_device_type),
        })
    }

    async fn process_ukey2_client_init(&mut self, msg: &Ukey2Message) -> Result<(), anyhow::Error> {
        if msg.message_type() != ukey2_message::Type::ClientInit {
            self.send_ukey2_alert(AlertType::BadMessageType).await?;
            return Err(anyhow!(
                "UKey2: message_type({:?}) != ClientInit",
                msg.message_type
            ));
        }

        let client_init = match Ukey2ClientInit::decode(msg.message_data()) {
            Ok(uk2ci) => uk2ci,
            Err(e) => {
                self.send_ukey2_alert(AlertType::BadMessageData).await?;
                return Err(anyhow!("UKey2: Ukey2ClientInit::decode: {}", e));
            }
        };

        if client_init.version() != 1 {
            self.send_ukey2_alert(AlertType::BadVersion).await?;
            return Err(anyhow!("UKey2: client_init.version != 1"));
        }

        if client_init.random().len() != 32 {
            self.send_ukey2_alert(AlertType::BadRandom).await?;
            return Err(anyhow!("UKey2: client_init.random.len != 32"));
        }

        // Searching for preferred cipher commitment
        let mut found = false;
        for commitment in &client_init.cipher_commitments {
            trace!("CipherCommitment: {:?}", commitment.handshake_cipher());
            if Ukey2HandshakeCipher::P256Sha512 == commitment.handshake_cipher() {
                found = true;
                self.update_state(
                    |e| {
                        e.cipher_commitment = Some(commitment.clone());
                    },
                    false,
                )
                .await;
                break;
            }
        }

        if !found {
            self.send_ukey2_alert(AlertType::BadHandshakeCipher).await?;
            return Err(anyhow!("UKey2: badHandshakeCipher"));
        }

        if client_init.next_protocol() != "AES_256_CBC-HMAC_SHA256" {
            self.send_ukey2_alert(AlertType::BadNextProtocol).await?;
            return Err(anyhow!(
                "UKey2: badNextProtocol: {}",
                client_init.next_protocol()
            ));
        }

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

        let server_init = Ukey2ServerInit {
            version: Some(1),
            random: Some(rand::rng().random::<[u8; 32]>().to_vec()),
            handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512.into()),
            public_key: Some(pkey.encode_to_vec()),
        };

        let server_init_msg = Ukey2Message {
            message_type: Some(ukey2_message::Type::ServerInit.into()),
            message_data: Some(server_init.encode_to_vec()),
        };

        let server_init_data = server_init_msg.encode_to_vec();
        self.update_state(
            |e| {
                e.private_key = Some(secret_key);
                e.public_key = Some(public_key);
                e.server_init_data = Some(server_init_data.clone());
            },
            false,
        )
        .await;

        self.send_frame(server_init_data).await?;

        Ok(())
    }

    async fn process_ukey2_client_finish(
        &mut self,
        msg: &Ukey2Message,
        frame_data: &Vec<u8>,
    ) -> Result<(), anyhow::Error> {
        if msg.message_type() != ukey2_message::Type::ClientFinish {
            self.send_ukey2_alert(AlertType::BadMessageType).await?;
            return Err(anyhow!(
                "UKey2: message_type({:?}) != ClientFinish",
                msg.message_type
            ));
        }

        let sha512 = Sha512::digest(frame_data);
        if self.state.cipher_commitment.as_ref().unwrap().commitment() != sha512.as_slice() {
            error!("cipher_commitment isn't equals to sha512(frame_data)");
            return Err(anyhow!("UKey2: cipher_commitment != sha512"));
        }

        let client_finish = match Ukey2ClientFinished::decode(msg.message_data()) {
            Ok(uk2cf) => uk2cf,
            Err(e) => {
                return Err(anyhow!("UKey2: Ukey2ClientFinished::decode: {}", e));
            }
        };

        if client_finish.public_key.is_none() {
            return Err(anyhow!("UKey2: client_finish.public_key None"));
        }

        let client_public_key = match GenericPublicKey::decode(client_finish.public_key()) {
            Ok(cpk) => cpk,
            Err(e) => {
                return Err(anyhow!("UKey2: GenericPublicKey::decode: {}", e));
            }
        };

        self.finalize_key_exchange(client_public_key).await?;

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

        let response = location_nearby_connections::OfflineFrame {
			version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
			v1: Some(location_nearby_connections::V1Frame {
				r#type: Some(location_nearby_connections::v1_frame::FrameType::ConnectionResponse.into()),
				connection_response: Some(location_nearby_connections::ConnectionResponseFrame {
					response: Some(location_nearby_connections::connection_response_frame::ResponseStatus::Accept.into()),
					os_info: Some(location_nearby_connections::OsInfo {
						r#type: Some(location_nearby_connections::os_info::OsType::Linux.into())
					}),
					..Default::default()
				}),
				..Default::default()
			})
		};

        self.send_frame(response.encode_to_vec()).await?;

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

                            if self.state.text_payload.is_some()
                                && self.state.text_payload.as_ref().unwrap().get_i64_value()
                                    == payload_id
                            {
                                info!("Transfer finished");

                                match self.state.text_payload.clone().unwrap() {
                                    TextPayloadInfo::Url(_) => {
                                        let payload = std::str::from_utf8(&buffer)?.to_owned();
                                        self.update_state(
                                            |e| {
                                                if let Some(tmd) = e.transfer_metadata.as_mut() {
                                                    tmd.payload =
                                                        Some(TransferPayload::Url(payload));
                                                }
                                            },
                                            false,
                                        )
                                        .await;
                                    }
                                    TextPayloadInfo::Text(_) => {
                                        let payload = std::str::from_utf8(&buffer)?.to_owned();
                                        self.update_state(
                                            |e| {
                                                if let Some(tmd) = e.transfer_metadata.as_mut() {
                                                    tmd.payload =
                                                        Some(TransferPayload::Text(payload));
                                                }
                                            },
                                            false,
                                        )
                                        .await;
                                    }
                                    // FIXME: ChannelMessage's structure needs to be redone as well
                                    // It needs to have TextPayloadInfo instead of TextPayloadType
                                    TextPayloadInfo::Wifi((_, ssid, security_type)) => {
                                        // ~~Payload seems to be within two DLE (0x10) characters
                                        // At least for WpaPsk, not sure about Wep~~
                                        //
                                        // Nope, that's wrong, my Wi-Fi password just happened to have 16 characters
                                        // which tripped up the previous logic.
                                        //
                                        // So, the password seems to start with 0x0A followed by a byte indicating
                                        // the password or payload length. And, the payload ends with 0x10 0x??
                                        // The last byte is sometimes 00 and other times 01
                                        fn parse_password_payload(
                                            buffer: &mut Vec<u8>,
                                        ) -> anyhow::Result<String>
                                        {
                                            if buffer.len() < 4 {
                                                anyhow::bail!("Buffer too short ({buffer:?})");
                                            }

                                            if buffer[(buffer.len() - 1) - 1] != 0x10 {
                                                anyhow::bail!(
                                                    "Buffer ({buffer:?}) doesn't ends with 0x10 0x?? as expected"
                                                );
                                            }

                                            let len = *buffer
                                                .get(1)
                                                .expect("Validated for minimum length of 4")
                                                as usize;

                                            let payload_buffer = buffer.get(2..2 + len).with_context(||anyhow!( "Buffer too short ({buffer:?}) can't retrieve payload of length {len}"))?;

                                            Ok(String::from_utf8(payload_buffer.to_owned())?)
                                        }

                                        let payload = match security_type {
                                            kind @ SecurityType::UnknownSecurityType => {
                                                kind.as_str_name().into()
                                            }
                                            SecurityType::Open => "".into(),
                                            SecurityType::WpaPsk | SecurityType::Wep => {
                                                parse_password_payload(buffer)
                                                    .inspect_err(|err| error!("{err:#}"))
                                                    .unwrap_or_default()
                                            }
                                        };

                                        self.update_state(
                                            |e| {
                                                if let Some(tmd) = e.transfer_metadata.as_mut() {
                                                    tmd.payload = Some(TransferPayload::Wifi {
                                                        ssid,
                                                        password: payload,
                                                        security_type: security_type,
                                                    });
                                                }
                                            },
                                            false,
                                        )
                                        .await;
                                    }
                                }

                                self.update_state(
                                    |e| {
                                        e.state = TransferState::Finished;
                                    },
                                    true,
                                )
                                .await;
                                self.disconnection().await?;
                                return Err(anyhow!(crate::errors::AppError::NotAnError));
                            } else {
                                let inner_frame = sharing_nearby::Frame::decode(buffer.as_slice())?;
                                self.process_transfer_setup(&inner_frame).await?;
                            }
                        }
                    }
                    payload_header::PayloadType::File => {
                        trace!("Processing PayloadType::File");
                        let payload_id = header.id();

                        let file_internal = self
                            .state
                            .transferred_files
                            .get_mut(&payload_id)
                            .ok_or_else(|| {
                                anyhow!("File payload ID ({}) is not known", payload_id)
                            })?;

                        let current_offset = file_internal.bytes_transferred;
                        if chunk.offset() != current_offset {
                            return Err(anyhow!(
                                "Invalid offset into file {}, expected {}",
                                chunk.offset(),
                                current_offset
                            ));
                        }

                        let chunk_size = chunk.body().len();
                        if current_offset + chunk_size as i64 > file_internal.total_size {
                            return Err(anyhow!(
                                "Transferred file size exceeds previously specified value: {} vs {}",
                                current_offset + chunk_size as i64,
                                file_internal.total_size
                            ));
                        }

                        if !chunk.body().is_empty() {
                            file_internal
                                .file
                                .as_ref()
                                .unwrap()
                                .write_all_at(chunk.body(), current_offset as u64)?;
                            file_internal.bytes_transferred += chunk_size as i64;

                            // Tell the UI at most every 100 ms: one message per
                            // chunk floods the channel on fast links.
                            let now = std::time::Instant::now();
                            let inform = self
                                .last_progress
                                .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(100));
                            if inform {
                                self.last_progress = Some(now);
                            }
                            self.update_state(
                                |e| {
                                    if let Some(tmd) = e.transfer_metadata.as_mut() {
                                        tmd.ack_bytes += chunk_size as u64;
                                    }
                                },
                                inform,
                            )
                            .await;
                        } else if (chunk.flags() & 1) == 1 {
                            self.state.transferred_files.remove(&payload_id);
                            if self.state.transferred_files.is_empty() {
                                info!("Transfer finished");
                                self.update_state(
                                    |e| {
                                        e.state = TransferState::Finished;
                                    },
                                    true,
                                )
                                .await;
                                self.disconnection().await?;
                                return Err(anyhow!(crate::errors::AppError::NotAnError));
                            }
                        }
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
            location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeRetry => {
                self.handle_bandwidth_upgrade_retry(v1_frame).await?;
            }
            location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation => {
                log_bandwidth_upgrade_negotiation(v1_frame);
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
            TransferState::SentConnectionResponse => {
                debug!("Processing State::SentConnectionResponse");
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
                        e.state = TransferState::ReceivedPairedKeyResult;
                    },
                    false,
                )
                .await;
            }
            TransferState::ReceivedPairedKeyResult => {
                debug!("Processing State::ReceivedPairedKeyResult");
                self.process_introduction(v1_frame).await?;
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
        &self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        if v1_frame.paired_key_result.is_none() {
            return Err(anyhow!("Missing required fields"));
        }

        Ok(())
    }

    async fn process_introduction(
        &mut self,
        v1_frame: &sharing_nearby::V1Frame,
    ) -> Result<(), anyhow::Error> {
        // The phone can send other frames first (e.g. certificate info);
        // skip them and keep waiting for the introduction.
        let Some(introduction) = v1_frame.introduction.as_ref() else {
            info!(
                "Waiting for the introduction, skipping a {:?} frame",
                v1_frame.r#type()
            );
            return Ok(());
        };

        // No need to inform the channel here, we'll do it anyway with files info
        self.update_state(
            |e| {
                e.state = TransferState::WaitingForUserConsent;
            },
            false,
        )
        .await;

        if !introduction.file_metadata.is_empty() && introduction.text_metadata.is_empty() {
            trace!("process_introduction: handling file_metadata");
            let mut files_name = Vec::with_capacity(introduction.file_metadata.len());
            let mut total_bytes: u64 = 0;

            for file in &introduction.file_metadata {
                info!("File name: {}", file.name());

                let mut dest = get_download_dir();
                dest.push(file.name());

                info!("Destination: {:?}", dest);
                if dest.exists() {
                    let mut counter = 1;
                    dest.pop();

                    loop {
                        // Like most software: lorem.txt, lorem (1).txt, ... Built by hand: with_extension()
                        // on "app-2.2.4 (1)" would cut at the version's dot
                        // and give the same name every time, looping forever.
                        let incremented_file_path = {
                            let file_path = PathBuf::from(file.name());
                            let stem = file_path
                                .file_stem()
                                .and_then(|it| it.to_str())
                                .unwrap_or("file");
                            match file_path.extension().and_then(|it| it.to_str()) {
                                Some(ext) => PathBuf::from(format!("{stem} ({counter}).{ext}")),
                                None => PathBuf::from(format!("{stem} ({counter})")),
                            }
                        };

                        dest.push(incremented_file_path);
                        if !dest.exists() {
                            break;
                        }
                        dest.pop();
                        counter += 1;
                        if counter > 10_000 {
                            let stamp = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_nanos())
                                .unwrap_or_default();
                            dest.push(format!("{stamp} {}", file.name()));
                            break;
                        }
                    }

                    info!("New destination: {:?}", dest);
                }

                let info = InternalFileInfo {
                    payload_id: file.payload_id(),
                    file_url: dest,
                    bytes_transferred: 0,
                    total_size: file.size(),
                    file: None,
                };
                total_bytes += info.total_size as u64;
                self.state.transferred_files.insert(file.payload_id(), info);
                files_name.push(file.name().to_owned());
            }

            let metadata = TransferMetadata {
                id: self.state.id.clone(),
                source: self.state.remote_device_info.clone(),
                payload_kind: TransferPayloadKind::Files,
                payload_preview: Default::default(),
                payload: Some(TransferPayload::Files(files_name)),
                pin_code: self.state.pin_code.clone(),
                total_bytes,
                ack_bytes: Default::default(),
                link: None,
                slow: None,
            };

            info!("Asking for user consent: {:?}", metadata);
            self.update_state(
                |e| {
                    e.transfer_metadata = Some(metadata);
                },
                true,
            )
            .await;
            // Bring up the fast link while the user reads the PIN and decides:
            // the phone joins it in the meantime.
            self.start_upgrade().await?;
        } else if introduction.text_metadata.len() == 1 {
            trace!("process_introduction: handling text_metadata");
            let meta = introduction.text_metadata.first().unwrap();

            match meta.r#type() {
                text_metadata::Type::Url => {
                    let metadata = TransferMetadata {
                        id: self.state.id.clone(),
                        source: self.state.remote_device_info.clone(),
                        payload_kind: TransferPayloadKind::Url,
                        payload_preview: Some(meta.text_title.clone().unwrap_or_default()),
                        pin_code: self.state.pin_code.clone(),
                        payload: Default::default(),
                        total_bytes: Default::default(),
                        ack_bytes: Default::default(),
                        link: None,
                        slow: None,
                    };

                    info!("Asking for user consent: {:?}", metadata);
                    self.update_state(
                        |e| {
                            e.text_payload = Some(TextPayloadInfo::Url(meta.payload_id()));
                            e.transfer_metadata = Some(metadata);
                        },
                        true,
                    )
                    .await;
                }
                text_metadata::Type::PhoneNumber
                | text_metadata::Type::Address
                | text_metadata::Type::Text => {
                    let metadata = TransferMetadata {
                        id: self.state.id.clone(),
                        source: self.state.remote_device_info.clone(),
                        payload_kind: TransferPayloadKind::Text,
                        payload_preview: Some(meta.text_title.clone().unwrap_or_default()),
                        pin_code: self.state.pin_code.clone(),
                        payload: Default::default(),
                        total_bytes: Default::default(),
                        ack_bytes: Default::default(),
                        link: None,
                        slow: None,
                    };

                    info!("Asking for user consent: {:?}", metadata);
                    self.update_state(
                        |e| {
                            e.text_payload = Some(TextPayloadInfo::Text(meta.payload_id()));
                            e.transfer_metadata = Some(metadata);
                        },
                        true,
                    )
                    .await;
                }
                text_metadata::Type::Unknown => {
                    // Reject transfer
                    self.reject_transfer(Some(
						sharing_nearby::connection_response_frame::Status::UnsupportedAttachmentType,
					))
					.await?;
                }
            }
        } else if introduction.wifi_credentials_metadata.len() == 1 {
            trace!("process_introduction: handling wifi_credentials_metadata");
            let meta = introduction.wifi_credentials_metadata.first().unwrap();

            let metadata = TransferMetadata {
                id: self.state.id.clone(),
                source: self.state.remote_device_info.clone(),
                payload_kind: TransferPayloadKind::WiFi,
                payload_preview: Some(meta.ssid.clone().unwrap_or_default()),
                pin_code: self.state.pin_code.clone(),
                payload: Default::default(),
                total_bytes: Default::default(),
                ack_bytes: Default::default(),
                link: None,
                slow: None,
            };

            self.update_state(
                |e| {
                    e.text_payload = Some(TextPayloadInfo::Wifi((
                        meta.payload_id(),
                        meta.ssid().to_owned(),
                        meta.security_type(),
                    )));
                    e.transfer_metadata = Some(metadata);
                },
                true,
            )
            .await;
        } else {
            // Reject transfer
            self.reject_transfer(Some(
                sharing_nearby::connection_response_frame::Status::UnsupportedAttachmentType,
            ))
            .await?;
        }

        Ok(())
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

    async fn accept_transfer(&mut self) -> Result<(), anyhow::Error> {
        let ids: Vec<i64> = self.state.transferred_files.keys().cloned().collect();

        for id in ids {
            let mfi = self.state.transferred_files.get_mut(&id).unwrap();

            let file = File::create(&mfi.file_url)?;
            info!("Created file: {:?}", &file);
            mfi.file = Some(file);
        }

        let frame = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::Response.into()),
                connection_response: Some(sharing_nearby::ConnectionResponseFrame {
                    status: Some(sharing_nearby::connection_response_frame::Status::Accept.into()),
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&frame).await?;

        // Normally already started while the user was deciding.
        self.start_upgrade().await?;

        self.update_state(
            |e| {
                e.state = TransferState::ReceivingFiles;
            },
            true,
        )
        .await;

        Ok(())
    }

    async fn send_upgrade_path_request(&mut self) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            upgrade_path_info, EventType, UpgradePathInfo,
        };
        use location_nearby_connections::medium_metadata::WifiDirectAuthType;

        info!("BandwidthUpgrade: asking the remote to host Wi-Fi Direct (UPGRADE_PATH_REQUEST)");
        let frame = location_nearby_connections::OfflineFrame {
            version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
            v1: Some(location_nearby_connections::V1Frame {
                r#type: Some(
                    location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
                        .into(),
                ),
                bandwidth_upgrade_negotiation: Some(
                    location_nearby_connections::BandwidthUpgradeNegotiationFrame {
                        event_type: Some(EventType::UpgradePathRequest.into()),
                        upgrade_path_info: Some(UpgradePathInfo {
                            medium: Some(upgrade_path_info::Medium::WifiDirect.into()),
                            supports_client_introduction_ack: Some(true),
                            upgrade_path_request: Some(upgrade_path_info::UpgradePathRequest {
                                mediums: vec![upgrade_path_info::Medium::WifiDirect.into()],
                                medium_meta_data: Some(location_nearby_connections::MediumMetadata {
                                    supports_5_ghz: Some(true),
                                    medium_role: Some(location_nearby_connections::MediumRole {
                                        support_wifi_direct_group_owner: Some(false),
                                        support_wifi_direct_group_client: Some(true),
                                        ..Default::default()
                                    }),
                                    supported_wifi_direct_auth_types: vec![
                                        WifiDirectAuthType::WifiDirectWithPassword.into(),
                                    ],
                                    ..Default::default()
                                }),
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                ),
                ..Default::default()
            }),
        };
        self.encrypt_and_send(&frame).await
    }

    async fn reject_transfer(
        &mut self,
        reason: Option<sharing_nearby::connection_response_frame::Status>,
    ) -> Result<(), anyhow::Error> {
        let sreason = if let Some(r) = reason {
            r
        } else {
            sharing_nearby::connection_response_frame::Status::Reject
        };

        let frame = sharing_nearby::Frame {
            version: Some(sharing_nearby::frame::Version::V1.into()),
            v1: Some(sharing_nearby::V1Frame {
                r#type: Some(sharing_nearby::v1_frame::FrameType::Response.into()),
                connection_response: Some(sharing_nearby::ConnectionResponseFrame {
                    status: Some(sreason.into()),
                }),
                ..Default::default()
            }),
        };

        self.send_encrypted_frame(&frame).await?;

        Ok(())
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
                e.decrypt_key = Some(client_key);
                e.recv_hmac_key = Some(client_hmac_key);
                e.encrypt_key = Some(server_key);
                e.send_hmac_key = Some(server_hmac_key);
                e.pin_code = Some(to_four_digit_string(&auth_string));
                e.encryption_done = true;
            },
            false,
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

    /// Moves a Bluetooth connection to a faster link, once. Only a Bluetooth
    /// connection needs one: one that came in over the local network is
    /// already on Wi-Fi.
    async fn start_upgrade(&mut self) -> Result<(), anyhow::Error> {
        if self.bwu_attempted || !self.via_bluetooth {
            return Ok(());
        }
        self.bwu_attempted = true;
        match crate::config::upgrade_mode().as_deref() {
            Some("request") => self.send_upgrade_path_request().await?,
            Some(mode @ ("host" | "hotspot")) => {
                if let Err(e) = self.start_bwu_host(mode == "hotspot").await {
                    warn!("BandwidthUpgrade: staying on the current connection: {e}");
                    self.bwu = None;
                    self.set_link(TransferLink::WifiFailed).await;
                }
            }
            _ => self.set_link(TransferLink::Bluetooth).await,
        }
        Ok(())
    }

    /// Starts a Wi-Fi link the phone can join (RQS_BWU=hotspot: a hotspot
    /// run by NetworkManager; RQS_BWU=host: a Wi-Fi Direct group) and offers
    /// it with UPGRADE_PATH_AVAILABLE.
    async fn start_bwu_host(&mut self, hotspot: bool) -> Result<(), anyhow::Error> {
        use location_nearby_connections::bandwidth_upgrade_negotiation_frame::{
            upgrade_path_info, EventType, UpgradePathInfo,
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
            self.set_link(TransferLink::PreparingWifi).await;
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
        self.set_link(TransferLink::WaitingForPhone).await;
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
            return Err(anyhow!("expected CLIENT_INTRODUCTION, got {:?}", bwu.event_type()));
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
            let b = self.bwu.as_mut().ok_or_else(|| anyhow!("no upgrade in progress"))?;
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
        let Some(b) = self.bwu.as_mut() else {
            return Ok(());
        };
        match frame.event_type() {
            EventType::LastWriteToPriorChannel => b.got_last_write = true,
            EventType::SafeToClosePriorChannel => b.got_safe_to_close = true,
            EventType::UpgradeFailure => {
                warn!("BandwidthUpgrade: the phone reported UPGRADE_FAILURE, staying on the current connection");
                self.bwu = None;
                self.set_link(TransferLink::WifiFailed).await;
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
                let _ = tokio::time::timeout(Duration::from_secs(2), self.socket.read(&mut buf)).await;

                info!("BandwidthUpgrade: switched to {}", b_label(&self.bwu));
                let mhz = self.bwu.as_ref().map_or(0, |b| b.mhz);
                let mut old = std::mem::replace(&mut self.socket, Box::new(new_socket));
                self.header_len = 0;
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
                self.set_link(TransferLink::DirectWifi { mhz }).await;
            }
        }
        Ok(())
    }

    /// Records where the connection stands. The UI hears about it once the
    /// transfer is accepted (before that it shows the consent request).
    async fn set_link(&mut self, link: TransferLink) {
        let inform = self.state.state == TransferState::ReceivingFiles;
        self.update_state(
            |e| {
                if let Some(t) = e.transfer_metadata.as_mut() {
                    t.link = Some(link);
                }
            },
            inform,
        )
        .await;
    }

    async fn encrypt_and_send(&mut self, frame: &OfflineFrame) -> Result<(), anyhow::Error> {
        let is_bwu = frame.v1.as_ref().is_some_and(|v| {
            v.r#type() == location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation
        });
        if let Some(b) = self.bwu.as_mut() {
            if b.sent_last_write && b.new_socket.is_some() && !is_bwu {
                b.pending.push(frame.clone());
                return Ok(());
            }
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

    /// Wi-Fi Direct experiment. Logs the phone's BANDWIDTH_UPGRADE_RETRY frame.
    /// With RQS_ADVERTISE_WIFI_DIRECT=1, sends our own list (Wi-Fi Direct and
    /// Wi-Fi LAN) once per connection, and again whenever the phone asks.
    /// Without the variable, nothing is sent, exactly like before.
    async fn handle_bandwidth_upgrade_retry(
        &mut self,
        v1_frame: &location_nearby_connections::V1Frame,
    ) -> Result<(), anyhow::Error> {
        let Some(retry) = v1_frame.bandwidth_upgrade_retry.as_ref() else {
            warn!("BandwidthUpgradeRetry: frame without a body");
            return Ok(());
        };

        info!(
            "BandwidthUpgradeRetry: remote can upgrade to {:?}, is_request={:?}",
            retry.supported_medium().collect::<Vec<_>>(),
            retry.is_request
        );

        // Answer when asked, and also once per connection without being asked:
        // the phone only shares its list and never asks for ours.
        let advertise = crate::config::advertise_wifi_direct();
        if advertise && (retry.is_request() || !self.state.sent_bwu_retry) {
            self.state.sent_bwu_retry = true;
            info!("BandwidthUpgradeRetry: telling the remote we support [WifiDirect, WifiLan]");
            let frame = location_nearby_connections::OfflineFrame {
                version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
                v1: Some(location_nearby_connections::V1Frame {
                    r#type: Some(
                        location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeRetry
                            .into(),
                    ),
                    bandwidth_upgrade_retry: Some(
                        location_nearby_connections::BandwidthUpgradeRetryFrame {
                            supported_medium: vec![
                                location_nearby_connections::bandwidth_upgrade_retry_frame::Medium::WifiDirect
                                    .into(),
                                location_nearby_connections::bandwidth_upgrade_retry_frame::Medium::WifiLan
                                    .into(),
                            ],
                            is_request: Some(false),
                        },
                    ),
                    ..Default::default()
                }),
            };
            self.encrypt_and_send(&frame).await?;
        }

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

    async fn update_state<F>(&mut self, f: F, inform: bool)
    where
        F: FnOnce(&mut InnerState),
    {
        f(&mut self.state);

        if !inform {
            return;
        }

        trace!("Sending msg into the channel");
        let _ = self.sender.send(ChannelMessage {
            id: self.state.id.clone(),
            msg: channel::Message::Client(MessageClient {
                kind: TransferKind::Inbound,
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

/// Wi-Fi Direct experiment: logs an upgrade offer from the phone, without
/// printing any password (only its length).
fn log_bandwidth_upgrade_negotiation(v1_frame: &location_nearby_connections::V1Frame) {
    let Some(bwu) = v1_frame.bandwidth_upgrade_negotiation.as_ref() else {
        warn!("BandwidthUpgradeNegotiation: frame without a body");
        return;
    };
    info!("BandwidthUpgradeNegotiation: event {:?}", bwu.event_type());

    let Some(path) = bwu.upgrade_path_info.as_ref() else {
        return;
    };
    info!(
        "BandwidthUpgradeNegotiation: medium {:?}, supports_disabling_encryption={:?}, supports_client_introduction_ack={:?}",
        path.medium(),
        path.supports_disabling_encryption,
        path.supports_client_introduction_ack
    );
    if let Some(c) = path.wifi_direct_credentials.as_ref() {
        info!(
            "  WifiDirect: ssid={:?} password_len={} port={:?} frequency={:?} gateway={:?}",
            c.ssid,
            c.password.as_ref().map_or(0, |p| p.len()),
            c.port,
            c.frequency,
            c.gateway
        );
        info!(
            "  WifiDirect: device_name={:?} ipv6={:?}",
            c.device_name, c.ip_v6_address
        );
    }
    if let Some(c) = path.wifi_hotspot_credentials.as_ref() {
        info!(
            "  WifiHotspot: ssid={:?} password_len={} port={:?} frequency={:?} gateway={:?}",
            c.ssid,
            c.password.as_ref().map_or(0, |p| p.len()),
            c.port,
            c.frequency,
            c.gateway
        );
    }
    if let Some(s) = path.wifi_lan_socket.as_ref() {
        info!("  WifiLan: ip={:?} port={:?}", s.ip_address, s.wifi_port);
    }
    if let Some(b) = path.bluetooth_credentials.as_ref() {
        info!("  Bluetooth: {:?}", b);
    }
}

/// A bandwidth-upgrade frame with only an event type.
pub(super) fn bwu_frame(
    event: location_nearby_connections::bandwidth_upgrade_negotiation_frame::EventType,
) -> OfflineFrame {
    OfflineFrame {
        version: Some(location_nearby_connections::offline_frame::Version::V1.into()),
        v1: Some(location_nearby_connections::V1Frame {
            r#type: Some(
                location_nearby_connections::v1_frame::FrameType::BandwidthUpgradeNegotiation.into(),
            ),
            bandwidth_upgrade_negotiation: Some(
                location_nearby_connections::BandwidthUpgradeNegotiationFrame {
                    event_type: Some(event.into()),
                    ..Default::default()
                },
            ),
            ..Default::default()
        }),
    }
}

pub(super) fn b_label(bwu: &Option<Box<BwuHost>>) -> &str {
    bwu.as_ref().map(|b| b.label.as_str()).unwrap_or("")
}
