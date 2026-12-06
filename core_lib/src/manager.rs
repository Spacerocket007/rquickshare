use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast::Sender;
use tokio::sync::mpsc::Receiver;
use tokio_util::sync::CancellationToken;

use crate::channel::{self, ChannelMessage, MessageClient, TransferKind};
use crate::errors::AppError;
use crate::hdl::{InboundRequest, OutboundPayload, OutboundRequest, TransferState};
use crate::utils::RemoteDeviceInfo;

const INNER_NAME: &str = "TcpServer";

#[derive(Debug, Clone)]
pub struct SendInfo {
    pub id: String,
    pub name: String,
    pub addr: String,
    pub ob: OutboundPayload,
}

pub struct TcpServer {
    endpoint_id: [u8; 4],
    tcp_listener: TcpListener,
    sender: Sender<ChannelMessage>,
    connect_receiver: Receiver<SendInfo>,
}

impl TcpServer {
    pub fn new(
        endpoint_id: [u8; 4],
        tcp_listener: TcpListener,
        sender: Sender<ChannelMessage>,
        connect_receiver: Receiver<SendInfo>,
    ) -> Result<Self, anyhow::Error> {
        Ok(Self {
            endpoint_id,
            tcp_listener,
            sender,
            connect_receiver,
        })
    }

    pub async fn run(&mut self, ctk: CancellationToken) -> Result<(), anyhow::Error> {
        info!("{INNER_NAME}: service starting");

        loop {
            let cctk = ctk.clone();

            tokio::select! {
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, breaking");
                    break;
                }
                Some(i) = self.connect_receiver.recv() => {
                    info!("{INNER_NAME}: connect_receiver: got {:?}", i);
                    let id = i.id.clone();
                    if let Err(e) = self.connect(cctk, i).await {
                        error!("{INNER_NAME}: error sending: {}", e.to_string());
                        // The device couldn't be reached: let the UI show it
                        // (and offer a retry) instead of waiting forever.
                        let _ = self.sender.send(ChannelMessage {
                            id,
                            msg: channel::Message::Client(MessageClient {
                                kind: TransferKind::Outbound,
                                state: Some(TransferState::Disconnected),
                                metadata: Default::default(),
                            }),
                        });
                    }
                }
                r = self.tcp_listener.accept() => {
                    match r {
                        Ok((socket, remote_addr)) => {
                            trace!("{INNER_NAME}: new client: {remote_addr}");
                            let esender = self.sender.clone();
                            let csender = self.sender.clone();

                            tokio::spawn(async move {
                                let mut ir = InboundRequest::new(socket, remote_addr.to_string(), csender);

                                loop {
                                    match ir.handle().await {
                                        Ok(_) => {},
                                        Err(e) => match e.downcast_ref() {
                                            Some(AppError::NotAnError) => break,
                                            None => {
                                                if ir.state.state == TransferState::Initial {
                                                    break;
                                                }

                                                if ir.state.state != TransferState::Finished {
                                                    let _ = esender.send(ChannelMessage {
                                                        id: remote_addr.to_string(),
                                                        msg: channel::Message::Client(MessageClient {
                                                            kind: TransferKind::Inbound,
                                                            state: Some(TransferState::Disconnected),
                                                            metadata: Default::default()
                                                        }),
                                                    });
                                                }
                                                error!("{INNER_NAME}: error while handling client: {e} ({:?})", ir.state.state);
                                                break;
                                            }
                                        },
                                    }
                                }
                            });
                        },
                        Err(err) => {
                            error!("{INNER_NAME}: error accepting: {}", err);
                            break;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// To be called inside a separate task if we want to handle concurrency
    pub async fn connect(&self, ctk: CancellationToken, si: SendInfo) -> Result<(), anyhow::Error> {
        debug!("{INNER_NAME}: Connecting to: {}", si.addr);
        let _sending = crate::hdl::SendGuard::new();
        // A phone found over Bluetooth LE: "ble:<endpoint ID>".
        #[cfg(all(feature = "experimental", target_os = "linux"))]
        let ble_endpoint = si
            .addr
            .strip_prefix(crate::hdl::ble_gatt::BLE_ADDR_PREFIX)
            .map(str::to_string);
        #[cfg(not(all(feature = "experimental", target_os = "linux")))]
        let ble_endpoint: Option<String> = None;

        let via_ble = ble_endpoint.is_some();
        let socket: Box<dyn crate::hdl::RqsStream> = match ble_endpoint {
            #[cfg(all(feature = "experimental", target_os = "linux"))]
            Some(endpoint_id) => {
                // Reaching the phone can take a while: a cancel from the user
                // must end it right away, not when it gives up.
                let mut cancels = self.sender.subscribe();
                let id = si.id.clone();
                let canceled = async move {
                    loop {
                        match cancels.recv().await {
                            Ok(ChannelMessage {
                                id: i,
                                msg:
                                    channel::Message::Lib {
                                        action: channel::TransferAction::TransferCancel,
                                    },
                            }) if i == id => break,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                std::future::pending::<()>().await
                            }
                            _ => {}
                        }
                    }
                };
                let mut attempt =
                    tokio::spawn(async move { crate::hdl::ble_gatt::connect(&endpoint_id).await });
                tokio::select! {
                    r = &mut attempt => {
                        let s: Box<dyn crate::hdl::RqsStream> =
                            Box::new(r.map_err(|e| anyhow::anyhow!(e))??);
                        s
                    }
                    _ = canceled => {
                        info!("{INNER_NAME}: canceled while reaching the phone");
                        crate::hdl::ble_gatt::abort_connect();
                        // Let the attempt finish by itself, then let go.
                        tokio::spawn(async move { drop(attempt.await) });
                        let _ = self.sender.send(ChannelMessage {
                            id: si.id.clone(),
                            msg: channel::Message::Client(MessageClient {
                                kind: TransferKind::Outbound,
                                state: Some(TransferState::Cancelled),
                                metadata: Default::default(),
                            }),
                        });
                        return Ok(());
                    }
                }
            }
            #[cfg(not(all(feature = "experimental", target_os = "linux")))]
            Some(_) => unreachable!(),
            None => {
                let socket = TcpStream::connect(si.addr.clone()).await?;
                socket.set_nodelay(true)?;
                Box::new(socket)
            }
        };

        let mut or = OutboundRequest::new(
            self.endpoint_id,
            socket,
            si.id.clone(),
            self.sender.clone(),
            si.ob,
            RemoteDeviceInfo {
                device_type: crate::DeviceType::Unknown,
                name: si.name,
            },
            via_ble,
        );

        // Send connection request
        or.send_connection_request().await?;
        // Send UKEY init
        or.send_ukey2_client_init().await?;

        // A phone that took the connection but never answers would leave the
        // send on "Connecting" forever: give up after a while (the user then
        // sees it failed and can try again).
        let handshake_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let handshaking = matches!(
                or.state.state,
                TransferState::Initial
                    | TransferState::SentUkeyClientInit
                    | TransferState::SentUkeyClientFinish
            );
            tokio::select! {
                _ = tokio::time::sleep_until(handshake_deadline), if handshaking => {
                    error!("{INNER_NAME}: the phone didn't answer the handshake");
                    let _ = self.sender.send(ChannelMessage {
                        id: si.id.clone(),
                        msg: channel::Message::Client(MessageClient {
                            kind: TransferKind::Outbound,
                            state: Some(TransferState::Disconnected),
                            metadata: Default::default(),
                        }),
                    });
                    break;
                },
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, breaking");
                    break;
                },
                r = or.handle() => {
                    if let Err(e) = r {
                        match e.downcast_ref() {
                            Some(AppError::NotAnError) => break,
                            None => {
                                // Also when it failed early: the UI would
                                // otherwise show "Connecting" forever.
                                if or.state.state != TransferState::Finished && or.state.state != TransferState::Cancelled {
                                    let _ = self.sender.clone().send(ChannelMessage {
                                        id: si.id.clone(),
                                        msg: channel::Message::Client(MessageClient {
                                            kind: TransferKind::Outbound,
                                            state: Some(TransferState::Disconnected),
                                            metadata: Default::default()
                                        }),
                                    });
                                }
                                error!("{INNER_NAME}: error while handling client: {e} ({:?})", or.state.state);
                                break;
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }
}
