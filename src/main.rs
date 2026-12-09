use anyhow::{Context, Result, bail};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
    version::TLS13,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::BufReader,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket, lookup_host},
    signal,
    sync::{Mutex, Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

const CONFIG_PATH: &str = "config/config.toml";
const PROTOCOL_MAGIC: &[u8; 4] = b"RNP1";
const MIN_TOKEN_LEN: usize = 32;
const MAX_TOKEN_LEN: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONNECTIONS: usize = 256;
const UDP_PROTOCOL_MAGIC: &[u8; 4] = b"RNU1";
const UDP_SESSION_ID_LEN: usize = 16;
const UDP_SESSION_QUEUE: usize = 128;
const MAX_UDP_SESSIONS: usize = 256;
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_UDP_DATAGRAM_SIZE: usize = 65_507;
const UDP_FRAME_OVERHEAD: usize = 4 + UDP_SESSION_ID_LEN;
const MAX_UDP_INNER_PACKET_SIZE: usize = MAX_UDP_DATAGRAM_SIZE - UDP_FRAME_OVERHEAD;
const MAX_UDP_RESPONSE_PAYLOAD: usize = MAX_UDP_INNER_PACKET_SIZE - 22;
const MAX_PENDING_UDP_DNS: usize = 32;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    server: ServerSettings,
    logging: LoggingSettings,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerSettings {
    bind: String,
    port: u16,
    tls_cert: String,
    tls_key: String,
    auth_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoggingSettings {
    level: String,
}

impl Config {
    fn load() -> Result<Self> {
        let contents = fs::read_to_string(CONFIG_PATH)
            .with_context(|| format!("failed to read configuration file: {CONFIG_PATH}"))?;
        let config: Self = toml::from_str(&contents)
            .with_context(|| format!("failed to parse TOML configuration: {CONFIG_PATH}"))?;

        let token_len = config.server.auth_token.len();
        if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&token_len) {
            bail!("server.auth_token must contain 32 to 256 bytes");
        }

        Ok(config)
    }
}

struct UdpSession {
    peer_ip: IpAddr,
    sender: mpsc::Sender<(SocketAddr, Vec<u8>)>,
}

type UdpSessions = Arc<Mutex<HashMap<[u8; UDP_SESSION_ID_LEN], UdpSession>>>;

#[tokio::main]
async fn main() -> Result<()> {
    let config = Config::load()?;
    let filter = EnvFilter::try_new(&config.logging.level)
        .context("logging.level is not a valid tracing filter")?;
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let address: SocketAddr = format!("{}:{}", config.server.bind, config.server.port)
        .parse()
        .context("invalid server.bind/server.port address")?;
    let tls_acceptor = build_tls_acceptor(&config.server.tls_cert, &config.server.tls_key)?;
    let auth_token = config.server.auth_token.into_bytes();

    // TCP and UDP have independent transport namespaces and may share the same port.
    let tcp = TcpListener::bind(address)
        .await
        .with_context(|| format!("failed to bind TCP on {address}"))?;
    let udp = Arc::new(
        UdpSocket::bind(address)
            .await
            .with_context(|| format!("failed to bind UDP on {address}"))?,
    );
    let udp_sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));

    info!(%address, "RNP secure transport server started");
    info!("TCP listener ready (TLS 1.3)");
    info!("UDP listener ready (authenticated UDP relay)");
    info!("Authentication is enabled");

    let connection_slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let tcp_task = tokio::spawn(run_tcp(
        tcp,
        tls_acceptor,
        Arc::new(auth_token),
        connection_slots,
        Arc::clone(&udp),
        Arc::clone(&udp_sessions),
    ));
    let udp_task = tokio::spawn(run_udp(udp, udp_sessions));

    tokio::select! {
        result = tcp_task => {
            if let Err(err) = result {
                error!(error = %err, "TCP task terminated");
            }
        }
        result = udp_task => {
            if let Err(err) = result {
                error!(error = %err, "UDP task terminated");
            }
        }
        result = signal::ctrl_c() => {
            result.context("failed to listen for Ctrl-C")?;
            info!("shutdown signal received");
        }
    }

    Ok(())
}

fn build_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor> {
    let cert_file = File::open(cert_path)
        .with_context(|| format!("failed to open TLS certificate: {cert_path}"))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<std::result::Result<_, _>>()
        .context("failed to parse TLS certificate PEM")?;
    if certs.is_empty() {
        bail!("TLS certificate file contains no certificates");
    }

    let key_file = File::open(key_path)
        .with_context(|| format!("failed to open TLS private key: {key_path}"))?;
    let private_key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut BufReader::new(key_file))
            .context("failed to parse TLS private key PEM")?
            .context("TLS private key file contains no supported private key")?;

    let config = ServerConfig::builder_with_protocol_versions(&[&TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, private_key)
        .context("TLS certificate and private key do not match or are invalid")?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn run_tcp(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    token: Arc<Vec<u8>>,
    slots: Arc<Semaphore>,
    udp_socket: Arc<UdpSocket>,
    udp_sessions: UdpSessions,
) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let permit = match Arc::clone(&slots).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(%peer, limit = MAX_CONNECTIONS, "TCP connection limit reached");
                        drop(stream);
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let token = Arc::clone(&token);
                let udp_socket = Arc::clone(&udp_socket);
                let udp_sessions = Arc::clone(&udp_sessions);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) =
                        handle_tcp(stream, peer, acceptor, token, udp_socket, udp_sessions).await
                    {
                        debug!(%peer, error = %err, "connection closed");
                    }
                });
            }
            Err(err) => error!(error = %err, "TCP accept failed"),
        }
    }
}

async fn handle_tcp(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    expected_token: Arc<Vec<u8>>,
    udp_socket: Arc<UdpSocket>,
    udp_sessions: UdpSessions,
) -> Result<()> {
    let mut tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .context("TLS handshake timed out")?
        .context("TLS handshake failed")?;

    if !authenticate(&mut tls, expected_token.as_slice()).await? {
        warn!(%peer, "client authentication rejected");
        return Ok(());
    }

    info!(%peer, "TLS 1.3 client authenticated");
    let command = timeout(HANDSHAKE_TIMEOUT, tls.read_u8())
        .await
        .context("protocol command timed out")??;
    match command {
        0x01 => handle_tcp_connect(tls, peer).await,
        0x03 => handle_udp_associate(tls, peer, udp_socket, udp_sessions).await,
        _ => bail!("unsupported RNP command"),
    }
}

async fn handle_tcp_connect(mut tls: TlsStream<TcpStream>, peer: SocketAddr) -> Result<()> {
    // Apply one deadline to the complete destination frame, not only its first byte.
    let (host, port) = timeout(HANDSHAKE_TIMEOUT, read_destination(&mut tls))
        .await
        .context("destination request timed out")??;
    let destination = format_destination(&host, port);

    let mut remote = match timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port))).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            warn!(%peer, %destination, error = %err, "destination connection failed");
            tls.write_all(&[1]).await?;
            tls.flush().await?;
            return Ok(());
        }
        Err(_) => {
            warn!(%peer, %destination, "destination connection timed out");
            tls.write_all(&[1]).await?;
            tls.flush().await?;
            return Ok(());
        }
    };

    tls.write_all(&[0])
        .await
        .context("failed to acknowledge destination")?;
    tls.flush().await?;
    info!(%peer, %destination, "TCP tunnel established");

    let (client_to_remote, remote_to_client) = copy_bidirectional(&mut tls, &mut remote)
        .await
        .context("TCP forwarding failed")?;
    info!(%peer, %destination, client_to_remote, remote_to_client, "TCP tunnel closed");
    Ok(())
}

async fn authenticate(stream: &mut TlsStream<TcpStream>, expected_token: &[u8]) -> Result<bool> {
    let auth_result = timeout(HANDSHAKE_TIMEOUT, read_auth_request(stream))
        .await
        .context("application authentication timed out")??;

    let accepted = auth_result.as_deref().is_some_and(|provided| {
        provided.len() == expected_token.len() && bool::from(provided.ct_eq(expected_token))
    });

    stream
        .write_all(PROTOCOL_MAGIC)
        .await
        .context("failed to write authentication response")?;
    stream
        .write_all(&[u8::from(!accepted)])
        .await
        .context("failed to write authentication status")?;
    stream
        .flush()
        .await
        .context("failed to flush authentication response")?;

    Ok(accepted)
}

async fn read_auth_request(stream: &mut TlsStream<TcpStream>) -> Result<Option<Vec<u8>>> {
    let mut magic = [0_u8; 4];
    stream
        .read_exact(&mut magic)
        .await
        .context("failed to read protocol magic")?;
    if &magic != PROTOCOL_MAGIC {
        bail!("unsupported protocol magic");
    }

    let mut length = [0_u8; 2];
    stream
        .read_exact(&mut length)
        .await
        .context("failed to read token length")?;
    let token_len = usize::from(u16::from_be_bytes(length));
    if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&token_len) {
        bail!("invalid authentication token length");
    }

    let mut token = vec![0_u8; token_len];
    stream
        .read_exact(&mut token)
        .await
        .context("failed to read authentication token")?;
    Ok(Some(token))
}

async fn read_destination(stream: &mut TlsStream<TcpStream>) -> Result<(String, u16)> {
    let atyp = stream
        .read_u8()
        .await
        .context("failed to read destination address type")?;
    let host = match atyp {
        1 => {
            let mut bytes = [0_u8; 4];
            stream.read_exact(&mut bytes).await?;
            std::net::Ipv4Addr::from(bytes).to_string()
        }
        3 => {
            let len = usize::from(stream.read_u8().await?);
            if len == 0 {
                bail!("empty destination domain");
            }
            let mut bytes = vec![0_u8; len];
            stream.read_exact(&mut bytes).await?;
            let domain = String::from_utf8(bytes).context("destination domain is not UTF-8")?;
            if domain.is_empty() || domain.bytes().any(|b| b.is_ascii_control() || b == b' ') {
                bail!("invalid destination domain");
            }
            domain
        }
        4 => {
            let mut bytes = [0_u8; 16];
            stream.read_exact(&mut bytes).await?;
            std::net::Ipv6Addr::from(bytes).to_string()
        }
        _ => bail!("unsupported destination address type"),
    };
    let port = stream
        .read_u16()
        .await
        .context("failed to read destination port")?;
    if port == 0 {
        bail!("destination port cannot be zero");
    }
    Ok((host, port))
}

fn format_destination(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn handle_udp_associate(
    mut tls: TlsStream<TcpStream>,
    peer: SocketAddr,
    shared_socket: Arc<UdpSocket>,
    sessions: UdpSessions,
) -> Result<()> {
    let mut session_id = [0_u8; UDP_SESSION_ID_LEN];
    getrandom::fill(&mut session_id)
        .map_err(|err| anyhow::anyhow!("failed to generate UDP session ID: {err}"))?;
    let (sender, receiver) = mpsc::channel(UDP_SESSION_QUEUE);
    {
        let mut map = sessions.lock().await;
        if map.len() >= MAX_UDP_SESSIONS {
            bail!("UDP session limit reached");
        }
        map.insert(
            session_id,
            UdpSession {
                peer_ip: peer.ip(),
                sender,
            },
        );
    }

    let mut response = [0_u8; 1 + UDP_SESSION_ID_LEN];
    response[0] = 0;
    response[1..].copy_from_slice(&session_id);
    if let Err(err) = tls.write_all(&response).await {
        sessions.lock().await.remove(&session_id);
        return Err(err).context("failed to send UDP association response");
    }
    if let Err(err) = tls.flush().await {
        sessions.lock().await.remove(&session_id);
        return Err(err).context("failed to flush UDP association response");
    }

    info!(%peer, "UDP association established");
    let worker_socket = Arc::clone(&shared_socket);
    let worker_sessions = Arc::clone(&sessions);
    let mut worker = tokio::spawn(async move {
        run_udp_session(worker_socket, session_id, receiver, worker_sessions).await;
    });
    let mut worker_finished = false;

    let mut control = [0_u8; 1];
    loop {
        tokio::select! {
            result = &mut worker => {
                worker_finished = true;
                if let Err(err) = result {
                    warn!(%peer, error = %err, "UDP association worker terminated unexpectedly");
                }
                break;
            }
            read = tls.read(&mut control) => {
                match read {
                    Ok(0) => break,
                    Ok(_) => {
                        warn!(%peer, "unexpected data on UDP association control stream");
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        sessions.lock().await.remove(&session_id);
                        worker.abort();
                        let _ = worker.await;
                        return Err(err).context("UDP association control stream failed");
                    }
                }
            }
        }
    }

    sessions.lock().await.remove(&session_id);
    if !worker_finished {
        worker.abort();
        let _ = worker.await;
    }
    info!(%peer, "UDP association closed");
    Ok(())
}

async fn run_udp(socket: Arc<UdpSocket>, sessions: UdpSessions) {
    let mut buffer = vec![0_u8; 65_535];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((size, peer)) => {
                if size < 4 + UDP_SESSION_ID_LEN + 1 || &buffer[..4] != UDP_PROTOCOL_MAGIC {
                    continue;
                }
                let mut session_id = [0_u8; UDP_SESSION_ID_LEN];
                session_id.copy_from_slice(&buffer[4..4 + UDP_SESSION_ID_LEN]);
                let payload = buffer[4 + UDP_SESSION_ID_LEN..size].to_vec();
                let sender = {
                    let map = sessions.lock().await;
                    map.get(&session_id)
                        .filter(|session| session.peer_ip == peer.ip())
                        .map(|session| session.sender.clone())
                };
                if let Some(sender) = sender {
                    if sender.try_send((peer, payload)).is_err() {
                        debug!(%peer, "UDP session queue full; datagram dropped");
                    }
                }
            }
            Err(err) => error!(error = %err, "UDP receive failed"),
        }
    }
}

async fn run_udp_session(
    shared_socket: Arc<UdpSocket>,
    session_id: [u8; UDP_SESSION_ID_LEN],
    mut receiver: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    sessions: UdpSessions,
) {
    let bind_addr = if shared_socket
        .local_addr()
        .map(|a| a.is_ipv4())
        .unwrap_or(true)
    {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let remote_socket = match UdpSocket::bind(bind_addr).await {
        Ok(socket) => socket,
        Err(err) => {
            error!(error = %err, "failed to bind UDP relay socket");
            sessions.lock().await.remove(&session_id);
            return;
        }
    };
    let mut client_peer = None;
    let mut buffer = vec![0_u8; MAX_UDP_DATAGRAM_SIZE];
    let mut uploaded_bytes = 0_u64;
    let mut downloaded_bytes = 0_u64;
    let mut uploaded_packets = 0_u64;
    let mut downloaded_packets = 0_u64;
    let mut received_from_client_bytes = 0_u64;
    let mut received_from_client_packets = 0_u64;
    let mut report = tokio::time::interval(Duration::from_secs(10));
    report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let idle = tokio::time::sleep(UDP_SESSION_IDLE_TIMEOUT);
    tokio::pin!(idle);
    // DNS lookups run independently so a slow resolver cannot block UDP replies.
    let mut dns_tasks: JoinSet<(
        String,
        u16,
        std::result::Result<(SocketAddr, Vec<u8>), String>,
    )> = JoinSet::new();

    loop {
        tokio::select! {
            _ = report.tick() => {
                info!(
                    received_from_client_bytes,
                    received_from_client_packets,
                    uploaded_bytes,
                    uploaded_packets,
                    downloaded_bytes,
                    downloaded_packets,
                    "UDP relay statistics"
                );
            }
            _ = &mut idle => {
                info!(
                    uploaded_bytes,
                    downloaded_bytes,
                    uploaded_packets,
                    downloaded_packets,
                    "UDP association expired due to inactivity"
                );
                break;
            }
            incoming = receiver.recv() => {
                let Some((peer, packet)) = incoming else { break };
                if packet.len() > MAX_UDP_INNER_PACKET_SIZE {
                    warn!(
                        packet_bytes = packet.len(),
                        max_bytes = MAX_UDP_INNER_PACKET_SIZE,
                        "dropped oversized UDP relay datagram"
                    );
                    continue;
                }
                received_from_client_bytes += packet.len() as u64;
                received_from_client_packets += 1;
                idle.as_mut().reset(tokio::time::Instant::now() + UDP_SESSION_IDLE_TIMEOUT);
                client_peer = Some(peer);

                match parse_udp_destination(&packet) {
                    Ok((host, port, payload)) => {
                        if dns_tasks.len() >= MAX_PENDING_UDP_DNS {
                            warn!(
                                pending = dns_tasks.len(),
                                limit = MAX_PENDING_UDP_DNS,
                                "UDP DNS task limit reached; datagram dropped"
                            );
                            continue;
                        }
                        let payload = payload.to_vec();
                        let prefer_ipv4 = remote_socket
                            .local_addr()
                            .map(|address| address.is_ipv4())
                            .unwrap_or(true);
                        dns_tasks.spawn(async move {
                            let result = match timeout(
                                Duration::from_secs(5),
                                lookup_host((host.as_str(), port)),
                            ).await {
                                Ok(Ok(addresses)) => addresses
                                    .filter(|address| address.is_ipv4() == prefer_ipv4)
                                    .next()
                                    .map(|address| (address, payload))
                                    .ok_or_else(|| "no destination address matches relay socket family".to_owned()),
                                Ok(Err(err)) => Err(format!("DNS lookup failed: {err}")),
                                Err(_) => Err("DNS lookup timed out".to_owned()),
                            };
                            (host, port, result)
                        });
                    }
                    Err(err) => warn!(error = %err, "invalid UDP relay datagram"),
                }
            }
            dns_result = dns_tasks.join_next(), if !dns_tasks.is_empty() => {
                match dns_result {
                    Some(Ok((_, _, Ok((destination, payload))))) => {
                        match remote_socket.send_to(&payload, destination).await {
                            Ok(size) => {
                                uploaded_bytes += size as u64;
                                uploaded_packets += 1;
                            }
                            Err(err) => warn!(%destination, error = %err, "UDP destination send failed"),
                        }
                    }
                    Some(Ok((host, port, Err(reason)))) => {
                        warn!(%host, port, reason, "UDP destination resolution failed");
                    }
                    Some(Err(err)) => warn!(error = %err, "UDP DNS task failed"),
                    None => {}
                }
            }
            received = remote_socket.recv_from(&mut buffer) => {
                match received {
                    Ok((size, source)) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + UDP_SESSION_IDLE_TIMEOUT);
                        if size > MAX_UDP_RESPONSE_PAYLOAD {
                            warn!(
                                %source,
                                packet_bytes = size,
                                max_bytes = MAX_UDP_RESPONSE_PAYLOAD,
                                "dropped oversized UDP response"
                            );
                            continue;
                        }
                        if let Some(client) = client_peer {
                            let packet = build_udp_response(source, &buffer[..size]);
                            let mut framed = Vec::with_capacity(UDP_FRAME_OVERHEAD + packet.len());
                            framed.extend_from_slice(UDP_PROTOCOL_MAGIC);
                            framed.extend_from_slice(&session_id);
                            framed.extend_from_slice(&packet);
                            match shared_socket.send_to(&framed, client).await {
                                Ok(_) => {
                                    downloaded_bytes += size as u64;
                                    downloaded_packets += 1;
                                }
                                Err(err) => warn!(%client, error = %err, "failed to return UDP datagram"),
                            }
                        }
                    }
                    Err(err) => {
                        error!(error = %err, "UDP relay receive failed");
                        break;
                    }
                }
            }
        }
    }

    dns_tasks.abort_all();
    sessions.lock().await.remove(&session_id);
    info!(
        uploaded_bytes,
        downloaded_bytes, uploaded_packets, downloaded_packets, "UDP association closed"
    );
}

fn parse_udp_destination(packet: &[u8]) -> Result<(String, u16, &[u8])> {
    if packet.len() < 1 + 2 {
        bail!("UDP packet is too short");
    }
    let atyp = packet[0];
    let (host, offset) = match atyp {
        1 => {
            if packet.len() < 1 + 4 + 2 {
                bail!("truncated IPv4 UDP address");
            }
            (
                std::net::Ipv4Addr::new(packet[1], packet[2], packet[3], packet[4]).to_string(),
                5,
            )
        }
        3 => {
            if packet.len() < 2 {
                bail!("truncated UDP domain length");
            }
            let len = usize::from(packet[1]);
            if len == 0 || packet.len() < 2 + len + 2 {
                bail!("invalid UDP domain length");
            }
            let host =
                std::str::from_utf8(&packet[2..2 + len]).context("UDP domain is not UTF-8")?;
            (host.to_owned(), 2 + len)
        }
        4 => {
            if packet.len() < 1 + 16 + 2 {
                bail!("truncated IPv6 UDP address");
            }
            let mut bytes = [0_u8; 16];
            bytes.copy_from_slice(&packet[1..17]);
            (std::net::Ipv6Addr::from(bytes).to_string(), 17)
        }
        _ => bail!("unsupported UDP address type"),
    };
    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    if port == 0 {
        bail!("UDP destination port cannot be zero");
    }
    Ok((host, port, &packet[offset + 2..]))
}

fn build_udp_response(source: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(3 + 1 + 16 + 2 + payload.len());
    packet.extend_from_slice(&[0, 0, 0]);
    match source.ip() {
        IpAddr::V4(ip) => {
            packet.push(1);
            packet.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            packet.push(4);
            packet.extend_from_slice(&ip.octets());
        }
    }
    packet.extend_from_slice(&source.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_tokens_outside_configured_length() {
        assert!(!(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&0));
        assert!(!(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&(MAX_TOKEN_LEN + 1)));
    }

    #[test]
    fn protocol_magic_is_four_bytes() {
        assert_eq!(PROTOCOL_MAGIC, b"RNP1");
        assert_eq!(PROTOCOL_MAGIC.len(), 4);
    }

    #[test]
    fn parses_ipv4_udp_destination() {
        let packet = [1, 8, 8, 8, 8, 0x00, 53, 1, 2, 3];
        let (host, port, payload) = parse_udp_destination(&packet).unwrap();
        assert_eq!(host, "8.8.8.8");
        assert_eq!(port, 53);
        assert_eq!(payload, &[1, 2, 3]);
    }

    #[test]
    fn parses_domain_udp_destination() {
        let packet = [
            3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0x01, 0xbb, 9,
        ];
        let (host, port, payload) = parse_udp_destination(&packet).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
        assert_eq!(payload, &[9]);
    }

    #[test]
    fn rejects_truncated_udp_destination() {
        assert!(parse_udp_destination(&[1, 127, 0]).is_err());
        assert!(parse_udp_destination(&[3, 0, 0, 53]).is_err());
        assert!(parse_udp_destination(&[4, 0, 0, 0]).is_err());
    }

    #[test]
    fn token_comparison_requires_equal_lengths() {
        let expected = b"0123456789abcdef0123456789abcdef";
        let same = b"0123456789abcdef0123456789abcdef";
        let different = b"0123456789abcdef0123456789abcdeg";
        assert!(bool::from(expected.ct_eq(same)));
        assert!(!bool::from(expected.ct_eq(different)));
        assert_ne!(expected.len(), b"short".len());
    }

    #[test]
    fn parses_toml_configuration() {
        let contents = r#"
[server]
bind = "0.0.0.0"
port = 25573
tls_cert = "config/server.crt"
tls_key = "config/server.key"
auth_token = "0123456789abcdef0123456789abcdef"

[logging]
level = "info"
"#;
        let config: Config = toml::from_str(contents).expect("valid TOML configuration");
        assert_eq!(config.server.bind, "0.0.0.0");
        assert_eq!(config.server.port, 25573);
        assert_eq!(config.logging.level, "info");
    }
}
