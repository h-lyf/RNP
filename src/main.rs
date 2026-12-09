use anyhow::{Context, Result, bail};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{CertificateDer, ServerName, UnixTime},
    version::TLS13,
    ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use serde::Deserialize;
use std::{fs, net::{IpAddr, SocketAddr}, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket, lookup_host},
    signal,
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

const CONFIG_PATH: &str = "config/client.toml";
const MAGIC: &[u8; 4] = b"RNP1";
const UDP_MAGIC: &[u8; 4] = b"RNU1";
const UDP_SESSION_ID_LEN: usize = 16;
const MAX_CONNECTIONS: usize = 256;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_DOMAIN_LEN: usize = 255;
const MAX_UDP_DATAGRAM_SIZE: usize = 65_507;
const UDP_FRAME_OVERHEAD: usize = 4 + UDP_SESSION_ID_LEN;
const MAX_UDP_INNER_PACKET_SIZE: usize = MAX_UDP_DATAGRAM_SIZE - UDP_FRAME_OVERHEAD;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config { client: ClientSettings, logging: LoggingSettings }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientSettings {
    listen: String,
    server_addr: String,
    server_name: String,
    auth_token: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoggingSettings { level: String }

impl Config {
    fn load() -> Result<Self> {
        let data = fs::read_to_string(CONFIG_PATH)
            .with_context(|| format!("failed to read {CONFIG_PATH}"))?;
        let config: Self = toml::from_str(&data).context("invalid client TOML configuration")?;
        if !(32..=256).contains(&config.client.auth_token.len()) {
            bail!("client.auth_token must contain 32 to 256 bytes");
        }
        if config.client.server_name.trim().is_empty() {
            bail!("client.server_name cannot be empty");
        }
        Ok(config)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let config = Config::load()?;
    let filter = EnvFilter::try_new(&config.logging.level).context("invalid logging.level")?;
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let tls = build_tls_connector()?;
    let listen: SocketAddr = config.client.listen.parse().context("client.listen must be a socket address")?;
    let server_addr = config.client.server_addr.clone();
    let server_name = config.client.server_name.clone();
    let token = Arc::new(config.client.auth_token.into_bytes());

    let listener = TcpListener::bind(listen).await.with_context(|| format!("cannot bind SOCKS5 listener at {listen}"))?;
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    info!(%listen, server = %server_addr, "RNP SOCKS5 client listening");

    loop {
        tokio::select! {
            result = listener.accept() => match result {
                Ok((stream, peer)) => {
                    let permit = match Arc::clone(&slots).try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => { warn!(%peer, "connection limit reached"); continue; }
                    };
                    let tls = tls.clone();
                    let server_addr = server_addr.clone();
                    let server_name = server_name.clone();
                    let token = Arc::clone(&token);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = handle_socks(stream, &server_addr, &server_name, token.as_slice(), tls).await {
                            warn!(%peer, error = %err, "SOCKS5 session failed");
                        }
                    });
                }
                Err(err) => error!(error = %err, "SOCKS5 accept failed"),
            },
            result = signal::ctrl_c() => {
                result.context("failed to listen for Ctrl-C")?;
                info!("shutdown requested");
                break;
            }
        }
    }
    Ok(())
}

/// Accepts any server certificate while still verifying the TLS handshake
/// signature with the public key contained in that certificate.
///
/// This deliberately skips certificate-chain, validity-period, and hostname
/// checks. TLS 1.3 encryption remains enabled, but the connection is vulnerable
/// to man-in-the-middle attacks because the server identity is not authenticated.
#[derive(Debug)]
struct AcceptAnyCertificate {
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

fn build_tls_connector() -> Result<TlsConnector> {
    let provider = rustls::crypto::ring::default_provider();
    let verifier = AcceptAnyCertificate {
        supported: provider.signature_verification_algorithms,
    };

    let config = ClientConfig::builder_with_protocol_versions(&[&TLS13])
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(config)))
}

async fn handle_socks(
    mut local: TcpStream,
    server_addr: &str,
    server_name: &str,
    token: &[u8],
    connector: TlsConnector,
) -> Result<()> {
    let mut greeting = [0_u8; 2];
    timeout(IO_TIMEOUT, local.read_exact(&mut greeting)).await.context("SOCKS greeting timeout")??;
    if greeting[0] != 5 { bail!("unsupported SOCKS version"); }
    let mut methods = vec![0_u8; usize::from(greeting[1])];
    timeout(IO_TIMEOUT, local.read_exact(&mut methods)).await.context("SOCKS methods timeout")??;
    if !methods.contains(&0) {
        local.write_all(&[5, 0xff]).await?;
        bail!("client does not offer no-authentication method");
    }
    local.write_all(&[5, 0]).await?;

    let mut header = [0_u8; 4];
    timeout(IO_TIMEOUT, local.read_exact(&mut header)).await.context("SOCKS request timeout")??;
    if header[0] != 5 { bail!("invalid SOCKS request version"); }
    if header[1] == 3 {
        if header[2] != 0 {
            send_socks_reply(&mut local, 1).await?;
            bail!("reserved SOCKS field is not zero");
        }
        return handle_udp_associate(local, header[3], server_addr, server_name, token, connector).await;
    }
    if header[1] != 1 {
        send_socks_reply(&mut local, 7).await?;
        bail!("unsupported SOCKS5 command");
    }
    if header[2] != 0 {
        send_socks_reply(&mut local, 1).await?;
        bail!("reserved SOCKS field is not zero");
    }
    let (atyp, address) = read_socks_address(&mut local, header[3]).await?;
    let port = timeout(IO_TIMEOUT, local.read_u16()).await.context("SOCKS port timeout")??;
    if port == 0 { send_socks_reply(&mut local, 1).await?; bail!("destination port is zero"); }

    let remote = connect_server(server_addr).await?;
    let name = ServerName::try_from(server_name.to_owned()).context("invalid TLS server_name")?;
    let mut tls = timeout(IO_TIMEOUT, connector.connect(name, remote)).await.context("TLS handshake timeout")??;

    let token_len = u16::try_from(token.len()).context("token is too long")?;
    tls.write_all(MAGIC).await?;
    tls.write_u16(token_len).await?;
    tls.write_all(token).await?;
    tls.flush().await?;

    let mut response = [0_u8; 5];
    timeout(IO_TIMEOUT, tls.read_exact(&mut response)).await.context("authentication response timeout")??;
    if &response[..4] != MAGIC { bail!("server returned invalid protocol magic"); }
    if response[4] != 0 { bail!("server rejected authentication token"); }

    tls.write_u8(0x01).await?;
    tls.write_u8(atyp).await?;
    tls.write_all(&address).await?;
    tls.write_u16(port).await?;
    tls.flush().await?;
    let status = timeout(IO_TIMEOUT, tls.read_u8()).await.context("destination response timeout")??;
    if status != 0 {
        send_socks_reply(&mut local, 5).await?;
        bail!("server could not connect to destination");
    }
    send_socks_reply(&mut local, 0).await?;
    let (up, down) = copy_bidirectional(&mut local, &mut tls)
        .await
        .map_err(|err| anyhow::anyhow!("SOCKS TCP relay I/O error: {err}"))?;
    debug!(uploaded = up, downloaded = down, "SOCKS tunnel finished");
    Ok(())
}

async fn handle_udp_associate(
    mut local: TcpStream,
    requested_atyp: u8,
    server_addr: &str,
    server_name: &str,
    token: &[u8],
    connector: TlsConnector,
) -> Result<()> {
    let _client_requested_bound = read_socks_address(&mut local, requested_atyp).await?;
    let _client_requested_port = timeout(IO_TIMEOUT, local.read_u16())
        .await.context("UDP ASSOCIATE port timeout")??;

    // Bind the relay socket to the wildcard interface, not 127.0.0.1.
    // The SOCKS TCP connection's local address is used only as the address
    // advertised back to the local application.
    let remote = connect_server(server_addr).await?;
    let remote_peer = remote.peer_addr()?;
    let udp_bind = if remote_peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let udp = UdpSocket::bind(udp_bind).await.context("failed to bind local UDP socket")?;
    let udp_port = udp.local_addr()?.port();
    let advertised_ip = local.local_addr()?.ip();
    let local_udp = SocketAddr::new(advertised_ip, udp_port);
    let server_socket = remote_peer;

    let name = ServerName::try_from(server_name.to_owned()).context("invalid TLS server_name")?;
    let mut tls = timeout(IO_TIMEOUT, connector.connect(name, remote))
        .await.context("TLS handshake timeout")??;

    let token_len = u16::try_from(token.len()).context("token is too long")?;
    tls.write_all(MAGIC).await?;
    tls.write_u16(token_len).await?;
    tls.write_all(token).await?;
    tls.flush().await?;

    let mut auth = [0_u8; 5];
    timeout(IO_TIMEOUT, tls.read_exact(&mut auth)).await.context("authentication response timeout")??;
    if &auth[..4] != MAGIC || auth[4] != 0 {
        bail!("server rejected UDP association authentication");
    }
    tls.write_u8(0x03).await?;
    tls.flush().await?;

    let mut association = [0_u8; 1 + UDP_SESSION_ID_LEN];
    timeout(IO_TIMEOUT, tls.read_exact(&mut association))
        .await.context("UDP association response timeout")??;
    if association[0] != 0 {
        bail!("server rejected UDP association");
    }
    let session_id = &association[1..];

    let mut reply = Vec::with_capacity(10);
    reply.extend_from_slice(&[5, 0, 0]);
    match local_udp.ip() {
        IpAddr::V4(ip) => {
            reply.push(1);
            reply.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            reply.push(4);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&local_udp.port().to_be_bytes());
    local.write_all(&reply).await?;
    local.flush().await?;

    info!(%local_udp, %server_socket, "SOCKS5 UDP association ready");

    let mut udp_buffer = vec![0_u8; MAX_UDP_DATAGRAM_SIZE];
    let mut tcp_buffer = [0_u8; 1];
    let mut client_peer: Option<SocketAddr> = None;
    let mut uploaded_bytes = 0_u64;
    let mut downloaded_bytes = 0_u64;
    let mut uploaded_packets = 0_u64;
    let mut downloaded_packets = 0_u64;
    let mut report = tokio::time::interval(Duration::from_secs(10));
    report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = report.tick() => {
                info!(
                    uploaded_bytes,
                    uploaded_packets,
                    downloaded_bytes,
                    downloaded_packets,
                    "SOCKS5 UDP relay statistics"
                );
            }
            received = udp.recv_from(&mut udp_buffer) => {
                let (size, source) = received.context("UDP receive failed")?;
                if source == server_socket {
                    if size < 4 + UDP_SESSION_ID_LEN + 3
                        || &udp_buffer[..4] != UDP_MAGIC
                        || &udp_buffer[4..4 + UDP_SESSION_ID_LEN] != session_id {
                        continue;
                    }
                    if size > MAX_UDP_DATAGRAM_SIZE {
                        warn!(
                            packet_bytes = size,
                            max_bytes = MAX_UDP_DATAGRAM_SIZE,
                            "dropped oversized UDP relay response"
                        );
                        continue;
                    }
                    if let Some(client) = client_peer {
                        let payload_size = size - UDP_FRAME_OVERHEAD;
                        if payload_size > MAX_UDP_INNER_PACKET_SIZE {
                            warn!(
                                packet_bytes = payload_size,
                                max_bytes = MAX_UDP_INNER_PACKET_SIZE,
                                "dropped oversized SOCKS5 UDP response"
                            );
                            continue;
                        }
                        udp.send_to(&udp_buffer[4 + UDP_SESSION_ID_LEN..size], client)
                            .await.context("failed to return UDP packet to SOCKS application")?;
                        downloaded_bytes += payload_size as u64;
                        downloaded_packets += 1;
                    }
                } else {
                    if source.ip() != local.peer_addr()?.ip() {
                        debug!(%source, "ignored UDP packet from a different client IP");
                        continue;
                    }
                    if size < 4 || udp_buffer[0] != 0 || udp_buffer[1] != 0 || udp_buffer[2] != 0 {
                        continue;
                    }
                    if size - 3 > MAX_UDP_INNER_PACKET_SIZE {
                        warn!(
                            packet_bytes = size - 3,
                            max_bytes = MAX_UDP_INNER_PACKET_SIZE,
                            "dropped oversized SOCKS5 UDP datagram"
                        );
                        continue;
                    }
                    client_peer = Some(source);
                    let mut framed = Vec::with_capacity(UDP_FRAME_OVERHEAD + size - 3);
                    framed.extend_from_slice(UDP_MAGIC);
                    framed.extend_from_slice(session_id);
                    framed.extend_from_slice(&udp_buffer[3..size]);
                    udp.send_to(&framed, server_socket).await.context("failed to send UDP packet to server")?;
                    uploaded_bytes += (size - 3) as u64;
                    uploaded_packets += 1;
                }
            }
            read = tls.read(&mut tcp_buffer) => {
                match read {
                    Ok(0) => break,
                    Ok(_) => {
                        warn!("unexpected data on UDP association control connection");
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err).context("UDP association control connection failed"),
                }
            }
        }
    }
    info!(
        uploaded_bytes,
        downloaded_bytes,
        uploaded_packets,
        downloaded_packets,
        "SOCKS5 UDP association closed"
    );
    Ok(())
}

async fn read_socks_address(stream: &mut TcpStream, atyp: u8) -> Result<(u8, Vec<u8>)> {
    match atyp {
        1 => { let mut b = vec![0; 4]; timeout(IO_TIMEOUT, stream.read_exact(&mut b)).await.context("IPv4 read timeout")??; Ok((1, b)) }
        4 => { let mut b = vec![0; 16]; timeout(IO_TIMEOUT, stream.read_exact(&mut b)).await.context("IPv6 read timeout")??; Ok((4, b)) }
        3 => {
            let len = timeout(IO_TIMEOUT, stream.read_u8()).await.context("domain length timeout")?? as usize;
            if len == 0 || len > MAX_DOMAIN_LEN { bail!("invalid SOCKS domain length"); }
            let mut b = vec![0; len];
            timeout(IO_TIMEOUT, stream.read_exact(&mut b)).await.context("domain read timeout")??;
            if !b.is_ascii() || b.iter().any(|c| *c <= 0x20 || *c == 0x7f) { bail!("SOCKS domain must be valid ASCII/IDNA"); }
            let mut encoded = Vec::with_capacity(len + 1);
            encoded.push(len as u8);
            encoded.extend_from_slice(&b);
            Ok((3, encoded))
        }
        _ => bail!("unsupported SOCKS address type"),
    }
}

async fn send_socks_reply(stream: &mut TcpStream, code: u8) -> Result<()> {
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    stream.flush().await?;
    Ok(())
}

async fn connect_server(address: &str) -> Result<TcpStream> {
    let mut addrs = timeout(IO_TIMEOUT, lookup_host(address)).await.context("server DNS lookup timeout")??;
    let mut last_error = None;
    while let Some(addr) = addrs.next() {
        match timeout(IO_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_error = Some(err),
            Err(_) => last_error = Some(std::io::Error::new(std::io::ErrorKind::TimedOut, "server connection timeout")),
        }
    }
    Err(last_error.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "server address resolved to no IP addresses"))).context("failed to connect to RNP server")
}
