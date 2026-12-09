use anyhow::{Context, Result, bail};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
    version::TLS13,
};
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::BufReader,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket},
    signal,
    sync::Semaphore,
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
    let udp = UdpSocket::bind(address)
        .await
        .with_context(|| format!("failed to bind UDP on {address}"))?;

    info!(%address, "RNP secure transport server started");
    info!("TCP listener ready (TLS 1.3)");
    info!("UDP listener ready (QUIC not enabled in this phase)");
    info!("Authentication is enabled");

    let connection_slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let tcp_task = tokio::spawn(run_tcp(
        tcp,
        tls_acceptor,
        Arc::new(auth_token),
        connection_slots,
    ));
    let udp_task = tokio::spawn(run_udp(udp));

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
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_tcp(stream, peer, acceptor, token).await {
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

async fn run_udp(socket: UdpSocket) {
    let mut buffer = [0_u8; 2048];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((size, peer)) => {
                debug!(%peer, size, "UDP datagram received; QUIC is not enabled yet");
            }
            Err(err) => error!(error = %err, "UDP receive failed"),
        }
    }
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
