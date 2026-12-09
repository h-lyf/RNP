use anyhow::{Context, Result};
use std::{env, net::SocketAddr};
use tokio::{
    net::{TcpListener, UdpSocket},
    signal,
};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let bind_ip = env::var("RNP_BIND").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = env::var("RNP_PORT")
        .unwrap_or_else(|_| "25573".to_string())
        .parse()
        .context("RNP_PORT must be a valid TCP/UDP port")?;
    let address: SocketAddr = format!("{bind_ip}:{port}")
        .parse()
        .context("invalid RNP_BIND/RNP_PORT address")?;

    // TCP and UDP use independent transport namespaces and may share the same port.
    let tcp = TcpListener::bind(address)
        .await
        .with_context(|| format!("failed to bind TCP on {address}"))?;
    let udp = UdpSocket::bind(address)
        .await
        .with_context(|| format!("failed to bind UDP on {address}"))?;

    info!(%address, "RNP transport bootstrap started");
    info!("TCP listener ready");
    info!("UDP listener ready");
    warn!(
        "Bootstrap build only validates container networking; application encryption, authentication, and forwarding are not implemented yet."
    );

    let tcp_task = tokio::spawn(async move {
        loop {
            match tcp.accept().await {
                Ok((stream, peer)) => {
                    info!(%peer, "TCP connection accepted (bootstrap only)");
                    drop(stream);
                }
                Err(err) => error!(error = %err, "TCP accept failed"),
            }
        }
    });

    let udp_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 2048];
        loop {
            match udp.recv_from(&mut buffer).await {
                Ok((size, peer)) => {
                    info!(%peer, size, "UDP datagram received (bootstrap only; not forwarded)");
                }
                Err(err) => error!(error = %err, "UDP receive failed"),
            }
        }
    });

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
