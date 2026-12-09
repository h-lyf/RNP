# RNP Server

Rust TCP proxy server for the RNP SOCKS5 client. PingLess deploys this branch.

## PingLess deployment

Keep the provider startup command unchanged:

```bash
if [[ -d .git ]] && [[ ${AUTO_UPDATE} == "1" ]]; then git pull; fi; cargo run --release
```

Upload the following files into the project root:

- `config/config.toml`
- `config/server.crt`
- `config/server.key`

Example `config/config.toml`:

```toml
[server]
bind = "0.0.0.0"
port = 25573
tls_cert = "config/server.crt"
tls_key = "config/server.key"
auth_token = "REPLACE_WITH_A_RANDOM_64_CHARACTER_HEX_SECRET"

[logging]
level = "info"
```

Generate a token with `openssl rand -hex 32`. Put the same value in the client configuration. Keep the real configuration and private key out of Git.

## Current functionality

- TLS 1.3 over TCP.
- Shared-token authentication inside TLS, compared in constant time.
- SOCKS5 TCP CONNECT forwarding for IPv4, IPv6, and domain names.
- Bidirectional TCP relay.
- Connection and handshake timeouts.
- TCP and UDP sockets can bind the same numeric port.
- SOCKS5 UDP ASSOCIATE with an authenticated UDP relay tied to the TLS control session.
- UDP forwarding for IPv4, IPv6, and domain-name destinations (DNS is resolved by the server).

Not implemented yet: QUIC and MUX. UDP datagrams are carried directly over the server's UDP socket; this is not QUIC.

## Security notes

The SOCKS5 client should listen only on loopback. Anyone holding the shared token can request outbound TCP connections through this server, so keep the token private and protect the PingLess configuration. Consider network-level destination restrictions if this server is exposed to untrusted users.

## GitHub Actions

Pushes to `server` run formatting, tests, and a Linux x86_64 build. The workflow updates the stable `rnp` release in place while preserving client assets.
