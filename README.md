# RNP Client

Rust SOCKS5 client for the RNP server.

## Requirements

- Fedora/Linux x86_64 (the GitHub Actions binary targets x86_64 GNU/Linux).
- An RNP server deployed from the `server` branch.
- The server's CA certificate and the same authentication token configured on the server.

## Configuration

Create `config/client.toml`:

```toml
[client]
listen = "127.0.0.1:1080"
server_addr = "your-server.example.com:25573"
# Must match a DNS SAN or IP SAN in the server certificate.
server_name = "your-server.example.com"
tls_ca = "config/server.crt"
auth_token = "REPLACE_WITH_THE_SERVER_TOKEN"

[logging]
level = "info"
```

The client validates the server certificate chain against `tls_ca` and validates its identity against `server_name`. Do not disable certificate validation or use a certificate without the matching DNS/IP SAN.

Keep `config/client.toml` and private credentials out of Git.

## Run

Download `rnp-client-linux-x86_64` from the fixed [RNP Release](https://github.com/h-lyf/RNP/releases/tag/rnp), make it executable if needed, and run it from a directory containing `config/client.toml`:

```bash
chmod +x ./rnp-client-linux-x86_64
./rnp-client-linux-x86_64
```

Configure applications to use SOCKS5 at `127.0.0.1:1080`. For example:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

## Supported functionality

- SOCKS5 no-authentication on loopback.
- CONNECT for IPv4, IPv6, and ASCII/IDNA domain names.
- TLS 1.3 with certificate-chain and server-name validation.
- Shared-token authentication.
- Concurrent TCP tunnels (up to 256 local sessions).

Not implemented: SOCKS5 UDP ASSOCIATE, QUIC, UDP forwarding, and MUX.

## GitHub Actions

Pushes to `client` run formatting, tests, and a Linux x86_64 release build. The workflow updates the stable `rnp` GitHub Release in place and uploads client-specific filenames without replacing the server binary or its checksum files.
