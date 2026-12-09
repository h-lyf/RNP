# RNP Client

Rust SOCKS5 client for the RNP server.

## Requirements

- Fedora/Linux x86_64 (the GitHub Actions binary targets x86_64 GNU/Linux).
- An RNP server deployed from the `server` branch.
- The same authentication token configured on the server.

## Configuration

Create `config/client.toml`:

```toml
[client]
listen = "127.0.0.1:1080"
server_addr = "your-server.example.com:25573"
# Used as TLS SNI only; it is not checked against the server certificate.
server_name = "your-server.example.com"
auth_token = "REPLACE_WITH_THE_SERVER_TOKEN"

[logging]
level = "info"
```

The client accepts any server certificate, including self-signed certificates without a SAN or a trusted CA. It still verifies the TLS handshake signature using the public key in the presented certificate and restricts the connection to TLS 1.3. The `server_name` setting is used only for TLS SNI; it is not checked against the certificate.

**Security warning:** because the certificate chain and server identity are not authenticated, an active man-in-the-middle can impersonate the server and intercept traffic. TLS still encrypts each connection, but encryption alone does not prove that you connected to the intended server. The shared authentication token is still required by the RNP server.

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
- TLS 1.3 with encryption and TLS handshake signature verification; server certificate chain and identity are not validated (any self-signed certificate is accepted).
- Shared-token authentication.
- Concurrent TCP tunnels (up to 256 local sessions).

- SOCKS5 UDP ASSOCIATE using a local UDP socket and an authenticated server-side UDP relay.
- UDP datagrams support IPv4, IPv6, and domain-name destinations; DNS resolution occurs on the server.

Not implemented: QUIC and MUX. UDP forwarding uses the RNP UDP relay protocol, not QUIC.

## GitHub Actions

Pushes to `client` run formatting, tests, and a Linux x86_64 release build. The workflow updates the stable `rnp` GitHub Release in place and uploads client-specific filenames without replacing the server binary or its checksum files.
