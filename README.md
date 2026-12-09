# RNP Server

RNP server source code for the PingLess Rust container.

## PingLess deployment

Configure the PingLess server to use this repository:

- Repository: `https://github.com/h-lyf/RNP`
- Branch: `server`
- Docker image: `ghcr.io/ptero-eggs/yolks:rust_latest`
- Server port: `25573` for both TCP and UDP
- Auto update: enable `AUTO_UPDATE=1` to pull the latest commit from the checked-out branch.

Keep the provider startup command unchanged:

```bash
if [[ -d .git ]] && [[ ${AUTO_UPDATE} == "1" ]]; then git pull; fi; cargo run --release
```

The startup command runs from the repository root. PingLess must deploy the `server` branch.

## Files to upload

The server reads its configuration from a fixed path; it does not require environment-variable configuration.

Upload these files through the PingLess file manager:

- `config/config.toml` — copy the contents of [config/config.example.toml](config/config.example.toml), then replace the authentication secret.
- `config/server.crt` — TLS certificate PEM.
- `config/server.key` — TLS private key PEM.

The resulting container layout is:

```text
/home/container/
├── Cargo.toml
├── src/
│   └── main.rs
└── config/
    ├── config.toml
    ├── server.crt
    └── server.key
```

Generate a strong authentication secret on Fedora:

```bash
openssl rand -hex 32
```

Paste the resulting 64-character hexadecimal string into `server.auth_token` in `config/config.toml`. Use the same secret for the future client. Do not commit the real configuration file or private key to GitHub, and do not share the secret in logs or chat.

## Configuration reference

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

| Setting | Description |
|---|---|
| `server.bind` | Local bind address; normally `0.0.0.0` |
| `server.port` | TCP and UDP port; normally `25573` |
| `server.tls_cert` | TLS certificate PEM path |
| `server.tls_key` | TLS private key PEM path |
| `server.auth_token` | Shared secret, 32–256 bytes |
| `logging.level` | Tracing filter, e.g. `info`, `debug`, or `warn` |

Paths are resolved relative to the project root (`/home/container`). The configuration file is loaded on every startup. Invalid or missing settings stop startup with an error.

## TLS certificate

The server loads the certificate and private key from the paths configured in `config/config.toml`. The certificate and private key must be PEM encoded and must match each other. Keep the private key private. The client certificate-verification policy is a separate client-side setting; accepting arbitrary certificates weakens protection against man-in-the-middle attacks.

## Protocol phase 1

The TCP listener accepts TLS 1.3 only. After the TLS handshake, the client sends this authentication request inside the encrypted channel:

- 4 bytes: ASCII `RNP1`
- 2 bytes: unsigned big-endian token length
- 32–256 bytes: shared authentication token

The server responds with 5 bytes:

- 4 bytes: ASCII `RNP1`
- 1 byte: status (`0` accepted, `1` rejected)

The server compares tokens in constant time and applies a 10-second handshake/authentication timeout. The shared token is never transmitted outside TLS.

## Current implementation status

Implemented:
- TCP and UDP listeners sharing port `25573`
- TOML file-based runtime configuration
- TLS 1.3 server handshake on TCP
- Shared-secret authentication inside TLS
- Protocol magic/version marker and bounded token length
- Handshake and authentication timeouts

Not implemented yet:
- QUIC over UDP
- TCP/UDP proxy forwarding
- Multiplexing (MUX)
- Client executable

This is a secure-handshake milestone, not yet a usable proxy. UDP currently remains a listener-only placeholder.

## GitHub Actions

Pushes and pull requests targeting `server` run formatting checks, tests, and a Linux x86_64 server build. After a successful push build, the workflow updates the existing `rnp` Git tag and GitHub Release in place.
