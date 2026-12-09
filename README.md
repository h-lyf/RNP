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
if [[ -d .git ]] && [[ {{AUTO_UPDATE}} == "1" ]]; then git pull; fi; cargo run --release
```

The startup command runs from the repository root. PingLess must deploy the `server` branch.

## Required runtime files

The server requires:

- `Cargo.toml`
- `src/main.rs`
- `config/server.crt` (PEM certificate chain)
- `config/server.key` (PEM private key)

The certificate and private key must match. Keep the private key secret and do not commit it to Git.

## Runtime configuration

| Variable | Default | Description |
|---|---|---|
| `RNP_BIND` | `0.0.0.0` | Bind address |
| `RNP_PORT` | `25573` | TCP and UDP port |
| `RNP_TLS_CERT` | `config/server.crt` | TLS certificate PEM path |
| `RNP_TLS_KEY` | `config/server.key` | TLS private key PEM path |
| `RNP_AUTH_TOKEN` | required | Shared authentication secret, 32–256 bytes |
| `RUST_LOG` | `info` | Log filter |

Generate a strong token on a trusted machine, for example:

```bash
openssl rand -hex 32
```

Set the resulting value as the PingLess environment variable `RNP_AUTH_TOKEN`. Do not put the token in source code, command-line arguments, logs, or public files.

Create or obtain a TLS certificate for the server hostname. Upload the certificate chain and matching private key to the paths configured above. The client must validate the server certificate; do not disable certificate verification in production.

TCP and UDP use separate transport namespaces, so both can bind to port `25573`.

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
