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

## TLS certificate without a domain

RNP supports connecting by public IP address. Use a private CA to sign a server certificate whose Subject Alternative Name (SAN) contains the server's IP address. The CA private key stays on your Fedora computer; only the CA certificate is distributed to the client.

Run the following on Fedora. Replace `SERVER_IP` with the public IP address and `25573` with your configured port if different:

```bash
set -euo pipefail

SERVER_IP="SERVER_IP"
mkdir -p "$HOME/rnp-certs"
cd "$HOME/rnp-certs"
umask 077

# Create a private CA. Keep ca.key offline and never upload it.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ca.key
openssl req -x509 -new -sha256 -days 3650 \
  -key ca.key \
  -out ca.crt \
  -subj "/CN=RNP Private CA"

# Create the server private key and certificate request.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out server.key
openssl req -new -key server.key -out server.csr -subj "/CN=RNP Server"

# Sign a server certificate with an IP SAN and server-auth usage.
cat > server.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:${SERVER_IP}
EOF

openssl x509 -req -sha256 -days 825 \
  -in server.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt \
  -extfile server.ext

# Verify the certificate chain and the IP address SAN.
openssl verify -CAfile ca.crt -verify_ip "$SERVER_IP" server.crt

echo "Generated files in: $HOME/rnp-certs"
```

Upload only these two files to PingLess:

- `server.crt` → `config/server.crt`
- `server.key` → `config/server.key`

Keep `ca.key`, `ca.srl`, `server.csr`, and `server.ext` on your Fedora computer. Never commit or upload `ca.key` or `server.key` to GitHub. Give the client `ca.crt` so it can validate the server certificate. The client must verify both the CA chain and the IP address it connects to; do not disable certificate verification.

If the server's public IP changes, generate a new server certificate with the new IP SAN and replace the certificate on PingLess and the trusted client as appropriate.

## Runtime configuration

| Variable | Default | Description |
|---|---|---|
| `RNP_BIND` | `0.0.0.0` | Bind address |
| `RNP_PORT` | `25573` | TCP and UDP port |
| `RNP_TLS_CERT` | `config/server.crt` | TLS certificate PEM path |
| `RNP_TLS_KEY` | `config/server.key` | TLS private key PEM path |
| `RNP_AUTH_TOKEN` | required | Shared authentication secret, 32–256 bytes |
| `RUST_LOG` | `info` | Log filter |

Generate a strong token on Fedora:

```bash
openssl rand -hex 32
```

Set the resulting 64-character hexadecimal value as the PingLess environment variable `RNP_AUTH_TOKEN`. Store the same value securely for the client. Do not put it in source code, command-line arguments, logs, or public files.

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
