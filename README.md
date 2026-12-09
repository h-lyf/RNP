# RNP

RNP is a Rust networking project. The first repository milestone is a small runtime bootstrap for the PingLess Rust container.

## PingLess runtime

The repository is arranged so the provider's fixed startup command works from the repository root:

```bash
cargo run --release
```

The default listener configuration is TCP and UDP on `0.0.0.0:25573`. TCP and UDP can bind the same numeric port because they are separate transport protocols.

Optional environment variables:

| Variable | Default | Description |
|---|---|---|
| `RNP_BIND` | `0.0.0.0` | Bind address |
| `RNP_PORT` | `25573` | Shared TCP/UDP port |
| `RUST_LOG` | `info` | Log filter |

## Current milestone

This bootstrap only verifies that the Rust container can start and bind both TCP and UDP on the assigned port. It does **not** yet implement TLS, QUIC, client authentication, proxying, UDP forwarding, or multiplexing. Those features must be added and tested as separate milestones; this bootstrap must not be mistaken for a usable encrypted proxy.

## GitHub Actions

Every push or pull request to `main` runs formatting, tests, and a release build for Linux x86_64. The server artifact is uploaded as `rnp-server-linux-x86_64`.

PingLess's fixed startup command remains compatible:

```bash
if [[ -d .git ]] && [[ {{AUTO_UPDATE}} == "1" ]]; then git pull; fi; cargo run --release
```
