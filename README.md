# RNP Server

RNP server source code for the PingLess Rust container.

## PingLess deployment

Configure the PingLess server to use this repository:

- Repository: `https://github.com/h-lyf/RNP`
- Branch: `server`
- Docker image: `ghcr.io/ptero-eggs/yolks:rust_latest`
- Server port: `25573` for both TCP and UDP
- Auto update: enable `AUTO_UPDATE=1` if you want startup to pull the latest commit from the checked-out branch.

The provider's startup command must remain unchanged:

```bash
if [[ -d .git ]] && [[ {{AUTO_UPDATE}} == "1" ]]; then git pull; fi; cargo run --release
```

The startup command runs from the repository root. Therefore, PingLess must clone the `server` branch as its deployed branch. The `git pull` command updates that checked-out branch; it does not switch branches.

## Runtime configuration

The server reads these environment variables:

| Variable | Default | Description |
|---|---|---|
| `RNP_BIND` | `0.0.0.0` | Bind address |
| `RNP_PORT` | `25573` | TCP and UDP port |
| `RUST_LOG` | `info` | Log filter |

TCP and UDP use separate transport namespaces, so both can bind to port `25573`.

## Current implementation status

This is currently a transport bootstrap only. It opens TCP and UDP listeners and logs accepted connections/datagrams. It does **not** yet implement TLS, QUIC, client authentication, proxy forwarding, UDP forwarding, or multiplexing. It is not yet a usable proxy server.

## GitHub Actions

Pushes and pull requests targeting `server` run formatting checks, tests, and a Linux x86_64 server build.

After a successful push build, the workflow updates the existing `rnp` Git tag and GitHub Release in place. It does not create a new versioned release for each build.

The release binary is a separate build artifact. PingLess runs the Rust source from the `server` branch using `cargo run --release`.
