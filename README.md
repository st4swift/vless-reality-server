# Minimal VLESS + REALITY + Vision Server (Go)

**English** | [中文](README.cn.md) | **Version:** `2.2.7`

A minimal, auditable, single-port multi-user **VLESS + REALITY + Vision** proxy server written in Go for **Debian 13 (`x86_64` / `arm64`)**. The core implementation is ~800 lines of Go that directly reuses the official `github.com/xtls/reality` package for TLS 1.3 camouflage handshakes and lossless fallback, stripping away routing engines, web panels, and dozens of unused protocols to keep the attack surface minimal while preserving upstream anti-censorship characteristics.

## Table of Contents

1. [Key Features](#key-features)
2. [Project Layout](#project-layout)
3. [How It Works](#how-it-works)
4. [One-Click VPS Deployment (Debian 13)](#one-click-vps-deployment-debian-13)
5. [Camouflage Destination Benchmarking & Selection](#camouflage-destination-benchmarking--selection)
6. [Single-Port Multi-User Management & CLI Reference](#single-port-multi-user-management--cli-reference)
7. [Configuration Reference](#configuration-reference)
8. [Client Setup & IPv6 Support](#client-setup--ipv6-support)
9. [Local macOS + OrbStack Build & End-to-End Testing](#local-macos--orbstack-build--end-to-end-testing)
10. [Security Hardening & Performance Notes](#security-hardening--performance-notes)
11. [Troubleshooting](#troubleshooting)

## Key Features

- **Upstream REALITY Fingerprint & Post-Quantum Security**: Directly calls `github.com/xtls/reality` with hybrid post-quantum `X25519MLKEM768` key exchange, optional **FIPS 204 ML-DSA-65** certificate signing (using Go 1.27+ stdlib `crypto/mldsa`, zero extra dependencies), and automatic post-handshake record length probing (`DetectPostHandshakeRecordsLens`). Unauthenticated or active-probe connections are transparently forwarded byte-for-byte to the real camouflage destination.
- **Full `xtls-rprx-vision` Zero-Copy Relay**: Implements inner TLS 1.3 sniffing, randomized padding, and `direct` mode switching. Drains internal `input` and `rawInput` buffers from `reality.Conn` safely across both Go 1.24–1.26 value fields and Go 1.27+ pointer fields before handing off to raw `*net.TCPConn` (`splice(2)` zero-copy on Linux), and closes only the underlying socket on exit so no outer TLS `close_notify` leaks into the inner stream.
- **Single-Port Multi-User with Per-User ShortID Binding**: Supports multiple named users on a single TCP 443 port, each with an independent UUID and optional dedicated `short_id` enforced on connection; includes built-in `user add / del / list` CLI subcommands for atomic JSON updates.
- **Native IPv4 / IPv6 Dual-Stack**: Listening on `:443` binds dual-stack `[::]:443` on Linux, accepting both IPv4 and IPv6 clients, with dual-stack outbound dialing for TCP and standard VLESS UDP frames.
- **Built-In Anti-SSRF & DNS Rebinding Protection**: `block_private_ip: true` by default — resolves domains first and dials the validated IP directly, blocking loopback, private RFC 1918/ULA, link-local, multicast, unspecified, and CGNAT (`100.64.0.0/10`) addresses.
- **Zero Runtime Dependencies**: Static binary (`CGO_ENABLED=0`, ~7.7 MB) with no glibc dependency, paired with a dedicated non-login `vless` system user and hardened `systemd` sandboxing.

## Project Layout

```text
vless-reality-server/
├── main.go               # Entry point, CLI subcommand dispatch, dual-stack TCP listener, REALITY accept
├── config.go             # JSON config loader, multi-user & ShortID validation, reality.Config builder
├── vless.go              # VLESS v0 header & zero-dep Protobuf Addons parser, anti-SSRF dialer, TCP/UDP relay
├── vision.go             # xtls-rprx-vision padding state machine, inner TLS 1.3 sniffer, direct splice switch
├── users.go              # Built-in multi-user CLI (user add / del / list) & vless:// URI generator
├── keygen.go             # Built-in key utility (keygen for UUID/X25519/ShortID/ML-DSA-65, pubkey/mldsa65 derivation)
├── go.mod / go.sum       # Go module definition & official reality dependency checksums
├── config.example.json   # Multi-user configuration template
├── vless-server.service  # Hardened Debian 13 systemd unit (dedicated vless user + syscall sandbox)
├── deploy.sh             # One-click VPS build-from-source, dest benchmark/selection, install & user manager
├── Makefile              # Local build & linux/amd64 cross-compilation targets
├── run-orbstack.sh       # One-click macOS OrbStack build & local test server launcher (:8443)
├── test-orbstack.sh      # Second-terminal E2E test script (REALITY fallback + Xray Vision client)
├── README.md             # English documentation
└── README.cn.md          # Chinese documentation (中文文档)
```

## How It Works

Each client connection flows through four clean stages:

1. **TCP Accept (`main.go`)**: Accepts the raw socket, enables `TCP_NODELAY`, and hands it to `reality.Server(ctx, rawConn, cfg)` with a 15-second handshake timeout.
2. **REALITY Auth or Transparent Fallback**:
   - Invalid / active probe traffic (browsers, scanners, DPI probes): `reality.Server` seamlessly proxies the already-read `ClientHello` and all subsequent bytes to `dest` (e.g., `www.microsoft.com:443`), presenting the real site's certificate and TLS behavior.
   - Valid client (matching `ShortID` and timestamp within `max_time_diff_ms`): Completes the TLS 1.3 handshake and returns an authenticated `realityConn`.
3. **VLESS v0 Parsing & Authorization (`vless.go`)**: Reads version, 16-byte UUID, Protobuf `Addons` (`Flow`), command (`TCP`/`UDP`), and destination address; verifies per-user `short_id` binding if configured; resolves and checks the target IP against private-IP rules before dialing.
4. **Vision Padding & Zero-Copy Handoff (`vision.go`)**:
   - Applies randomized padding to initial packets to eliminate TLS-in-TLS length fingerprints while sniffing inner TLS records.
   - Once inner TLS 1.3 `Application Data` is detected, exchanges `0x02` (`CommandPaddingDirect`), drains any residual bytes buffered inside `realityConn`, and switches directly to `rawConn <-> targetConn` (`splice(2)` zero-copy in the Linux kernel).
   - For non-TLS or inner TLS 1.2 traffic, exchanges `0x01` (`CommandPaddingEnd`) and stays encrypted inside the outer REALITY TLS 1.3 tunnel without padding.

## One-Click VPS Deployment (Debian 13)

### Option 1: Build from Source Directly on the VPS (Recommended)

Upload the project directory to your Debian 13 VPS. `deploy.sh` automatically detects the Go source, installs Debian 13's `golang-go` package via `apt-get` if Go is missing, builds a static binary, benchmarks camouflage targets, and configures `systemd`:

```bash
# 1. Upload the project directory from macOS to your VPS
scp -r /Users/st/Downloads/GWF/vless-reality-server root@YOUR_VPS_IP:/root/

# 2. SSH into the VPS and run one-click build, benchmark, and install
ssh root@YOUR_VPS_IP
cd /root/vless-reality-server
sudo ./deploy.sh
```

### Option 2: Install Using a Prebuilt Binary (No Go Required on VPS)

If you already cross-compiled `dist/vless-server-linux-amd64` locally or in OrbStack, upload only the binary and `deploy.sh` — the script automatically detects the binary and skips compilation:

```bash
scp /Users/st/Downloads/GWF/vless-reality-server/dist/vless-server-linux-amd64 \
    /Users/st/Downloads/GWF/vless-reality-server/deploy.sh \
    root@YOUR_VPS_IP:/root/

ssh root@YOUR_VPS_IP "sudo /root/deploy.sh"
```

### Advanced Deployment Options

```bash
# Non-interactive deployment (auto-picks the fastest HTTP 200 + TLS 1.3 + H2 dest)
sudo ./deploy.sh --auto

# Initialize multiple users on first deploy (comma-separated)
sudo INIT_USERS="mac,iphone,ipad" ./deploy.sh --auto

# Override port and camouflage site directly (skips interactive benchmark)
sudo PORT=443 DEST="www.apple.com:443" SNI="www.apple.com" ./deploy.sh

# Smooth binary upgrade (preserves existing /etc/vless-server/config.json and all users)
sudo ./deploy.sh

# Re-select camouflage site and rotate all keys
sudo ./deploy.sh --force-new-keys
```

## Camouflage Destination Benchmarking & Selection

Because REALITY forwards active probes to `dest` in real time, **lower TCP connect latency from your VPS to `dest` makes fallback indistinguishable from the real site**.

Run the standalone benchmark on your VPS at any time without modifying your active config:

```bash
sudo ./deploy.sh --probe
```

The script concurrently probes 12 global Anycast candidates and ranks them by compliance and latency:

| Metric | Target | Notes |
| :--- | :--- | :--- |
| **TCP Latency** | `< 5ms` ideal, `< 20ms` good | Indicates same-city / same-IX CDN edge proximity |
| **TLS Version** | **TLS 1.3** required | Verified via `curl --tlsv1.3` |
| **HTTP Version** | **HTTP/2** required | Verified via `curl --http2` |
| **HTTP Status** | **200** preferred | Avoid domains that `301`/`302` redirect (e.g., apex -> `www.`) |

During interactive deployment, you can pick a ranked number, press Enter for `#1`, or type any custom domain (which is verified live for TLS 1.3 + HTTP/2 before saving). For deeper verification of hop count and OCSP Stapling:

```bash
mtr -r -c 5 www.microsoft.com
openssl s_client -connect www.microsoft.com:443 -servername www.microsoft.com -tls1_3 -status </dev/null 2>/dev/null | grep -E "Protocol|OCSP"
```

## Single-Port Multi-User Management & CLI Reference

### Via `deploy.sh` (Recommended — handles permissions and restarts service)

```bash
# Add a user (generates unique UUID + dedicated ShortID, restarts service, prints URI)
sudo ./deploy.sh --add-user iphone

# Remove a user by username or UUID (refuses to delete the last remaining user)
sudo ./deploy.sh --del-user iphone

# List all users with ready-to-import IPv4 and IPv6 vless:// URIs
sudo ./deploy.sh --list-users
```

### Direct `vless-server` CLI Subcommands

```bash
# Generate a fresh UUIDv4, X25519 keypair, 8-byte ShortID, and ML-DSA-65 seed/verify keypair
/usr/local/bin/vless-server keygen

# Derive the Base64URL X25519 public key (pbk) from a private key
/usr/local/bin/vless-server pubkey "<PRIVATE_KEY>"

# Generate a new ML-DSA-65 seed/verify pair, or derive mldsa65_verify (pqv) from an existing seed
/usr/local/bin/vless-server mldsa65 ["<MLDSA65_SEED>"]

# Manage users directly in config.json (restart vless-server afterward)
sudo /usr/local/bin/vless-server user add  -c /etc/vless-server/config.json -name bob -ip 1.2.3.4
sudo /usr/local/bin/vless-server user del  -c /etc/vless-server/config.json -name bob
sudo /usr/local/bin/vless-server user list -c /etc/vless-server/config.json -ip 1.2.3.4

# Show version
/usr/local/bin/vless-server --version

# Run server foreground
/usr/local/bin/vless-server -c /etc/vless-server/config.json
```

## Configuration Reference

Default production path: `/etc/vless-server/config.json` (mode `0640`, owner `root:vless`):

```json
{
  "listen": ":443",
  "users": [
    {
      "name": "main",
      "uuid": "64d9bbb7-f916-44b8-aff0-fc5fedadad6f",
      "short_id": "c155b4c06f6ddfc5"
    },
    {
      "name": "iphone",
      "uuid": "e7f5c106-8594-4913-b6db-8af8d2a98175",
      "short_id": "9a01fe2345bc6789"
    }
  ],
  "private_key": "BASE64URL_X25519_PRIVATE_KEY",
  "mldsa65_seed": "",
  "dest": "www.microsoft.com:443",
  "server_names": [
    "www.microsoft.com"
  ],
  "short_ids": [],
  "max_time_diff_ms": 60000,
  "block_private_ip": true,
  "debug": false
}
```

| Field | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `listen` | Yes | `:443` | Listen address (`:443` binds dual-stack IPv4 + IPv6 on Linux) |
| `users` | Yes* | — | Named multi-user list (`name`, `uuid`, and optional dedicated `short_id` bound strictly to that user) |
| `uuids` | No* | — | Legacy flat UUID string array kept for backward compatibility (at least one of `users` or `uuids` is required) |
| `private_key` | Yes | — | Server X25519 private key (32-byte Base64URL from `vless-server keygen`) |
| `mldsa65_seed` | No | `""` | Optional 32-byte Base64URL ML-DSA-65 seed (from `vless-server mldsa65`) enabling FIPS 204 post-quantum REALITY certificate signing; leave empty to disable |
| `dest` | Yes | — | Camouflage target in `host:443` format |
| `server_names` | Yes | — | Allowed client SNIs (must be valid on `dest`'s certificate) |
| `short_ids` | No | `[]` | Additional global allowed ShortIDs (even hex length, max 16 chars); can be empty when using `users[].short_id` |
| `max_time_diff_ms` | No | `60000` | Maximum allowed clock skew in milliseconds for replay protection |
| `block_private_ip` | No | `true` | Blocks proxying to loopback, private, link-local, multicast, and CGNAT IPs |
| `debug` | No | `false` | Enables verbose REALITY and VLESS logs; keep `false` in production |

## Client Setup & IPv6 Support

Compatible with Shadowrocket, Mihomo (Clash Verge Rev / FlClash), sing-box, Xray-core, Stash, and other standard VLESS + REALITY + Vision clients:

| Client Parameter | Value |
| :--- | :--- |
| Protocol | `VLESS` |
| Address / Port | VPS public IPv4 or IPv6 / `443` |
| UUID | User's `uuid` |
| Encryption | `none` |
| Flow | `xtls-rprx-vision` |
| Transport | `tcp` (or `raw`) |
| Security | `reality` |
| SNI / Peer | Domain from `server_names` |
| uTLS Fingerprint (`fp`) | `chrome` (or `safari` / `firefox`) |
| Public Key (`pbk` / `password`) | X25519 public key derived from `private_key` |
| ShortID (`sid`) | User's `short_id` |
| ML-DSA-65 Verify (`pqv`, optional) | `mldsa65_verify` derived from `mldsa65_seed` (auto-included in `user list` URIs when enabled) |

### IPv6 Notes

- Dual-stack listening is active out of the box. If your VPS has a global IPv6 address, `sudo ./deploy.sh --list-users` prints both IPv4 and IPv6 share links automatically.
- Wrap literal IPv6 addresses in brackets inside `vless://` URIs (e.g., `vless://<UUID>@[2001:db8::1]:443?...`); in GUI apps like Shadowrocket, paste the bare IPv6 address into the Address field.
- Verify that your VPS firewall/security group allows inbound IPv6 TCP 443 and that your local network has IPv6 connectivity.

## Local macOS + OrbStack Build & End-to-End Testing

Build and verify everything locally on Apple Silicon / Intel macOS using an OrbStack Linux VM without installing Go on macOS:

```bash
# Terminal 1: Build local test binary + Debian 13 x86_64 static binary, and start test server (:8443)
./run-orbstack.sh

# Terminal 2: Verify [1/2] REALITY fallback cert + [2/2] official Xray client Vision E2E relay
# (Requires xray client binary at /tmp/xray-test/xray or in PATH inside the OrbStack VM)
./test-orbstack.sh
```

Or use `Makefile` directly on any machine with Go 1.24+:

```bash
make build-linux-amd64   # Cross-compile static Debian 13 x86_64 binary -> dist/vless-server-linux-amd64
make build-local         # Build for current host -> dist/vless-server
```

## Security Hardening & Performance Notes

- **Least Privilege & Sandboxing**: `vless-server.service` runs under the dedicated nologin user `vless` with only `CAP_NET_BIND_SERVICE` for port 443, enforcing `ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`, `PrivateDevices=yes`, and `SystemCallFilter=@system-service`. Config permissions are locked to `0640 root:vless`.
- **BBR & Time Sync**: `deploy.sh` enables `fq + bbr` via `/etc/sysctl.d/99-vless-bbr.conf` and turns on `timedatectl set-ntp true` to prevent clock drift from breaking REALITY authentication.
- **Latency vs. Throughput**: Compared to 0-RTT Shadowsocks, VLESS + REALITY adds 1 client-to-VPS RTT on new connections for the outer TLS 1.3 handshake (providing forward secrecy and anti-censorship). Once Vision switches to `direct` zero-copy mode, sustained throughput matches or exceeds double-encrypted Shadowsocks with minimal CPU usage.

## Troubleshooting

```bash
# 1. Check service status and recent logs
sudo systemctl status vless-server
sudo journalctl -u vless-server -n 50 --no-pager

# 2. Verify port 443 is listening (*:443 or [::]:443)
ss -tlnp | grep 443

# 3. Verify BBR congestion control is active
sysctl net.ipv4.tcp_congestion_control

# 4. Verify system clock synchronization (must stay within 60s of client)
timedatectl status
```

- **Client cannot connect**: Confirm cloud security groups and host firewalls (`ufw`/`nftables`) allow inbound TCP 443, and verify that `sni`, `pbk`, `sid`, and `flow=xtls-rprx-vision` match `sudo ./deploy.sh --list-users` exactly.
- **Inspecting handshake failures**: Temporarily set `"debug": true` in `/etc/vless-server/config.json`, run `sudo systemctl restart vless-server`, and watch `journalctl -u vless-server -f`. Set `"debug"` back to `false` once resolved.

## Dependencies & Maintenance

`vless-server` compiles into a static single binary (`CGO_ENABLED=0`) whose only direct third-party dependency is `github.com/xtls/reality` (handling REALITY TLS 1.3 handshake mirroring, active-probe fallback, and temporary certificate signing; VLESS v0 and `xtls-rprx-vision` are self-contained in this repo).

When running stably, you do **not** need to chase frequent updates. Update and rebuild only when:

- **Target camouflage site changes**: the chosen `dest` site adopts new TLS 1.3 extensions or post-quantum parameters that require a newer `xtls/reality`.
- **Client compatibility updates**: third-party clients (e.g., Shadowrocket, Xray) raise REALITY handshake validation requirements after an update.
- **Security advisories**: upstream `xtls/reality`, `golang.org/x/crypto`, or the Go toolchain releases a high-severity security patch (CVE). When upgrading across major Go versions (e.g., Go 1.28+), run `./test-orbstack.sh` (or an end-to-end client check) to confirm `vision.go` reflection access to `input` / `rawInput` stays compatible.

Targeted upgrade example:

```bash
go get -u github.com/xtls/reality
go mod tidy
# Rebuild and redeploy (or run sudo ./deploy.sh on the VPS)
```
