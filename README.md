# Ragnar-Rocket

Ragnar-Rocket distributes new TCP connections and supported UDP flows across **1–32 independent sessions** on Android and Windows. Use the local SOCKS5 proxy for individual apps, or select VPN mode to route device traffic. **Only compatible direct Xray and SOCKS5 paths can carry UDP. SSH, SlowDNS and Slipstream are TCP only, even with Xray.**

The session dashboard and UDP support are in the 0.4.2 source and local builds. Previous downloads: [Android v0.3.0](https://github.com/faresbazed/Ragner-Rocket/releases/tag/v0.3.0) · [Windows preview v0.2.1](https://github.com/faresbazed/Ragner-Rocket/releases/tag/v0.2.1). Sign in with a GitHub account that can access this private repository. See [Android setup and build instructions](docs/android.md). Windows adapter routing and profile encryption still need verification on a Windows PC.

![Ragnar-Rocket connection dashboard](docs/dashboard.png)

## Connect on Windows

1. Download `ragnar-rocket-windows-amd64.exe`. For **Windows VPN**, right-click it and choose **Run as administrator**. For **Local proxy**, open it normally. The dashboard opens in a Microsoft Edge app window or your default browser.
2. Choose a protocol and transport from the table below. Paste your link or enter your server details. Start with **1 session**.
3. Choose **Windows VPN** to route Windows traffic, or **Local proxy** to configure individual apps for SOCKS5 at `127.0.0.1:1080` (enable remote DNS in the app if available). Click **Connect**. For Xray, the remote connection opens on demand. Test it by opening a site in a routed app. Local readiness alone does not verify the remote account.
4. Leave the dashboard open. **Disconnect** stops the sessions. The exit icon stops them and closes the app. Closing or reloading the dashboard without quitting ends control of that session; the app stops about 100 seconds after its last dashboard request.

Select **Save profile** to remember a configuration, including credentials, encrypted for the current Windows user under `%APPDATA%\Ragnar-Rocket\profiles.dat`. Saving again with the same name replaces that profile. Use **Profiles** to load or remove it, or start a new connection.

| Protocol | Transport | Required settings |
| --- | --- | --- |
| Xray | Direct | VLESS, VMess, Trojan, Shadowsocks, SOCKS or HTTP share link. Transport and security settings come from the link. |
| Xray | SlowDNS + Xray | Xray link **and** the complete SlowDNS and SSH settings below. |
| Xray | Slipstream + Xray | Xray link **and** the Slipstream settings below. |
| SSH | Direct, SSL / TLS, WebSocket | Server, port, username, password or private key (and passphrase if encrypted), and SSH host key fingerprint in `SHA256:…` format. **SSH TLS** defaults to on for SSL / TLS and WebSocket, off for Direct. Set On or Off to override it. |
| SSH | SlowDNS | Delegated tunnel domain, 64 hex digits of DNSTT public key, resolver list, SSH username, password or private key and SSH host key fingerprint. The server supplies the SSH destination. |
| SSH | Slipstream + SSH | Slipstream settings below plus the SSH server, port, login and fingerprint. The SOCKS5 exit must be able to reach the SSH server. |
| SOCKS5 | Slipstream | Delegated tunnel domain, resolver list and server certificate (PEM or base64 DER). The server must forward to an unauthenticated SOCKS5 endpoint. |
| SOCKS5 | Local endpoints | One already running loopback SOCKS5 `host:port` per line, maximum 32. Local proxy mode only. |

**For Ragnar-Panel:** use the SSH fingerprint for the daemon that actually terminates the tunnel, which may differ between OpenSSH and Dropbear. Obtain it from the server operator. On a server you manage, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` displays the OpenSSH Ed25519 fingerprint. The client prefers Ed25519, then ECDSA and RSA/SHA2. For Slipstream use the exported public certificate. SlowDNS and Slipstream require separate matching DNS server setups. A regular Xray server and a public resolver alone cannot supply a DNS tunnel. In a chained mode the inner Xray server must be reachable from the DNS tunnel exit.

## UDP for calls and QUIC

Choose **Xray → Direct** with a UDP-capable exit for calls, games and QUIC. For a SOCKS5 exit in VPN mode, use a `socks://host:port` or `socks://user:password@host:port` link under **Xray → Direct**. For **SOCKS5 → Local endpoints**, the app and endpoint both need SOCKS5 `UDP ASSOCIATE` support. External endpoints remain local proxy only. The dashboard shows the selected profile’s UDP capability before and during a connection. A server can still deny UDP.

Each UDP association stays on one online session. Upload and download rates include datagram payloads, excluding SOCKS headers. Idle associations expire after two minutes. If a session drops, its flows must reopen; sibling sessions keep working. There is no direct network fallback for UDP.

**TCP only:** SSH, SlowDNS and Slipstream, including chained Xray profiles. Xray HTTP links are also TCP only. SOCKS and Shadowsocks links that require a TCP upstream proxy, and Shadowsocks links using an external plugin, do not enable UDP. Apps that require UDP may fail on these paths; apps that support TCP fallback can use it.

In VPN mode, the adapter intercepts TCP and UDP DNS on port 53, including queries to hardcoded resolvers. It also treats `198.19.0.0/16` as the virtual DNS range. Queries use DNS over HTTPS through the tunnel, including on TCP-only profiles. TCP and UDP port 853 are blocked, including within the virtual range. Apps using their own HTTPS resolver on port 443 are not intercepted as DNS. Local proxy mode only handles traffic sent to SOCKS5.

## Sessions and latency

Choose **Sessions** before connecting. For SlowDNS, each session runs its own DNSTT process and SSH login. With SlowDNS + Xray, it also gets its own Xray process and local forwarder. More sessions consume memory and count toward server login limits. Start with one and increase the count if you have many simultaneous connections.

Enter up to 32 comma-separated **DNS resolvers**, for example `1.1.1.1, 9.9.9.9:53`. UDP resolvers default to port 53. SlowDNS also accepts HTTPS resolver URLs such as `https://dns.example.org/dns-query`. With two resolvers and five sessions, the assignments are A, B, A, B, A. Each session keeps its resolver when restarting.

New connections take turns across online sessions. Each stream stays on its original session, so a single download stream cannot combine their speeds. If an engine exits, an SSH login drops, or two consecutive transport checks fail, only that session reconnects. Its streams may need to be reopened by the app. Other sessions keep carrying traffic. Retries start after about one second and back off to at most 30 seconds. A minute of stable service resets the delay.

If at least one session starts, the others can join later. If none starts, check the displayed error. If every session drops after startup, the listener stays open and rejects new connections until one recovers. **Disconnect** stops all sessions, including pending retries.

The dashboard names the transport and shows how many sessions are online and reconnecting. Upload and download rates use application bytes counted at the proxy, per session and in total. They exclude engine handshakes and health checks. Counters survive a session restart.

- **Ping** checks one online session. **Ping all sessions** checks all online sessions. **Auto-ping sessions** checks on connection and every 15 seconds. Save the profile to remember the setting. Background health checks run even with auto-ping off.
- SSH latency uses a keepalive through that login. SOCKS5 uses a greeting. Xray latency uses an HTTP HEAD request to `connectivitycheck.gstatic.com/generate_204` through the selected session. A failed website check alone does not restart Xray.
- While disconnected, open **Profiles → Ping all profiles** to check saved profiles in groups of four. This measures only the first hop: the first configured resolver (UDP DNS query or TCP to the HTTPS port), a local SOCKS5 greeting, or a TCP connection to the server or proxy. It does not log in or start another VPN. Direct KCP has no TCP first hop to check.
- **—** means untested. Green is under 180 ms, amber is 180–399 ms, and red means 400 ms or more or a failed check.

## Advanced settings

- The upstream proxy accepts `http://`, `https://` or `socks5://` with a host and port and optional URL-encoded username and password. For direct SSH or Xray the proxy comes first. With a DNS transport the proxy runs **inside** the DNS tunnel, before Xray or the destination. The SOCKS5 listener itself is loopback only and has no login.
- HTTP payload accepts headers or a single `GET /path HTTP/1.1` Upgrade request to the configured host. `[host]`, `[port]` and `[crlf]` are supported. For SSH, leave it empty unless your server expects HTTP Upgrade. Ragnar-Panel uses `/ragnar-sshws` for raw SSH after 101, `/ragnar-sshwsf` for framed WebSocket. Xray headers require a WebSocket or XHTTP link. TLS certificates are verified; an SNI override only applies to TLS connections.
- Xray supports TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP and direct KCP. KCP cannot use a proxy or DNS tunnel. REALITY requires TCP, gRPC or XHTTP. External Shadowsocks plugins are not bundled. VPN mode uses a temporary Wintun adapter, forwards normal DNS via Cloudflare DoH through the tunnel and allows other UDP only on supported paths. Bootstrap DNS for the first hop can be direct. This is not a kill switch; Windows restores ordinary routing when the VPN stops. See [engine versions, source, licenses and routing](docs/engines.md) for details and the Slipstream runtime requirement.

## Build Windows from source

Use Python 3.9+ and Go 1.26+. From the repository root:

```sh
go test ./...
go vet ./...
python3 scripts/build.py --cache ../rocket-downloads
```

The script verifies the pinned downloads even when cached, packages the engines and license notices, generates the Windows icon with `rsrc` v0.10.2, and cross-compiles `dist/ragnar-rocket-windows-amd64.exe` and its SHA-256 file. Without `--cache` it uses temporary downloads. An ordinary `go build ./cmd/ragnar-rocket` produces a development build: place native engines beside it or set `RAGNAR_ENGINE_DIR`. On non-Windows machines the development build prints a private local dashboard URL and disables the Windows vault and VPN adapter.

For optional loopback integration tests, put native `xray`, `dnstt-client`, `dnstt-server`, `slipstream-client`, `slipstream-server` and `sing-box` executables in a directory and run:

```sh
RAGNAR_ENGINE_DIR=/path/to/engines RAGNAR_TEST_DNS=1 RAGNAR_TEST_XRAY=1 RAGNAR_SINGBOX_CHECK=/path/to/engines/sing-box go test -race -count=1 ./...
```

The v0.1 CLI remains available: `ragnar-rocket-windows-amd64.exe init` writes a sample `ragnar-rocket.json` and `ragnar-rocket-windows-amd64.exe -config ragnar-rocket.json -listen 127.0.0.1:1080` runs the local distributor. The GUI release has no console.

The dashboard uses bundled Inter and Space Grotesk fonts and Lucide icons. [Artwork and notices](branding/) are included in the source.
