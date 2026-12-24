# Ragnar-Rocket

Android and Windows tunnel client. [Download the Android APK](https://github.com/faresbazed/Ragner-Rocket/releases/download/v0.3.0/ragnar-rocket-android.apk) · [Android setup and build guide](docs/android.md) · [Windows x64](https://github.com/faresbazed/Ragner-Rocket/releases/tag/v0.2.1). Sign in with a GitHub account that can access this private repository.

Android runs the same SSH, Xray, SlowDNS, Slipstream and local SOCKS5 modes as Windows. Enter a server profile, select **Android VPN**, tap **Connect**, and accept Android’s VPN request. Open a site in another app to check your server. Android VPN routes TCP and DNS and blocks other UDP. The app can stay connected in the background. Use **Disconnect** in the dashboard or notification to stop it. Profiles are stored locally with Android Keystore encryption.

**v0.2.1 is a Windows preview.** Tunnel tests ran on Linux loopback. Windows adapter routing and profile encryption still need verification on a Windows PC. [Download the Windows executable from Releases](https://github.com/faresbazed/Ragner-Rocket/releases/tag/v0.2.1). Sign in to GitHub with an account that can access this private repository. The executable includes the dashboard, Xray-core, SSH support, DNSTT, Slipstream and sing-box.

![Ragnar-Rocket connection dashboard](docs/dashboard.png)

## Connect on Windows

1. Download `ragnar-rocket-windows-amd64.exe`. For **Windows VPN**, right-click it and choose **Run as administrator**. For **Local proxy**, open it normally. The dashboard opens in a Microsoft Edge app window or your default browser.
2. Choose a protocol and transport from the table below. Paste your link or enter your server details. Start with **1 session**.
3. Choose **Windows VPN** to route Windows TCP traffic and DNS, or **Local proxy** to configure individual apps for SOCKS5 at `127.0.0.1:1080` (enable remote DNS in the app if available). Click **Connect**. For Xray, the remote connection opens on demand. Test it by opening a site in a routed app. Local readiness alone does not verify the remote account.
4. Leave the dashboard open. **Disconnect** stops the sessions. The exit icon stops them and closes the app. Closing or reloading the dashboard without quitting ends control of that session; the app stops about 100 seconds after its last dashboard request.

Select **Save profile** to remember a configuration, including credentials, encrypted for the current Windows user under `%APPDATA%\Ragnar-Rocket\profiles.dat`. Saving again with the same name replaces that profile. Use **Profiles** to load or remove it, or start a new connection.

| Protocol | Transport | Required settings |
| --- | --- | --- |
| Xray | Direct | VLESS, VMess, Trojan or Shadowsocks share link using TCP or WebSocket. TLS is taken from the link. |
| Xray | SlowDNS + Xray | Xray link **and** the complete SlowDNS and SSH settings below. |
| Xray | Slipstream + Xray | Xray link **and** the Slipstream settings below. |
| SSH | Direct, SSL / TLS, WebSocket | Server, port, username, password and server host key fingerprint in `SHA256:…` format. TLS uses the server hostname or the SNI in Advanced settings. WebSocket uses TLS except on port 80. |
| SSH | SlowDNS | Delegated tunnel domain, 64 hex digits of DNSTT public key, resolver IP with optional port (default 53) or HTTPS resolver URL, SSH username, password and host key fingerprint. The server supplies the SSH destination. |
| SOCKS5 | Slipstream | Delegated tunnel domain, resolver IP and server certificate (PEM or base64 DER). The server must forward to an unauthenticated SOCKS5 endpoint. |
| SOCKS5 | Local endpoints | One already running loopback SOCKS5 `host:port` per line, maximum 32. Local proxy mode only. |

**For Ragnar-Panel:** use the SSH fingerprint for the daemon that actually terminates the tunnel, which may differ between OpenSSH and Dropbear. Obtain it from the server operator. On a server you manage, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` displays the OpenSSH Ed25519 fingerprint. The client prefers Ed25519, then ECDSA and RSA/SHA2. For Slipstream use the exported public certificate. SlowDNS and Slipstream require separate matching DNS server setups. A regular Xray server and a public resolver alone cannot supply a DNS tunnel. In a chained mode the inner Xray server must be reachable from the DNS tunnel exit.

## Advanced settings

- Sessions 1–32 distribute separate application connections in turn. Each SSH session logs in independently; Xray and DNS modes start a separate engine per selected session. Higher counts need more memory and may hit server login limits. One TCP stream stays on one session. If a tunnel process exits the pool stops; reconnect to restart it.
- The upstream proxy accepts `http://`, `https://` or `socks5://` with a host and port and optional URL-encoded username and password. For direct SSH or Xray the proxy comes first. With a DNS transport the proxy runs **inside** the DNS tunnel, before Xray or the destination. The SOCKS5 listener itself is loopback only and has no login.
- HTTP payload accepts headers or a single `GET /path HTTP/1.1` Upgrade request to the configured host. `[host]`, `[port]` and `[crlf]` are supported. For SSH, leave it empty unless your server expects HTTP Upgrade. Ragnar-Panel uses `/ragnar-sshws` for raw SSH after 101, `/ragnar-sshwsf` for framed WebSocket. Xray headers require a WebSocket link. TLS certificates are verified; an SNI override only applies to TLS connections.
- Xray UDP transports such as mKCP, Reality and external Shadowsocks plugins are unsupported. VPN mode uses a temporary Wintun adapter, forwards normal DNS via Cloudflare DoH through the tunnel and rejects other UDP on the adapter. Bootstrap DNS for the first hop can be direct. This is not a kill switch; Windows restores ordinary routing when the VPN stops. See [engine versions, source, licenses and routing](docs/engines.md) for details and the Slipstream runtime requirement.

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
