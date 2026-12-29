# Ragnar-Rocket

Ragnar-Rocket routes every app on Android and Windows through a **VPN** built from **1–32 independent sessions** of direct Xray, SSH or DNS-tunnel transports. The app starts with no configurations: add one manually in the grouped editor or import a share link, backup or Xray JSON, then edit every transport, TLS and REALITY option in plain form fields. **Only compatible direct Xray and SOCKS5 paths can carry UDP. SSH, SlowDNS and Slipstream are TCP only, even with Xray.**

[Download v0.5.6 for Android or Windows](https://github.com/faresbazed/Ragner-Rocket/releases/tag/v0.5.6). Sign in with a GitHub account that can access this private repository. See [Android setup and build instructions](docs/android.md). Windows adapter routing and profile encryption still need verification on a Windows PC.

![Ragnar-Rocket connection dashboard](docs/dashboard.png)

## Connect on Windows

1. Run `ragnar-rocket-setup-amd64.exe` (recommended: installs under `Program Files`, a Start Menu shortcut, an uninstaller and an elevated launch prompt), or download the portable `ragnar-rocket-windows-amd64.exe` and right-click it to choose **Run as administrator** — the Windows VPN adapter needs elevation. The installer checks for Microsoft Edge (used for the app window; otherwise your default browser opens the dashboard) and the Visual C++ 2015–2022 x64 runtime that only the optional Slipstream engine needs. The Wintun adapter driver is embedded in the bundled `sing-box` and requires no separate install. The dashboard opens in a Microsoft Edge app window or your default browser.
2. The main screen has **Xray**, **SSH**, and **OpenVPN** tabs. The OpenVPN tab hands an `.ovpn` file to the installed OpenVPN Connect client, or opens it directly. Connect and disconnect there. This is a separate VPN, not OpenVPN over SlowDNS. Each of the Xray and SSH tabs shows only its own saved configurations, or a clean empty state, and each row has **Edit**, **Share or export** and **Delete** buttons beside it. Tap a row to select the profile used by **Connect**. Press **Add configuration** and choose **Manually**, **Import from clipboard** or **Import from file**; a manual add defaults to VLESS on the Xray tab and SSH on the SSH tab. A share link (`vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`, `http://`), a backup or an Xray client configuration JSON opens in the grouped editor populated with its fields.
3. Adding or editing opens the grouped editor in its own popup: a centered window on desktop and a full-screen sheet on phones and Android. It has **Type**, Address, Port, UUID/Password, protocol-specific Encryption/Method/Flow, a **Transport** row, a **TLS** row, Muxing, TCP Fast Open, UDP Relay and Remarks. **Transport** opens the nine-name picker (none/TCP, http, h2, websocket, mkcp, grpc, quic, httpupgrade, xhttp) with Host, Path, Service Name, Mode, Authority, Header Type, Seed, Early Data and Extra shown per transport. **TLS** opens the TLS/REALITY page with Allow Insecure, SNI, ECH, ALPN, HTTP2, Fingerprint, Public Key, Short ID, SpiderX, Verify name and Fragment. Nothing is edited as raw JSON. Under both Xray and SSH, the optional **SlowDNS / Slipstream** row switches between Off, SlowDNS and Slipstream (only one can be used) and shows that tunnel's fields inline; **Authenticate Proxy**, **HTTP Proxy** (`ip:port` or `host:port`) and the **Payload** box are optional, and SSH has an **SSL** switch that reveals SNI and Allow Insecure. Xray over SlowDNS needs no SSH username or password: the connection goes directly through the DNS tunnel to the server's SlowDNS target (Ragnar-Panel's Xray/HAProxy entry).
4. Press **Save** to keep the configuration; the popup closes and the profile is selected on its family's tab. **Back** discards unsaved changes. Then press **Connect** to open the selected configuration's connection on demand. Test it by opening a site in any app. VPN readiness alone does not verify the remote account.
5. Leave the dashboard open. **Disconnect** stops the sessions. The exit icon stops them and closes the app. Closing or reloading the dashboard without quitting ends control of that session; the app stops about 100 seconds after its last dashboard request.

The **Profiles** menu offers one-tap **Import clipboard**, **Import file**, **Export all** (JSON backup file or clipboard copy), **Ping all profiles** and **New configuration** across every saved profile. Each row's **Share or export** button offers the share link plus the full JSON profile, and in the editor **Share Server** copies a share link and **Export** offers the same dialog. Importing several links or a backup merges them, skips exact duplicates and gives a suffix to a different configuration that reuses a name.

Configurations are encrypted for the current Windows user under `%APPDATA%\Ragnar-Rocket\profiles.dat`. Saving again with the same name or editing the same configuration replaces it.

| Protocol | Transport | Required settings |
| --- | --- | --- |
| Xray | Direct | VLESS, VMess, Trojan, Shadowsocks, SOCKS or HTTP. Supports TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP and KCP, with optional HTTP proxy, payload, and SlowDNS or Slipstream tunnel. |
| Xray | SlowDNS (optional) | Xray settings **and** SlowDNS domain, 64 hex digits DNSTT public key, resolver list. No SSH username or password is needed; the connection runs directly to the server's SlowDNS target. |
| Xray | Slipstream (optional) | Xray settings **and** Slipstream domain, resolver list and server certificate. |
| SSH | Direct or WebSocket | Server, port, username, password or private key (and passphrase if encrypted), optional SSH host key fingerprint in `SHA256:…` format, optional SSL (SNI, Allow Insecure), HTTP proxy and payload. |
| SSH | SlowDNS (optional) | Delegated tunnel domain, DNSTT public key, resolver list, SSH username, password or private key. The server supplies the SSH destination. |
| SSH | Slipstream (optional) | Slipstream settings plus the SSH server, port, login. The SOCKS5 exit must be able to reach the SSH server. |

**For Ragnar-Panel:** use the SSH fingerprint for the daemon that actually terminates the tunnel, which may differ between OpenSSH and Dropbear. Obtain it from the server operator. On a server you manage, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` displays the OpenSSH Ed25519 fingerprint. The client prefers Ed25519, then ECDSA and RSA/SHA2. A blank fingerprint is learned on the first connection and can be pinned from the dashboard. For Slipstream use the exported public certificate. SlowDNS and Slipstream require separate matching DNS server setups. In a chained mode the inner Xray server must be reachable from the DNS tunnel exit. Direct Xray over SlowDNS expects the server's SlowDNS target to be the Xray/HAProxy entry (Ragnar-Panel's Xray/HAProxy 10444 backend).

## UDP for calls and QUIC

Choose Xray with a UDP-capable exit for calls, games and QUIC. For a SOCKS5 exit in VPN mode, use a `socks://host:port` or `socks://user:password@host:port` link. The **UDP Relay** row switches UDP On or Off per configuration; the dashboard shows whether the current profile can carry UDP. A server can still deny UDP.

Each UDP association stays on one online session. Upload and download rates include datagram payloads, excluding SOCKS headers. Idle associations expire after two minutes. If a session drops, its flows must reopen; sibling sessions keep working. There is no direct network fallback for UDP.

**TCP only:** SSH, SlowDNS and Slipstream, including chained Xray profiles. Xray HTTP links are also TCP only. SOCKS and Shadowsocks links that require a TCP upstream proxy, and Shadowsocks links using an external plugin, do not enable UDP. Apps that require UDP may fail on these paths; apps that support TCP fallback can use it.

In VPN mode, the adapter intercepts TCP and UDP DNS on port 53, including queries to hardcoded resolvers. It also treats `198.19.0.0/16` as the virtual DNS range. Queries use DNS over HTTPS through the tunnel, including on TCP-only profiles. TCP and UDP port 853 are blocked, including within the virtual range. Apps using their own HTTPS resolver on port 443 are not intercepted as DNS.

## SlowDNS settings

In an Xray or SSH configuration, enable SlowDNS and choose **DNS transport**. Automatic reads each entry as written: `192.0.2.1:53` uses UDP, `https://resolver.example/dns-query` uses DNS over HTTPS, and `tls://resolver.example` uses DNS over TLS on port 853. Comma-separated lists can mix transports. For a single transport, choose UDP, HTTPS or TLS and enter the resolver hostname. Use a provider that supports the selected protocol and whose certificate matches that hostname. An existing port 53 DNS server may offer neither HTTPS nor TLS.

**SlowDNS settings** applies to both session modes. EDNS 0 keeps the 4096-byte default; try 1232 bytes to compare if larger replies get lost. Initial and maximum idle polling default to 500 and 10000 ms with 16 pending polls. **Quick polling** sets 120 ms, 1000 ms and 16 respectively. It can help after an idle period but costs additional queries and battery. **Reset settings** restores the defaults. TunnelKit also exposes the fixed KCP window and QNAME limit. Rebuild the bundled DNSTT engines when updating these settings.

### Automatic tuning and live measurements

Open **SlowDNS settings** in the Xray or SSH editor. Automatic options are opt-in. Compare one change at a time on the same resolver, server and network.

- **Rank resolvers** works in Adaptive mode with an unbonded pool. It uses reply time, recent failures, outstanding queries and DNS reply throughput. It periodically resamples slower paths. Bonded and TunnelKit sessions keep their own path assignment.
- **Automatic EDNS** starts each resolver at 1232 bytes and can try 4096 after truncation, a format error, or repeated near-limit replies. Repeated failures can bring it back to 1232. This is a heuristic, not a path MTU measurement. Turn it off to use the saved manual value (0 means 4096). A server may reject sizes below its minimum.
- **Adaptive polling** starts at a quarter of the selected initial delay after traffic (minimum 20 ms), then doubles the interval while idle up to the maximum. **Quick polling** instead selects a fixed 120 ms initial delay, 1000 ms ceiling and 16 pending polls and disables adaptive polling. Neither changes the number of sessions.
- During a connection, each session shows DNS reply bytes per second, smoothed query latency, advertised EDNS size and an estimate of failed requests. Failures include DNS errors, truncation and timeouts. This is not a raw packet-loss percentage or application download speed.
- **Ragnar QUIC** is experimental. It requires a matching server and a certificate valid for the tunnel domain. It replaces KCP and Noise in this mode; normal SlowDNS keeps its existing key. See [server setup](docs/engines.md#experimental-ragnar-quic). Standard DNSTT, Hero and Slipstream servers are not interchangeable with this mode.

## Sessions and latency

Choose **Sessions** before connecting, up to 32. For SlowDNS with SSH or Xray, select **Session mode** in the profile editor:

- **Adaptive** (default for existing and new profiles) adds sessions on demand and prefers less congested sessions. Resolver pooling and optional bonding work in this mode.
- **TunnelKit** starts all chosen sessions immediately and rotates new connections across them. Each session uses one resolver in list order, wrapping back to the first. For example, four sessions with two resolvers use A, B, A, B. Each session reconnects independently. Starting more sessions uses more memory, data and battery. This mode does not bond resolvers or split a single download across sessions.

TunnelKit defaults to a fixed **KCP window** of 512 packets (32–4096), a **QNAME limit** of 255 bytes (minimum depends on domain length), and **EDNS** of 0 (client default of 4096 bytes; manual range 512–4096). Use a full profile backup to transfer these settings; a protocol link alone does not include them.

**Adaptive mode:** the first connection starts with one session, and more sessions join as parallel streams need them, up to the chosen number. This keeps connect time short and avoids paying for idle server logins, while using multiple congestion windows when the app is busy. For SlowDNS, each session runs its own DNSTT process; SSH-over-SlowDNS also logs in to SSH, while Xray over SlowDNS connects directly with no SSH login and gets its own Xray process.

New connections take the least congested online session: active stream count first, then recent throughput, last measured ping and any recent dial failure break ties. A lane carrying a bulk transfer or with a multi-second ping is therefore avoided by new streams while healthy siblings take them. If the best session has not answered after about 1.2 seconds, the next session is tried in parallel and the first connection to succeed wins. A session that drops a stream gets an immediate health check instead of waiting for the scheduled probe. While a session is moving real traffic its scheduled health and auto-ping probes are paused, and a probe that times out while bytes are still flowing is treated as a slow tunnel rather than a dead session. If an engine exits, an SSH login drops, or two consecutive transport checks fail while idle, only that session reconnects and a standby session takes over its share. Retries start after about half a second and back off to at most 15 seconds. A minute of stable service resets the delay.

**Bond resolvers (ragnar-bond, optional):** turn on *Bond resolvers* under the SlowDNS settings to stripe one stream across every configured resolver. Each resolver gets its own DNSTT instance (its own KCP session, so one resolver's drops or rate limit no longer stall the shared receive queue), and the client's bond layer reassembles the striped bytes with sequence numbers, a bounded reorder buffer, acknowledgements with selective ranges, and retransmission or failover when one lane stalls or dies. The panel routes the traffic by the lane's `RBND1` magic header to its `ragnar-bond` daemon, which reassembles and forwards it back through the normal SSH / Xray / WS routing. It needs at least two independent resolvers (two IPs from the same carrier usually share one limit, so pick different providers; `1.1.1.1` is typically slower than carrier DNS or `8.8.8.8`); with a single resolver bonding is bypassed with zero overhead, and a server without the updated panel is detected automatically and the client falls back to the pooled resolver path below. Bonding works for both SSH+SlowDNS and direct Xray over SlowDNS (plain WebSocket on port 80 recommended; TLS/WSS inside SlowDNS is still discouraged). While bonded, the session view shows each resolver's live state, round trip, throughput and active share.

Enter up to 32 comma-separated **DNS resolvers**, for example `1.1.1.1, 9.9.9.9:53`. UDP resolvers default to port 53. SlowDNS also accepts HTTPS resolver URLs such as `https://dns.example.org/dns-query`. With two resolvers and five sessions, the assignments are A, B, A, B, A. Each session keeps its resolver when restarting. Every SlowDNS session runs its own DNSTT client over the resolver it is assigned: on a single resolver 2–4 sessions is usually fastest, because more sessions share the same resolver rate limit and queue (the editor defaults to 4 sessions for SlowDNS). Add more resolvers to run more lanes in parallel. The bundled DNSTT client carries the Ragnar Turbo client patch (`scripts/dnstt_patch.py`): queues sized for a 512-packet adaptive KCP window (up from the stock 64), the panel Turbo server's KCP no-delay/ACK settings, larger smux buffers and 64 DoH senders, so one lane is no longer capped at 64 packets in flight per round trip.

If at least one session starts, the others can join later. If none starts, check the displayed error. If every session drops after startup, the internal listener stays open and rejects new connections until one recovers. **Disconnect** stops all sessions, including pending retries.

The dashboard names the transport and shows how many sessions are online, on standby or reconnecting. Upload and download rates use application bytes counted at the internal bridge, per session and in total. They exclude engine handshakes and health checks. Counters survive a session restart.

- **Ping** checks one online session. **Ping all sessions** checks all online sessions. **Auto-ping sessions** checks on connection and every 15 seconds while a session is idle (it pauses while that session is carrying traffic). Save the configuration to remember the setting. Background health checks run even with auto-ping off.
- SSH latency uses a keepalive through that login. Xray latency uses an HTTP HEAD request to `connectivitycheck.gstatic.com/generate_204` through the selected session. A failed website check alone does not restart Xray.
- While disconnected, open **Profiles → Ping all profiles** to check saved configurations in groups of four. This measures only the first hop: the first configured resolver (UDP DNS query or TCP to the HTTPS port), or a TCP connection to the server or proxy. It does not log in or start another VPN. Direct KCP has no TCP first hop to check.
- **—** means untested. Green is under 180 ms, amber is 180–399 ms, and red means 400 ms or more or a failed check.

## Architecture and advanced settings

The app always connects as a VPN: Windows creates a temporary Wintun adapter through the bundled sing-box, and Android creates a `VpnService` adapter. Both forward TCP and supported UDP flows to an **internal loopback SOCKS5 bridge** bound to `127.0.0.1`; its port is chosen automatically for each connection and is not exposed or documented for other apps. That internal bridge is only the TUN-to-session-pool transport (the same role TUN2SOCKS plays in other clients). The former user-facing local proxy mode and the externally managed SOCKS5 endpoint backend have been removed: there is no "Local proxy" routing option, no SOCKS address to copy, and no `socks5` endpoint list in the app or the CLI.

The **HTTP Proxy** field accepts `ip:port` or `host:port` and optional Proxy Username and Proxy Password when Authenticate Proxy is on; it is saved as an `http://`, `https://` or `socks5://` URL with URL-encoded credentials. For direct SSH or Xray the proxy comes first. With a DNS transport the proxy runs **inside** the DNS tunnel, before Xray or the destination.

Transport options map to Xray as follows: none → `tcp`, http → `tcp` with `headerType=http`, websocket → `ws`, mkcp → `kcp`, grpc → `grpc` (with Service Name, Authority and Multi mode), httpupgrade → `httpupgrade`, xhttp → `xhttp` (with Path, Host, Mode, Authority and optional Extra options). Imported aliases (`tcp`/`raw` → none, `ws` → websocket, `kcp` → mkcp, `splithttp` → xhttp) are translated on import. Xray removed H2 and QUIC transports; a link or JSON using them is imported and shown so it can be edited, and connecting reports that the transport is no longer offered.

TLS options include SNI, Allow Insecure (implemented by pinning the presented certificate, because Xray removed `allowInsecure`), ALPN, uTLS Fingerprint, REALITY Public Key / Short ID / SpiderX, ECH config, HTTP2 preference, Fragment (`tlshello`) and a certificate verification name. Muxing folds the selected sessions into streams on one Xray connection; TCP Fast Open enables `sockopt.tcpFastOpen`. TLS certificates are verified unless Allow Insecure is on. HTTP payload accepts headers or a single `GET /path HTTP/1.1` Upgrade request to the configured host. `[host]`, `[port]` and `[crlf]` are supported; Ragnar-Panel uses `/ragnar-sshws` for raw SSH after 101 and `/ragnar-sshwsf` for framed WebSocket. External Shadowsocks plugins are not bundled. This is not a kill switch; Windows and Android restore ordinary routing when the VPN stops. Loopback (`127.0.0.0/8`, `::1/128`) is excluded from the Windows TUN routes and routed directly, so the dashboard and other local services stay reachable while the VPN is connected. Before each connection the app stops any orphaned `sing-box.exe` left by an interrupted run and removes a stale `Ragnar-Rocket` Wintun adapter, and a failed start reports the sanitised reason from `sing-box` instead of a generic message. See [engine versions, source, licenses and routing](docs/engines.md) for details and the Slipstream runtime requirement.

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

The dashboard uses bundled Inter and Space Grotesk fonts and Lucide icons. [Artwork and notices](branding/) are included in the source.
