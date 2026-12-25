# Windows networking components

Ragnar-Rocket invokes these unmodified Windows x64 programs in separate processes. The release package includes each program's license and this list of corresponding source code and build instructions in the same folder as the programs.

| Component | Source and build files | License |
| --- | --- | --- |
| Xray-core v26.12.22 | https://github.com/XTLS/Xray-core/tree/v26.12.22 | Mozilla Public License 2.0 |
| DNSTT client v1.20260501.0 + Ragnar Turbo client patch | https://github.com/net2share/dnstt/tree/v1.20260501.0, patched by `scripts/dnstt_patch.py` and built from source by `scripts/engines.py` (Windows) and `scripts/android_engines.py` (Android) | CC0 1.0 |
| Slipstream client v0.1.1 | https://github.com/Mygod/slipstream-rust/tree/v0.1.1 (including its pinned picoquic submodule) | Apache 2.0 |
| sing-box v1.12.14 | https://github.com/SagerNet/sing-box/tree/v1.12.14 | GPL v3 or later; see LICENSE-sing-box.txt and GPL-3.0.txt |

The DNSTT client is not the unmodified upstream binary. It carries the Ragnar Turbo
client patch (CC0 source, see `scripts/dnstt_patch.py`): 1024-packet turbotunnel
queues, the panel Turbo server's KCP no-delay settings (`SetNoDelay(1, 10, 2, 1)`,
immediate ACKs and writes), an adaptive KCP window from 64 to 512 packets driven by
the connection's smoothed RTT (starts at 128, doubles its step while the path is
clean, and halves in one step when the SRTT more than doubles its baseline),
2 MB smux streams in an 8 MB session and 64 DoH senders. `-udp` and `-doh` accept a
comma-separated list (or both flags together): a single resolver keeps the stock
single-socket path, while two or more resolvers are striped inside one client with
a per-resolver in-flight cap and exponential backoff, so one session uses every
configured resolver. The stock client's 64-packet window capped every SlowDNS lane
at 64 packets in flight per round trip against the server's Turbo window (2048
default, 8000 on the live VPS, configurable with -kcp-window).

The pinned Windows sing-box already embeds the Wintun x64 library and its driver (see the [Wintun distribution and license](https://www.wintun.net/builds/wintun-0.14.1.zip)). The bundle includes LICENSE-Wintun.txt; no separate DLL download is needed at runtime.

The corresponding sing-box source archive is at https://github.com/SagerNet/sing-box/archive/refs/tags/v1.12.14.tar.gz. The source tree's go.mod and go.sum identify third-party Go dependencies and the release build settings are in the repository. Build the bundled edition from the project root by running python3 scripts/engines.py before compiling the app. The script checks each input, including cached copies, against a pinned SHA-256 and packages only the listed files. To keep the verified downloads, pass --cache followed by a directory outside the source tree.

## Windows VPN mode

Run as administrator to create the temporary Wintun adapter; the app always connects as a VPN now that the local proxy mode was removed. VPN mode forwards TCP and supported UDP flows from the adapter to the internal loopback SOCKS5 bridge bound to `127.0.0.1`, rejects TCP and UDP port 853, intercepts DNS on port 53 and the virtual range `198.19.0.0/16`, and sends normal lookups to Cloudflare DNS over HTTPS through the tunnel. The bridge port is chosen automatically for each connection; it is an internal TUN-to-pool bridge, not a user-facing proxy. The tunnel programs themselves use the primary network interface, including DNS transport packets to the configured resolver. The first hop's hostname may be resolved directly over HTTPS. For SlowDNS and Slipstream, this exception is limited to the configured resolvers; unrelated application lookups use the proxy. Calls and QUIC require a UDP-capable Xray exit. The adapter rejects other UDP on SSH and DNS tunnel profiles. This is not a kill switch: routes revert when the adapter stops.

If Slipstream cannot start because VCRUNTIME140.dll is missing, install the Microsoft Visual C++ x64 Redistributable: https://aka.ms/vs/17/release/vc_redist.x64.exe.

Validate the adapter configuration and test sing-box startup without the TUN inbound or any changes to routes by setting RAGNAR_SINGBOX_CHECK to the path of the native sing-box 1.12.14 executable and running go test -count=1 ./internal/winvpn.
