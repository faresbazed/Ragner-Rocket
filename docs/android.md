# Ragnar-Rocket for Android

[Download Ragnar-Rocket v0.5.7](https://github.com/faresbazed/Ragner-Rocket/releases/tag/v0.5.7) while signed in to GitHub. The v0.5.5 APK used a different signing key. If upgrading from it, export your profiles outside the app before uninstalling, then install v0.5.7 and import your backup. The single APK supports 64-bit ARM (arm64-v8a) and x86-64 Android 8.0 or newer. Use an up-to-date Android System WebView. No root or external tunnel apps are needed for the bundled transports.

1. Download **ragnar-rocket-android.apk**, open it, and if prompted allow that browser or file manager to install the APK. The release also contains a SHA-256 file.
2. The app starts empty. Press **Add configuration** and choose **Manually**, **Import from clipboard** or **Import from file**, or paste a share link from the Profiles menu. The grouped editor opens with Type, Address, Port, UUID/Password, Transport and TLS rows; open Transport for the nine-name picker (none/TCP, http, h2, websocket, mkcp, grpc, quic, httpupgrade, xhttp) and TLS for SNI, fingerprint, ALPN, REALITY, ECH, Allow Insecure and Fragment. Under both Xray and SSH, **SlowDNS / Slipstream** is an optional mutually exclusive switch (Off, SlowDNS, Slipstream) with its fields inline; **Authenticate Proxy**, **HTTP Proxy** (`ip:port` or `host:port`) and the **Payload** box are optional, and SSH has an optional **SSL** switch (SNI, Allow Insecure). For SlowDNS, **Session mode** offers **Adaptive** (on demand) and **RagnarDNS** (start all, rotate resolvers and tune KCP, QNAME and EDNS). No JSON typing is needed — JSON is only used behind the scenes for backup import/export.
3. Choose up to 32 sessions (Adaptive starts one and adds more on demand; RagnarDNS starts them all) and select a UDP Relay preference for Xray profiles. For calls and QUIC choose Xray with a UDP-capable server. Tap **Connect** and accept Android's VPN prompt. Android allows only one active VPN per user. Allow notifications for a persistent disconnect control.
4. Open a site in another app and look for incoming traffic on the dashboard. A running VPN means the phone has created the adapter. Xray and Slipstream may connect on demand, so this alone cannot confirm the remote account. Use **Disconnect** in the dashboard or notification to stop all sessions.

The dashboard is **vertical only**: pinch zoom and horizontal scrolling are disabled in the WebView, and long addresses, UUIDs, remarks and paths wrap or ellipsize inside the card instead of widening the page.

**Profiles** lets you switch, edit, export/share or remove saved configurations. **Share Server** copies a link; **Export** offers the link and full JSON; **Export all** in the Profiles menu produces a backup for clipboard copy or file save. **Import** accepts one or more links, a backup or an Xray configuration JSON from the clipboard or a file, merges them, skips exact duplicates and shows what was imported. Save includes credentials; the app encrypts the list with an AES-GCM key in Android Keystore and excludes it from backup. Uninstalling the app removes saved profiles. Windows profile files are tied to the Windows user and cannot be imported directly.

## Routing and limits

Android's foreground VpnService installs IPv4 and IPv6 default routes and always attaches as a VPN; the local proxy mode was removed. The app excludes its own UID, including child engines, to prevent the tunnel from capturing its own upstream connections. Initial server lookups use the underlying network. A gVisor network stack forwards TCP and supported UDP flows to the internal loopback SOCKS5 bridge, whose port is chosen automatically and never exposed. UDP requires a compatible direct Xray or SOCKS5 path and UDP Relay On. SSH, SlowDNS and Slipstream are TCP only, including when combined with Xray. See [UDP for calls and QUIC](../README.md#udp-for-calls-and-quic) for profile limits.

The VPN advertises `198.19.0.1` as DNS. It intercepts port 53 at any destination and the virtual DNS range `198.19.0.0/16`, sending DNS via authenticated HTTPS to Cloudflare (1.1.1.1:443) through the pool. TCP and UDP port 853 are blocked first. Apps using their own DNS over HTTPS on port 443 can still use it. There is no kill switch: Android restores normal routes when the VPN stops.

Choose 1–32 sessions. One session carries the first connections; more join as parallel streams need them up to that limit. Each new TCP stream goes to the least-loaded online session, and a stalled session is hedged after about 1.2 seconds. In **DNS resolvers**, enter comma-separated addresses to rotate them across sessions. A failed session retries with backoff while other streams continue, and a standby session takes over its share. If all sessions go offline after startup, the VPN stays attached while they reconnect. Tap **Disconnect** to stop retries and restore normal routes. Phones may impose tighter memory, process or battery limits, especially in chained modes.

The dashboard shows the transport, online and reconnecting counts, and upload and download rates for each session and the whole profile. Tap **Ping** on a session, **Ping all sessions**, or enable **Auto-ping sessions**. While disconnected, **Profiles → Ping all profiles** measures first-hop reachability. See [sessions and latency](../README.md#sessions-and-latency) for probe types and colours and [advanced settings](../README.md#advanced-settings) for transport restrictions.

## Building the APK

On Linux x86-64 use Python 3.12+, JDK 17 on PATH, Android SDK Platform 35, Build Tools 35.0.0, NDK r28c, Go 1.26.3+ (allow automatic toolchain selection for pinned builds), Rust stable with the two Android targets, CMake 3.31, make, Git and Perl. Set `ANDROID_HOME` and `ANDROID_NDK_HOME` to your SDK and NDK. Supply your own signing keystore and a file containing its password, both outside the repository. The password for the private key should match the keystore password. Use the same signing identity for updates.

```sh
rustup target add aarch64-linux-android x86_64-linux-android
python3 scripts/android_engines.py --out ../android-engines --cache ../rocket-downloads
python3 scripts/android.py --ndk "$ANDROID_NDK_HOME" \
  --bt "$ANDROID_HOME/build-tools/35.0.0" --jar "$ANDROID_HOME/platforms/android-35/android.jar" \
  --engines ../android-engines --keystore /private/path/release.p12 --password /private/path/password
```

The result and checksum are in `dist/`. The script builds the Java app and JNI library, adds the dashboard, signs the APK, and verifies the signature. The app loads all native binaries from the package manager’s native library directory. The APK includes license and source notices in `assets/notices/`. [Engine packaging](../scripts/android_engines.py) pins the Android Xray archives and DNSTT, Slipstream and picoquic sources. The [Android network stack module](../android/tunnel/go.mod) pins gVisor separately from the Windows build.

Run `go test -race ./...` and `go -C android/tunnel test -race ./...`. The latter sends packets across a socket pair and checks IPv4, IPv6, UDP associations, DNS interception, port 853 blocking and descriptor cleanup. For an Android routing check install the signed APK, connect to a controlled server and send traffic from a **different app**. Verify replies, server-side traffic and DNS, then disconnect and repeat. Launching a packaged engine alone does not verify traffic.
