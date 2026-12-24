# Ragnar-Rocket for Android

For the session dashboard, use the 0.3.1 build below. For the previous version, [download v0.3.0](https://github.com/faresbazed/Ragner-Rocket/releases/tag/v0.3.0) while signed in to GitHub. The single APK supports 64-bit ARM (arm64-v8a) and x86-64 Android 8.0 or newer. Use an up-to-date Android System WebView. No root or external tunnel apps are needed for the bundled transports.

1. Download **ragnar-rocket-android.apk**, open it, and if prompted allow that browser or file manager to install the APK. The release also contains a SHA-256 file.
2. Select the protocol and transport using the [server settings table](../README.md#connect-on-windows). Paste an Xray link, or enter your SSH details and the server operator’s SSH host key fingerprint. SlowDNS and Slipstream require matching server configurations. The certificate picker accepts PEM or DER. Start with one session.
3. Select **Android VPN** to route other apps through the tunnel. Tap **Connect** and accept Android's VPN prompt. Android allows only one active VPN per user. Allow notifications for a persistent disconnect control. Alternatively choose **Local proxy** and configure a SOCKS5-capable app to use `127.0.0.1:1080` with remote DNS. Local endpoints are available only in proxy mode.
4. Open a site in another app and look for incoming traffic on the dashboard. A running VPN means the phone has created the adapter. Xray and Slipstream may connect on demand, so this alone cannot confirm the remote account. Use **Disconnect** in the dashboard or notification to stop all sessions.

**Profiles** lets you switch or remove saved configurations. Save profile includes credentials; the app encrypts the list with an AES-GCM key in Android Keystore and excludes it from backup. Uninstalling the app removes saved profiles. Windows profile files are tied to the Windows user and cannot be imported directly.

## Routing and limits

Android's foreground VpnService installs IPv4 and IPv6 default routes. The app excludes its own UID, including child engines, to prevent the tunnel from capturing its own upstream connections. Initial server lookups use the underlying network. A gVisor network stack forwards TCP to the shared loopback SOCKS5 pool. The adapter answers DNS on UDP and TCP port 53 via authenticated HTTPS to Cloudflare (1.1.1.1:443) through that pool. Other UDP is unsupported. Apps using their own encrypted DNS can still send TCP through the VPN. There is no kill switch: Android restores normal routes when the VPN stops.

Choose 1–32 sessions. Each new TCP stream goes to one online session. In **DNS resolvers**, enter comma-separated addresses to rotate them across sessions. A failed session retries with backoff while other streams continue. If all sessions go offline after startup, the VPN stays attached while they reconnect. Tap **Disconnect** to stop retries and restore normal routes. Phones may impose tighter memory, process or battery limits, especially in chained modes.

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

Run `go test -race ./...` and `go -C android/tunnel test -race ./...`. The latter sends packets across a socket pair and checks IPv4, IPv6, DNS, and descriptor cleanup. For an Android routing check install the signed APK, connect to a controlled server and send traffic from a **different app**. Verify replies, server-side traffic and DNS, then disconnect and repeat. Launching a packaged engine alone does not verify traffic.
