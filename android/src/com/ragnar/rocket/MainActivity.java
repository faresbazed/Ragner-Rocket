package com.ragnar.rocket;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.view.WindowInsets;
import android.view.View;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final int VPN = 1, FILE = 2, NOTIFICATIONS = 3, OPENVPN = 4;
    private static final String OPENVPN_PACKAGE = "net.openvpn.openvpn";
    private static final String ORIGIN = "https://appassets.androidplatform.net/";
    private WebView web;
    private RocketService.Connection pending;
    private ValueCallback<Uri[]> file;
    private String version;
    // The JavascriptInterface is synchronous. Never wait on a network check there.
    private final ThreadPoolExecutor probes = new ThreadPoolExecutor(4, 4, 30, TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(4));

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        try { version = getPackageManager().getPackageInfo(getPackageName(), 0).versionName; }
        catch (PackageManager.NameNotFoundException e) { throw new IllegalStateException(e); }
        probes.allowCoreThreadTimeOut(true);
        web = new WebView(this);
        web.setBackgroundColor(0xff081120);
        web.setSaveEnabled(false);
        web.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        if (Build.VERSION.SDK_INT >= 35) {
            web.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars() |
                    WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return WindowInsets.CONSUMED;
            });
        }
        setContentView(web);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        // Strictly vertical layout: no pinch zoom, no wide viewport and no
        // horizontal scrolling in the dashboard.
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);
        settings.setUseWideViewPort(false);
        settings.setLoadWithOverviewMode(false);
        web.setHorizontalScrollBarEnabled(false);
        web.setOverScrollMode(View.OVER_SCROLL_NEVER);
        // Serve only packaged files. Every other request receives an empty response.
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView w, WebResourceRequest request) { return true; }
            @Override public WebResourceResponse shouldInterceptRequest(WebView w, WebResourceRequest request) {
                String url = request.getUrl().toString();
                if (url.startsWith(ORIGIN)) {
                    String path = url.substring(ORIGIN.length());
                    if (path.matches("[a-z0-9-]+\\.(html|css|js|svg|png|woff2|ico)")) {
                        String ext = path.substring(path.lastIndexOf('.') + 1);
                        String mime;
                        switch (ext) {
                            case "svg": mime = "image/svg+xml"; break;
                            case "png": mime = "image/png"; break;
                            case "ico": mime = "image/x-icon"; break;
                            case "woff2": mime = "font/woff2"; break;
                            case "js": mime = "text/javascript"; break;
                            default: mime = "text/" + ext;
                        }
                        try {
                            return new WebResourceResponse(mime, mime.startsWith("text/") ? "UTF-8" : null,
                                200, "OK", Collections.singletonMap("Content-Security-Policy",
                                "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-src 'none'; form-action 'none'; connect-src 'none'"),
                                getAssets().open("ui/" + path));
                        } catch (IOException ignored) { }
                    }
                }
                return new WebResourceResponse("text/plain", "UTF-8", null);
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onShowFileChooser(WebView w, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (file != null) file.onReceiveValue(null);
                file = callback;
                try {
                    startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*")
                        .addCategory(Intent.CATEGORY_OPENABLE), FILE);
                } catch (RuntimeException e) { file = null; return false; }
                return true;
            }
        });
        web.addJavascriptInterface(new Dashboard(), "RocketAndroid");
        web.loadUrl(ORIGIN + "index.html");
    }

    private void connect(RocketService.Connection c) {
        pending = c;
        try {
            Intent permission = VpnService.prepare(this);
            if (permission != null) startActivityForResult(permission, VPN);
            else startTunnel();
        } catch (RuntimeException e) {
            RocketService.denied(c, "Android could not request VPN permission.");
            pending = null;
        }
    }

    private void startTunnel() {
        try {
            startForegroundService(new Intent(this, RocketService.class).setAction("start"));
        } catch (RuntimeException e) {
            RocketService.denied(pending, "Android could not start the connection service.");
            return;
        } finally { pending = null; }
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            && !getPreferences(0).getBoolean("asked", false)) {
            getPreferences(0).edit().putBoolean("asked", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATIONS);
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == VPN && pending != null) {
            if (result == RESULT_OK) startTunnel();
            else {
                RocketService.denied(pending, "VPN permission was declined. Tap Connect to try again.");
                pending = null;
            }
        } else if (request == OPENVPN && result == RESULT_OK && data != null) {
            Uri profile = data.getData();
            if (profile == null || !"content".equals(profile.getScheme())) return;
            try {
                startActivity(new Intent(Intent.ACTION_VIEW).setPackage(OPENVPN_PACKAGE)
                    .setDataAndType(profile, "application/x-openvpn-profile")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
            } catch (RuntimeException e) {
                android.widget.Toast.makeText(this, "Import the .ovpn file inside OpenVPN Connect.", android.widget.Toast.LENGTH_LONG).show();
            }
        } else if (request == FILE && file != null) {
            Uri uri = result == RESULT_OK && data != null ? data.getData() : null;
            file.onReceiveValue(uri != null && "content".equals(uri.getScheme()) ? new Uri[]{uri} : null);
            file = null;
        }
    }

    @Override protected void onDestroy() {
        if (pending != null) RocketService.denied(pending, "VPN permission was cancelled.");
        if (file != null) file.onReceiveValue(null);
        probes.shutdownNow();
        web.removeJavascriptInterface("RocketAndroid");
        web.destroy();
        super.onDestroy();
    }

    private void pingProfile(int request, byte[] config) {
        long ms;
        try { ms = Native.pingProfile(config); }
        catch (RuntimeException | LinkageError e) { ms = -1; }
        // Only numbers cross back to JavaScript, never profile fields or error strings.
        String reply = "window.profilePingReply(" + request + "," + ms + ")";
        runOnUiThread(() -> {
            if (!isDestroyed() && !isFinishing()) web.evaluateJavascript(reply, null);
        });
    }

    private final class Dashboard {
        @JavascriptInterface public String call(String op, String raw) {
            try {
                if (raw.getBytes(StandardCharsets.UTF_8).length > 131072) return error("Profile too large.");
                JSONObject p = new JSONObject(raw);
                Object result = new JSONObject();
                switch (op) {
                    case "status": result = RocketService.status(version); break;
                    case "current": result = RocketService.current(); break;
                    case "ping":
                        if (!Native.ping(p.getInt("sessions"))) return error("Session unavailable.");
                        break;
                    case "autoPing":
                        if (!Native.autoPing(p.getBoolean("autoPing"))) return error("Session unavailable.");
                        break;
                    case "pingProfile":
                        int request = p.getInt("request");
                        probes.execute(() -> pingProfile(request, raw.getBytes(StandardCharsets.UTF_8)));
                        break;
                    case "cancelPings": probes.getQueue().clear(); break;
                    case "save": case "profiles": case "delete":
                        result = Profiles.update(MainActivity.this, op, p); break;
                    case "openOpenVPN": case "importOpenVPN": {
                        if (!"idle".equals(RocketService.status(version).getString("state"))) return error("Disconnect Ragnar first.");
                        Intent launch = getPackageManager().getLaunchIntentForPackage(OPENVPN_PACKAGE);
                        if (launch == null) return error("Install OpenVPN Connect first.");
                        runOnUiThread(() -> {
                            try {
                                if (op.equals("importOpenVPN")) {
                                    Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);
                                    startActivityForResult(pick, OPENVPN);
                                } else startActivity(launch);
                            } catch (RuntimeException e) {
                                android.widget.Toast.makeText(MainActivity.this, "Cannot open OpenVPN Connect or file picker.", android.widget.Toast.LENGTH_LONG).show();
                            }
                        });
                        break;
                    }
                    case "connect":
                        RocketService.Connection c = RocketService.reserve(p);
                        runOnUiThread(() -> {
                            if (isFinishing() || isDestroyed()) RocketService.denied(c, "Connection cancelled.");
                            else connect(c);
                        });
                        break;
                    case "disconnect": RocketService.disconnect(); break;
                    case "quit": RocketService.disconnect(); runOnUiThread(MainActivity.this::finishAndRemoveTask); break;
                    case "paste":
                        ClipData clip = getSystemService(ClipboardManager.class).getPrimaryClip();
                        if (clip == null || clip.getItemCount() == 0 || clip.getItemAt(0).getText() == null)
                            return error("Copy a share link or backup first.");
                        result = clip.getItemAt(0).getText().toString(); break;
                    case "copy":
                        getSystemService(ClipboardManager.class).setPrimaryClip(
                            ClipData.newPlainText("Ragnar-Rocket", p.getString("text")));
                        break;
                    case "parse":
                    case "export": {
                        byte[] body = raw.getBytes(StandardCharsets.UTF_8);
                        byte[] reply = op.equals("parse") ? Native.importProfiles(body) : Native.exportProfile(body);
                        if (reply == null) return error("The configuration could not be processed.");
                        JSONObject env = new JSONObject(new String(reply, StandardCharsets.UTF_8));
                        if (!env.optBoolean("ok")) return error(env.optString("error", "The configuration could not be processed."));
                        result = env.get("value");
                        break;
                    }
                    default: return error("Unknown action.");
                }
                return new JSONObject().put("value", result == null ? JSONObject.NULL : result).toString();
            } catch (Exception | LinkageError e) {
                return error(op.equals("save") || op.equals("delete") || op.equals("profiles") ?
                    "Cannot access encrypted profiles. Check device storage and the 50 profile limit." : "Cannot complete this action. Please try again.");
            }
        }
        private String error(String text) { return "{\"failed\":" + JSONObject.quote(text) + "}"; }
    }
}
