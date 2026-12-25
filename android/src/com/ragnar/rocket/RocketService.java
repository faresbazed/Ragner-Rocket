package com.ragnar.rocket;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONObject;

public final class RocketService extends VpnService {
    private static final String CHANNEL = "connections";
    private static final int NOTIFICATION = 10;
    private static final Handler main = new Handler(Looper.getMainLooper());
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();
    private static Connection active;
    private static String problem = "";
    private Connection owned;

    // The activity and service run in the same process. Credentials never go
    // through a start intent, saved instance state or a notification.
    static final class Connection {
        final JSONObject profile;
        String state = "starting";
        long started;
        boolean cancelled;
        Connection(JSONObject profile) {
            this.profile = profile;
        }
    }

    static synchronized Connection reserve(JSONObject profile) {
        if (active != null) throw new IllegalStateException();
        problem = "";
        active = new Connection(profile);
        return active;
    }

    static synchronized void denied(Connection c, String message) {
        if (active != c) return;
        problem = message;
        active = null;
    }

    static synchronized JSONObject status(String version) throws Exception {
        Connection c = active;
        JSONObject p = c == null ? new JSONObject() : c.profile;
        boolean online = c != null && c.state.equals("online");
        JSONObject stats = online ? stats() : new JSONObject().put("up", 0).put("down", 0).put("active", 0);
        return new JSONObject().put("state", c == null ? "idle" : c.state)
            .put("mode", p.optString("mode")).put("port", p.optInt("port"))
            .put("sessions", p.optInt("sessions")).put("vpn", true)
            .put("seconds", online ? (SystemClock.elapsedRealtime() - c.started) / 1000 : 0)
            .put("version", version).put("error", problem).put("stats", stats)
            .put("active", c == null ? "" : p.optString("id"));
    }

    static synchronized JSONObject current() { return active == null ? null : active.profile; }

    private static JSONObject stats() throws Exception {
        return new JSONObject(new String(Native.stats(), StandardCharsets.UTF_8));
    }

    static synchronized void disconnect() {
        if (active == null) return;
        active.cancelled = true;
        active.state = "stopping";
        Native.cancel();
    }

    @Override public void onCreate() {
        super.onCreate();
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL, "Connection status", NotificationManager.IMPORTANCE_LOW));
    }

    private Notification notification(String text) {
        int flags = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), flags);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, RocketService.class).setAction("stop"), flags);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.status)
            .setContentTitle("Ragnar-Rocket").setContentText(text).setContentIntent(open)
            .setOngoing(true).setOnlyAlertOnce(true)
            .addAction(new Notification.Action.Builder(null, "Disconnect", stop).build()).build();
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        synchronized (RocketService.class) {
            if (intent == null || !"start".equals(intent.getAction())) {
                if (owned != null && active == owned) disconnect();
                else stopSelf(startId);
                return START_NOT_STICKY;
            }
            if (owned != null) return START_NOT_STICKY;
            final Connection c = active;
            if (c == null) { stopSelf(startId); return START_NOT_STICKY; }
            try {
                startForeground(NOTIFICATION, notification("Connecting…"));
                Native.begin();
                owned = c;
                if (c.cancelled) Native.cancel();
                worker.execute(() -> run(c));
            } catch (RuntimeException | LinkageError e) {
                denied(c, "Android could not start the connection service.");
                stopSelf(startId);
            }
        }
        return START_NOT_STICKY;
    }

    private void run(Connection c) {
        String message = "";
        try {
            byte[] cfg = new JSONObject().put("profile", c.profile).put("engines", getApplicationInfo().nativeLibraryDir)
                .put("cache", getCacheDir().getAbsolutePath()).toString().getBytes(StandardCharsets.UTF_8);
            byte[] err = Native.start(cfg);
            if (err == null) {
                synchronized (RocketService.class) { if (c.cancelled) return; }
                // Excluding this UID also keeps Xray and the DNS helpers on the
                // underlying network when the default routes enter the VPN.
                // IPv4 only, MTU 1368: no IPv6 route means apps that try IPv6
                // fail at once and fall back to IPv4 instead of stalling on a
                // DNS tunnel that cannot carry IPv6.
                Builder builder = new Builder().setSession("Ragnar-Rocket").setMtu(1368)
                    .addAddress("172.29.233.1", 30)
                    .addRoute("0.0.0.0", 0).addDnsServer("198.19.0.1")
                    .addDisallowedApplication(getPackageName());
                if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false);
                try (ParcelFileDescriptor device = builder.establish()) {
                    if (device == null) throw new IllegalStateException();
                    err = Native.attach(device.detachFd());
                }
            }
            if (err != null) {
                message = new String(err, StandardCharsets.UTF_8);
                return;
            }
            synchronized (RocketService.class) {
                if (c.cancelled) return;
                c.started = SystemClock.elapsedRealtime();
                c.state = "online";
                getSystemService(NotificationManager.class).notify(NOTIFICATION,
                    notification("VPN running"));
            }
            while (stats().getBoolean("running")) Thread.sleep(300);
            message = "The tunnel stopped. Check your network and reconnect.";
        } catch (Exception | LinkageError e) {
            message = "Could not start the tunnel. Check VPN permission and connection settings.";
        } finally {
            synchronized (RocketService.class) { c.state = "stopping"; }
            Native.end();
            String result = message;
            main.post(() -> {
                synchronized (RocketService.class) {
                    if (active != c) return;
                    if (!c.cancelled) problem = result;
                    active = null;
                    owned = null;
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                }
            });
        }
    }

    @Override public void onRevoke() {
        synchronized (RocketService.class) { if (owned != null && active == owned) disconnect(); }
        super.onRevoke();
    }

    @Override public void onDestroy() {
        synchronized (RocketService.class) { if (owned != null && active == owned) disconnect(); }
        super.onDestroy();
    }
}
