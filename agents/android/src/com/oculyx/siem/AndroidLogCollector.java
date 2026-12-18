package com.oculyx.siem;

import android.app.admin.DevicePolicyManager;
import android.app.admin.SecurityLog;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.time.Instant;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Collects Android security events across Device Owner SecurityLog, READ_LOGS logcat, and device posture.
 */
public final class AndroidLogCollector {

    private static final Pattern LOGCAT_EPOCH = Pattern.compile("^(\\d+\\.\\d+)\\s+(\\d+)\\s+(\\d+)\\s+([VDIWEFA])\\s+([^:]+):\\s*(.*)$");

    public static final class Batch {
        public final JSONArray events = new JSONArray();
        public final String modeSummary;
        public long newLastSecId = -1L;
        public double newLastLogcatEpoch = 0.0;
        public int newAdbState = -1;

        public Batch(String modeSummary) {
            this.modeSummary = modeSummary;
        }
    }

    private AndroidLogCollector() {}

    public static Batch collect(Context ctx, SiemStore store) {
        StringBuilder modes = new StringBuilder();
        Batch out = new Batch("");
        out.newLastSecId = store.getLastSecurityEventId();
        out.newLastLogcatEpoch = store.getLastLogcatEpoch();
        out.newAdbState = store.getLastAdbState();
        String host = store.getHostname();

        // 1. Managed Device Owner SecurityLog (docs/agent-setup.md section 6)
        boolean collectedOwner = collectDeviceOwnerLogs(ctx, host, store, out);
        if (collectedOwner) {
            modes.append("DeviceOwner SecurityLog");
        }

        // 2. Logcat fallback when READ_LOGS is granted via ADB/priv-app
        if (ctx.checkSelfPermission("android.permission.READ_LOGS") == PackageManager.PERMISSION_GRANTED) {
            collectLogcat(host, store, out);
            if (modes.length() > 0) modes.append(" + ");
            modes.append("logcat(READ_LOGS)");
        }

        // 3. Always monitor ADB debugging posture & OS state transitions
        collectPostureSignals(ctx, host, store, out);
        if (modes.length() == 0) {
            modes.append("Standard (Heartbeat + Posture)");
        }
        return new BatchWithSummary(out, modes.toString()).toBatch();
    }

    private static final class BatchWithSummary {
        final Batch inner;
        final String summary;

        BatchWithSummary(Batch inner, String summary) {
            this.inner = inner;
            this.summary = summary;
        }

        Batch toBatch() {
            Batch copy = new Batch(summary);
            for (int i = 0; i < inner.events.length(); i++) {
                copy.events.put(inner.events.opt(i));
            }
            copy.newLastSecId = inner.newLastSecId;
            copy.newLastLogcatEpoch = inner.newLastLogcatEpoch;
            copy.newAdbState = inner.newAdbState;
            return copy;
        }
    }

    private static boolean collectDeviceOwnerLogs(Context ctx, String host, SiemStore store, Batch out) {
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = new ComponentName(ctx, AdminReceiver.class);
            if (dpm == null || !dpm.isDeviceOwnerApp(ctx.getPackageName())) {
                return false;
            }
            if (!dpm.isSecurityLoggingEnabled(admin)) {
                dpm.setSecurityLoggingEnabled(admin, true);
            }
            List<SecurityLog.SecurityEvent> logs = dpm.retrieveSecurityLogs(admin);
            if (logs != null) {
                long maxId = out.newLastSecId;
                for (SecurityLog.SecurityEvent ev : logs) {
                    long evId = Build.VERSION.SDK_INT >= 28 ? ev.getId() : ev.getTimeNanos();
                    if (evId <= store.getLastSecurityEventId()) continue;
                    if (evId > maxId) maxId = evId;
                    JSONObject obj = new JSONObject();
                    obj.put("id", evId);
                    obj.put("timeNanos", ev.getTimeNanos());
                    obj.put("tag", String.valueOf(ev.getTag()));
                    obj.put("hostname", host);
                    obj.put("message", "SecurityLog tag=" + ev.getTag() + " data=" + String.valueOf(ev.getData()));
                    out.events.put(obj);
                }
                out.newLastSecId = maxId;
            }
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static void collectLogcat(String host, SiemStore store, Batch out) {
        Process proc = null;
        try {
            proc = new ProcessBuilder("logcat", "-d", "-v", "epoch", "-b", "main,system,security", "*:W")
                    .redirectErrorStream(true)
                    .start();
            double lastSeen = store.getLastLogcatEpoch();
            double maxEpoch = lastSeen;
            int count = 0;
            try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null && count < 100) {
                    Matcher m = LOGCAT_EPOCH.matcher(line.trim());
                    if (!m.matches()) continue;
                    double epoch = Double.parseDouble(m.group(1));
                    if (lastSeen == 0.0) {
                        // Start at end on first run.
                        if (epoch > maxEpoch) maxEpoch = epoch;
                        continue;
                    }
                    if (epoch <= lastSeen) continue;
                    if (epoch > maxEpoch) maxEpoch = epoch;
                    String level = m.group(4);
                    String tag = m.group(5).trim();
                    String msg = m.group(6).trim();
                    JSONObject obj = new JSONObject();
                    obj.put("date", Instant.ofEpochMilli((long) (epoch * 1000.0)).toString());
                    obj.put("tag", tag);
                    obj.put("source", "android.logcat");
                    obj.put("hostname", host);
                    obj.put("severity", ("E".equals(level) || "F".equals(level) || "A".equals(level)) ? "medium" : "low");
                    obj.put("message", msg);
                    out.events.put(obj);
                    count++;
                }
            }
            if (lastSeen == 0.0 && maxEpoch == 0.0) {
                maxEpoch = System.currentTimeMillis() / 1000.0;
            }
            out.newLastLogcatEpoch = maxEpoch;
        } catch (Exception ignored) {
        } finally {
            if (proc != null) proc.destroy();
        }
    }

    private static void collectPostureSignals(Context ctx, String host, SiemStore store, Batch out) {
        try {
            int adbEnabled = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.ADB_ENABLED, 0);
            if (adbEnabled != store.getLastAdbState()) {
                JSONObject obj = new JSONObject();
                obj.put("date", Instant.now().toString());
                obj.put("tag", adbEnabled == 1 ? "TAG_ADB_SHELL_INTERACTIVE" : "ADB_DISABLED");
                obj.put("hostname", host);
                obj.put("severity", adbEnabled == 1 ? "medium" : "low");
                obj.put("message", adbEnabled == 1
                        ? "Android USB debugging (ADB) is enabled on " + host
                        : "Android USB debugging (ADB) is disabled on " + host);
                out.events.put(obj);
                out.newAdbState = adbEnabled;
            }
        } catch (Exception ignored) {
        }
    }

    public static JSONObject buildStartupOrTestEvent(SiemStore store, String tag, String message) throws Exception {
        return new JSONObject()
                .put("date", Instant.now().toString())
                .put("tag", tag)
                .put("hostname", store.getHostname())
                .put("process", "com.oculyx.siem")
                .put("uid", String.valueOf(android.os.Process.myUid()))
                .put("message", message);
    }
}
