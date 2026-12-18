package com.oculyx.siem;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/** App-private storage for Server URL, device identity, mTLS files, and log bookmarks. */
public final class SiemStore {

    private static final String PREFS = "oculyx_siem";
    private final Context ctx;
    private final SharedPreferences prefs;

    public SiemStore(Context context) {
        this.ctx = context.getApplicationContext();
        this.prefs = this.ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public String getServerUrl() {
        return prefs.getString("server_url", "https://localhost:8443");
    }

    public void setServerUrl(String url) {
        prefs.edit().putString("server_url", url).apply();
    }

    public String getDeviceId() {
        return prefs.getString("device_id", "");
    }

    public void setDeviceId(String id) {
        prefs.edit().putString("device_id", id).apply();
    }

    public String getHostname() {
        String custom = prefs.getString("hostname", "").trim();
        if (!custom.isEmpty()) return custom;
        String model = (Build.MANUFACTURER + "-" + Build.MODEL).replaceAll("[^A-Za-z0-9._-]", "-");
        return model.isEmpty() ? "android-device" : model.toLowerCase();
    }

    public long getLastSecurityEventId() {
        return prefs.getLong("last_sec_id", -1L);
    }

    public void setLastSecurityEventId(long id) {
        prefs.edit().putLong("last_sec_id", id).apply();
    }

    public double getLastLogcatEpoch() {
        return Double.longBitsToDouble(prefs.getLong("last_logcat_bits", Double.doubleToRawLongBits(0.0)));
    }

    public void setLastLogcatEpoch(double epoch) {
        prefs.edit().putLong("last_logcat_bits", Double.doubleToRawLongBits(epoch)).apply();
    }

    public int getLastAdbState() {
        return prefs.getInt("last_adb_state", -1);
    }

    public void setLastAdbState(int val) {
        prefs.edit().putInt("last_adb_state", val).apply();
    }

    public long getShippedCount() {
        return prefs.getLong("shipped_count", 0L);
    }

    public void addShippedCount(int delta) {
        if (delta <= 0) return;
        prefs.edit().putLong("shipped_count", getShippedCount() + delta).apply();
    }

    public String getStatusText() {
        return prefs.getString("status_text", "Not enrolled");
    }

    public void setStatusText(String s) {
        prefs.edit().putString("status_text", s).apply();
    }

    public String getSourceSummary() {
        return prefs.getString("source_summary", "Standby");
    }

    public void setSourceSummary(String s) {
        prefs.edit().putString("source_summary", s).apply();
    }

    public boolean isRunningEnabled() {
        return prefs.getBoolean("running_enabled", false);
    }

    public void setRunningEnabled(boolean enabled) {
        prefs.edit().putBoolean("running_enabled", enabled).apply();
    }

    public boolean isEnrolled() {
        return fileExists("client.crt") && fileExists("client.key");
    }

    public String readCaPem() {
        ensureDefaultCaAsset();
        return readFile("ca.crt");
    }

    public void writeCaPem(String pem) throws Exception {
        writeFile("ca.crt", pem);
    }

    public String readClientCertPem() {
        return readFile("client.crt");
    }

    public String readClientKeyPem() {
        return readFile("client.key");
    }

    public void saveCredentials(String deviceId, String certPem, String keyPem, String caPem) throws Exception {
        writeFile("client.key", keyPem);
        writeFile("client.crt", certPem);
        if (caPem != null && !caPem.trim().isEmpty() && !fileExists("ca.crt")) {
            writeFile("ca.crt", caPem);
        }
        setDeviceId(deviceId);
    }

    private void ensureDefaultCaAsset() {
        if (fileExists("ca.crt")) return;
        try (InputStream is = ctx.getAssets().open("ca.crt")) {
            byte[] data = readAll(is);
            if (data.length > 0) {
                writeFile("ca.crt", new String(data, StandardCharsets.UTF_8));
            }
        } catch (Exception ignored) {
            // Asset ca.crt may be absent if user supplies CA manually.
        }
    }

    private boolean fileExists(String name) {
        File f = new File(ctx.getFilesDir(), name);
        return f.exists() && f.length() > 0;
    }

    private String readFile(String name) {
        File f = new File(ctx.getFilesDir(), name);
        if (!f.exists()) return "";
        try (FileInputStream fis = new FileInputStream(f)) {
            return new String(readAll(fis), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    private void writeFile(String name, String text) throws Exception {
        File f = new File(ctx.getFilesDir(), name);
        try (FileOutputStream fos = new FileOutputStream(f, false)) {
            fos.write(text.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static byte[] readAll(InputStream is) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = is.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }
}
