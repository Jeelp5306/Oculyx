package com.oculyx.siem;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import org.json.JSONArray;
import org.json.JSONObject;

/** Pinned-CA mTLS client for /v1/enroll, /v1/certificates/renew, /v1/heartbeat, and /v1/ingest. */
public final class SiemHttpClient {

    private SiemHttpClient() {}

    public static final class EnrollResult {
        public final String deviceId;
        public final String certificatePem;
        public final String caCertificatePem;
        public final String expiresAt;

        public EnrollResult(String deviceId, String certificatePem, String caCertificatePem, String expiresAt) {
            this.deviceId = deviceId;
            this.certificatePem = certificatePem;
            this.caCertificatePem = caCertificatePem;
            this.expiresAt = expiresAt;
        }
    }

    public static String normalizeServerUrl(String raw) {
        String trimmed = raw == null ? "" : raw.trim().replaceAll("/+$", "");
        if (!trimmed.toLowerCase().startsWith("https://")) {
            throw new IllegalArgumentException("server_url must start with https:// (agent port requires mTLS)");
        }
        return trimmed;
    }

    public static EnrollResult enroll(String serverUrl, String caPem, String token, String csrPem, String hostname)
            throws Exception {
        String base = normalizeServerUrl(serverUrl);
        JSONObject req = new JSONObject()
                .put("token", token.trim())
                .put("csr", csrPem)
                .put("hostname", hostname)
                .put("os", "android");
        SSLContext ctx = SiemCrypto.buildPinnedSslContext(caPem, null, null);
        String body = postJson(base + "/v1/enroll", ctx, req.toString().getBytes(StandardCharsets.UTF_8), false, null);
        JSONObject parsed = new JSONObject(body);
        return new EnrollResult(
                parsed.getString("device_id"),
                parsed.getString("certificate"),
                parsed.optString("ca_certificate", caPem),
                parsed.optString("expires_at", ""));
    }

    public static EnrollResult renew(String serverUrl, String caPem, String certPem, String keyPem, String csrPem)
            throws Exception {
        String base = normalizeServerUrl(serverUrl);
        JSONObject req = new JSONObject().put("csr", csrPem);
        SSLContext ctx = SiemCrypto.buildPinnedSslContext(caPem, certPem, keyPem);
        String body = postJson(base + "/v1/certificates/renew", ctx, req.toString().getBytes(StandardCharsets.UTF_8), false, null);
        JSONObject parsed = new JSONObject(body);
        return new EnrollResult(
                parsed.getString("device_id"),
                parsed.getString("certificate"),
                parsed.optString("ca_certificate", caPem),
                parsed.optString("expires_at", ""));
    }

    public static void sendHeartbeat(String serverUrl, String caPem, String certPem, String keyPem, String version)
            throws Exception {
        String base = normalizeServerUrl(serverUrl);
        JSONArray arr = new JSONArray().put(new JSONObject()
                .put("type", "heartbeat")
                .put("agent_version", version));
        SSLContext ctx = SiemCrypto.buildPinnedSslContext(caPem, certPem, keyPem);
        postJson(base + "/v1/heartbeat", ctx, arr.toString().getBytes(StandardCharsets.UTF_8), false, null);
    }

    public static int sendBatch(String serverUrl, String caPem, String certPem, String keyPem, JSONArray events)
            throws Exception {
        if (events == null || events.length() == 0) {
            return 0;
        }
        String base = normalizeServerUrl(serverUrl);
        byte[] raw = events.toString().getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream gzOut = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(gzOut)) {
            gz.write(raw);
        }
        SSLContext ctx = SiemCrypto.buildPinnedSslContext(caPem, certPem, keyPem);
        String body = postJson(base + "/v1/ingest", ctx, gzOut.toByteArray(), true, "android.security");
        JSONObject parsed = new JSONObject(body);
        return parsed.optInt("accepted", events.length());
    }

    private static String postJson(
            String urlStr, SSLContext sslCtx, byte[] payload, boolean gzip, String siemSource)
            throws IOException {
        HttpsURLConnection conn = (HttpsURLConnection) new URL(urlStr).openConnection();
        conn.setSSLSocketFactory(sslCtx.getSocketFactory());
        conn.setRequestMethod("POST");
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(20000);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json");
        conn.setRequestProperty("Connection", "close");
        if (gzip) {
            conn.setRequestProperty("Content-Encoding", "gzip");
        }
        if (siemSource != null) {
            conn.setRequestProperty("X-SIEM-Source", siemSource);
        }
        try (OutputStream os = conn.getOutputStream()) {
            os.write(payload);
        }
        int code = conn.getResponseCode();
        InputStream is = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
        String resp = readBounded(is, 1024 * 1024);
        conn.disconnect();
        if (code < 200 || code >= 300) {
            throw new IOException("HTTP " + code + ": " + resp.trim());
        }
        return resp;
    }

    private static String readBounded(InputStream is, int maxBytes) throws IOException {
        if (is == null) return "";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        int n;
        while ((n = is.read(buf)) > 0 && total < maxBytes) {
            int take = Math.min(n, maxBytes - total);
            out.write(buf, 0, take);
            total += take;
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
