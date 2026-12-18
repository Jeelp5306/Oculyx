package com.oculyx.siem;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.security.KeyPair;
import java.util.concurrent.Executors;
import org.json.JSONArray;

/** Minimal single-screen Oculyx UI: paste token (and server URL if needed), enrol, and auto-run. */
public final class MainActivity extends Activity {

    private SiemStore store;
    private EditText serverInput;
    private EditText tokenInput;
    private TextView statusView;
    private TextView detailsView;
    private Button startBtn;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable refreshTask = new Runnable() {
        @Override
        public void run() {
            refreshStatus();
            handler.postDelayed(this, 2000L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SiemStore(this);
        buildUi();
        requestNotificationPermissionIfNeeded();
        handleIntentExtras(getIntent());
        if (store.isEnrolled() && store.isRunningEnabled()) {
            startAgentService(SiemService.ACTION_START);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIntentExtras(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.post(refreshTask);
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(refreshTask);
        super.onPause();
    }

    private void handleIntentExtras(Intent intent) {
        if (intent == null) return;
        String srv = intent.getStringExtra("server");
        if (srv != null && !srv.trim().isEmpty()) {
            serverInput.setText(srv.trim());
            store.setServerUrl(srv.trim());
        }
        String tok = intent.getStringExtra("token");
        if (tok != null && !tok.trim().isEmpty()) {
            tokenInput.setText(tok.trim());
            enrollAndStart();
        }
    }

    private void buildUi() {
        int bg = Color.parseColor("#0E0D0B");
        int panel = Color.parseColor("#171512");
        int border = Color.parseColor("#2E2A24");
        int text = Color.parseColor("#F2EDE3");
        int muted = Color.parseColor("#A39C8F");
        int accent = Color.parseColor("#C9A24B");
        int onAccent = Color.parseColor("#14110C");

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(bg);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(28), dp(20), dp(24));

        TextView title = new TextView(this);
        title.setText("Oculyx SIEM");
        title.setTextColor(text);
        title.setTextSize(22f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("Android Forwarder • mTLS Pinned CA");
        sub.setTextColor(muted);
        sub.setTextSize(13f);
        sub.setPadding(0, dp(4), 0, dp(16));
        root.addView(sub);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundColor(panel);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));

        card.addView(label("SIEM Agent Server URL (HTTPS :8443)", muted));
        serverInput = inputBox(store.getServerUrl(), "https://192.168.1.25:8443", text, muted, bg, border);
        card.addView(serverInput);

        card.addView(label("One-Time Enrolment Token", muted));
        tokenInput = inputBox("", "Paste token from Devices -> Add device", text, muted, bg, border);
        tokenInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        card.addView(tokenInput);

        startBtn = new Button(this);
        startBtn.setText("Enroll & Start Agent");
        startBtn.setBackgroundColor(accent);
        startBtn.setTextColor(onAccent);
        startBtn.setTypeface(Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        btnLp.topMargin = dp(16);
        card.addView(startBtn, btnLp);
        startBtn.setOnClickListener(v -> enrollAndStart());

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.FILL_HORIZONTAL);
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rowLp.topMargin = dp(10);

        Button testBtn = new Button(this);
        testBtn.setText("Send Test Event");
        testBtn.setBackgroundColor(border);
        testBtn.setTextColor(text);
        testBtn.setOnClickListener(v -> startAgentService(SiemService.ACTION_SEND_TEST));
        LinearLayout.LayoutParams half = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        half.rightMargin = dp(6);
        row.addView(testBtn, half);

        Button stopBtn = new Button(this);
        stopBtn.setText("Stop");
        stopBtn.setBackgroundColor(border);
        stopBtn.setTextColor(text);
        stopBtn.setOnClickListener(v -> startAgentService(SiemService.ACTION_STOP));
        LinearLayout.LayoutParams half2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        half2.leftMargin = dp(6);
        row.addView(stopBtn, half2);

        card.addView(row, rowLp);
        root.addView(card);

        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setBackgroundColor(panel);
        statusCard.setPadding(dp(16), dp(16), dp(16), dp(16));
        LinearLayout.LayoutParams scLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        scLp.topMargin = dp(14);

        statusView = new TextView(this);
        statusView.setTextColor(accent);
        statusView.setTextSize(15f);
        statusView.setTypeface(Typeface.DEFAULT_BOLD);
        statusCard.addView(statusView);

        detailsView = new TextView(this);
        detailsView.setTextColor(muted);
        detailsView.setTextSize(12.5f);
        detailsView.setTypeface(Typeface.MONOSPACE);
        detailsView.setPadding(0, dp(8), 0, 0);
        statusCard.addView(detailsView);

        root.addView(statusCard, scLp);
        scroll.addView(root);
        setContentView(scroll);
    }

    private void enrollAndStart() {
        final String url = serverInput.getText().toString().trim();
        final String token = tokenInput.getText().toString().trim();
        startBtn.setEnabled(false);
        store.setStatusText("Connecting...");
        refreshStatus();

        Executors.newSingleThreadExecutor().execute(() -> {
            try {
                String cleanUrl = SiemHttpClient.normalizeServerUrl(url);
                store.setServerUrl(cleanUrl);
                String caPem = store.readCaPem();
                if (caPem.trim().isEmpty()) {
                    throw new IllegalStateException("Missing bundled ca.crt");
                }
                if (!store.isEnrolled()) {
                    if (token.isEmpty()) {
                        throw new IllegalArgumentException("Enter the one-time enrolment token");
                    }
                    KeyPair kp = SiemCrypto.generateEcKeyPair();
                    String csr = SiemCrypto.buildCsrPem(kp.getPrivate(), kp.getPublic());
                    SiemHttpClient.EnrollResult res = SiemHttpClient.enroll(
                            cleanUrl, caPem, token, csr, store.getHostname());
                    store.saveCredentials(
                            res.deviceId,
                            res.certificatePem,
                            SiemCrypto.encodePrivateKeyPem(kp.getPrivate()),
                            res.caCertificatePem);
                    // Ship an immediate process-start event on first enrolment.
                    JSONArray first = new JSONArray().put(AndroidLogCollector.buildStartupOrTestEvent(
                            store, "TAG_APP_PROCESS_START", "Oculyx Android forwarder enrolled on " + store.getHostname()));
                    int acc = SiemHttpClient.sendBatch(
                            cleanUrl, caPem, res.certificatePem, store.readClientKeyPem(), first);
                    store.addShippedCount(acc);
                }
                store.setRunningEnabled(true);
                store.setStatusText("Online (" + store.getDeviceId() + ")");
                handler.post(() -> {
                    tokenInput.setText("");
                    startAgentService(SiemService.ACTION_START);
                    startBtn.setEnabled(true);
                    refreshStatus();
                });
            } catch (final Exception e) {
                store.setStatusText("Failed: " + e.getMessage());
                handler.post(() -> {
                    startBtn.setEnabled(true);
                    refreshStatus();
                });
            }
        });
    }

    private void startAgentService(String action) {
        Intent svc = new Intent(this, SiemService.class);
        svc.setAction(action);
        startForegroundService(svc);
    }

    private void refreshStatus() {
        String caLoaded = store.readCaPem().isEmpty() ? "missing" : "pinned";
        statusView.setText(store.getStatusText());
        detailsView.setText(
                "Device ID : " + (store.getDeviceId().isEmpty() ? "(not enrolled)" : store.getDeviceId()) + "\n"
                        + "Hostname  : " + store.getHostname() + "\n"
                        + "CA Cert   : " + caLoaded + "\n"
                        + "Collector : " + store.getSourceSummary() + "\n"
                        + "Shipped   : " + store.getShippedCount() + " events");
        startBtn.setText(store.isEnrolled() ? "Start / Sync Agent" : "Enroll & Start Agent");
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 101);
        }
    }

    private TextView label(String text, int color) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(color);
        tv.setTextSize(12f);
        tv.setPadding(0, dp(10), 0, dp(4));
        return tv;
    }

    private EditText inputBox(String initial, String hint, int fg, int hintColor, int bg, int border) {
        EditText et = new EditText(this);
        et.setText(initial);
        et.setHint(hint);
        et.setTextColor(fg);
        et.setHintTextColor(hintColor);
        et.setBackgroundColor(bg);
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        et.setSingleLine(true);
        return et;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
