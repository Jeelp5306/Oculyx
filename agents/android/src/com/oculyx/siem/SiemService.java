package com.oculyx.siem;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import java.security.KeyPair;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;

/** Persistent background mTLS forwarder service for Android. */
public final class SiemService extends Service {

    public static final String ACTION_START = "com.oculyx.siem.START";
    public static final String ACTION_STOP = "com.oculyx.siem.STOP";
    public static final String ACTION_SYNC_NOW = "com.oculyx.siem.SYNC_NOW";
    public static final String ACTION_SEND_TEST = "com.oculyx.siem.SEND_TEST";
    private static final String CHANNEL_ID = "oculyx_siem_agent";
    private static final int NOTIF_ID = 4101;
    private static final long SEVEN_DAYS_MS = 7L * 24L * 3600L * 1000L;

    private ScheduledExecutorService scheduler;
    private SiemStore store;
    private long lastHeartbeatMs = 0L;

    @Override
    public void onCreate() {
        super.onCreate();
        store = new SiemStore(this);
        ensureNotificationChannel();
        Notification notif = buildNotification("Monitoring Android security logs");
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIF_ID, notif);
        }
        scheduler = Executors.newSingleThreadScheduledExecutor();
        scheduler.scheduleWithFixedDelay(this::runCycleSafe, 0, 5, TimeUnit.SECONDS);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            store.setRunningEnabled(false);
            store.setStatusText("Stopped");
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_SEND_TEST.equals(action) && scheduler != null) {
            scheduler.execute(this::sendTestEventSafe);
        } else if (ACTION_SYNC_NOW.equals(action) && scheduler != null) {
            scheduler.execute(this::runCycleSafe);
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void runCycleSafe() {
        try {
            if (!store.isEnrolled()) {
                store.setStatusText("Waiting for enrolment token");
                return;
            }
            String url = store.getServerUrl();
            String caPem = store.readCaPem();
            String certPem = store.readClientCertPem();
            String keyPem = store.readClientKeyPem();

            if (SiemCrypto.needsRenewal(certPem, SEVEN_DAYS_MS)) {
                KeyPair kp = SiemCrypto.generateEcKeyPair();
                String csr = SiemCrypto.buildCsrPem(kp.getPrivate(), kp.getPublic());
                SiemHttpClient.EnrollResult res = SiemHttpClient.renew(url, caPem, certPem, keyPem, csr);
                keyPem = SiemCrypto.encodePrivateKeyPem(kp.getPrivate());
                certPem = res.certificatePem;
                store.saveCredentials(res.deviceId, certPem, keyPem, res.caCertificatePem);
            }

            long now = System.currentTimeMillis();
            if (now - lastHeartbeatMs >= 60_000L) {
                SiemHttpClient.sendHeartbeat(url, caPem, certPem, keyPem, "1.0.0-android");
                lastHeartbeatMs = now;
            }

            AndroidLogCollector.Batch batch = AndroidLogCollector.collect(this, store);
            store.setSourceSummary(batch.modeSummary);
            if (batch.events.length() > 0) {
                int accepted = SiemHttpClient.sendBatch(url, caPem, certPem, keyPem, batch.events);
                store.addShippedCount(accepted);
            }
            if (batch.newLastSecId > store.getLastSecurityEventId()) {
                store.setLastSecurityEventId(batch.newLastSecId);
            }
            if (batch.newLastLogcatEpoch > store.getLastLogcatEpoch()) {
                store.setLastLogcatEpoch(batch.newLastLogcatEpoch);
            }
            if (batch.newAdbState != -1) {
                store.setLastAdbState(batch.newAdbState);
            }
            String st = "Online (" + store.getDeviceId() + ")";
            store.setStatusText(st);
            updateNotification(st + " • shipped " + store.getShippedCount());
        } catch (Exception e) {
            store.setStatusText("Error: " + e.getMessage());
        }
    }

    private void sendTestEventSafe() {
        try {
            if (!store.isEnrolled()) return;
            JSONArray arr = new JSONArray().put(AndroidLogCollector.buildStartupOrTestEvent(
                    store, "TAG_APP_PROCESS_START", "Oculyx Android SIEM test event from " + store.getHostname()));
            int accepted = SiemHttpClient.sendBatch(
                    store.getServerUrl(),
                    store.readCaPem(),
                    store.readClientCertPem(),
                    store.readClientKeyPem(),
                    arr);
            store.addShippedCount(accepted);
            store.setStatusText("Test sent (" + store.getDeviceId() + ")");
        } catch (Exception e) {
            store.setStatusText("Test failed: " + e.getMessage());
        }
    }

    private void ensureNotificationChannel() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Oculyx SIEM Agent", NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("Oculyx SIEM Forwarder")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }

    private void updateNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIF_ID, buildNotification(text));
        }
    }
}
