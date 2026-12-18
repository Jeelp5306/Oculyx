package com.oculyx.siem;

import android.app.admin.DeviceAdminReceiver;
import android.content.Context;
import android.content.Intent;

/** Optional Managed Device Owner receiver for hardware-backed SecurityLog batches. */
public final class AdminReceiver extends DeviceAdminReceiver {
    @Override
    public void onSecurityLogsAvailable(Context context, Intent intent) {
        SiemStore store = new SiemStore(context);
        if (store.isEnrolled() && store.isRunningEnabled()) {
            Intent svc = new Intent(context, SiemService.class);
            svc.setAction(SiemService.ACTION_SYNC_NOW);
            context.startForegroundService(svc);
        }
    }
}
