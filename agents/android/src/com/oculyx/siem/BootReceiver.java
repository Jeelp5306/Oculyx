package com.oculyx.siem;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Restarts the foreground forwarder automatically after device reboot or app update once enrolled. */
public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        SiemStore store = new SiemStore(context);
        if (store.isEnrolled() && store.isRunningEnabled()) {
            Intent svc = new Intent(context, SiemService.class);
            svc.setAction(SiemService.ACTION_START);
            context.startForegroundService(svc);
        }
    }
}
