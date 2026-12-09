package org.ostadix.aicore.extension;

import android.app.BroadcastOptions;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Looper;
import android.os.Process;
import android.os.ResultReceiver;
import java.lang.reflect.Method;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.json.JSONObject;

/** Device-only valid-envelope rejection probe; never requests native model execution. */
public final class NanoResidencyRejectedCallerProbe {
    public static void main(String[] args) throws Exception {
        if (args.length != 2 || (Process.myUid() != 0 && Process.myUid() != 2000))
            throw new IllegalArgumentException("Run only as root/shell with observed AICore PID/start ticks");
        int pid = Integer.parseInt(args[0]);
        String ticks = args[1];
        if (pid < 2 || !ticks.matches("[1-9][0-9]{0,19}"))
            throw new IllegalArgumentException("Invalid observed process identity");
        if (Looper.myLooper() == null) Looper.prepareMainLooper();
        Class<?> activityThread = Class.forName("android.app.ActivityThread");
        Method systemMain = activityThread.getDeclaredMethod("systemMain");
        systemMain.setAccessible(true);
        Object thread = systemMain.invoke(null);
        Method getSystemContext = activityThread.getDeclaredMethod("getSystemContext");
        getSystemContext.setAccessible(true);
        Context context = (Context) getSystemContext.invoke(thread);
        String id = "relay-negative-uid-" + Process.myUid();
        CountDownLatch received = new CountDownLatch(1);
        ResultReceiver reply = new ResultReceiver(null) {
            @Override protected void onReceiveResult(int code, Bundle data) { received.countDown(); }
        };
        JSONObject request = new JSONObject().put("operation", "acquire").put("request_id", id)
                .put("pid", pid).put("start_ticks", ticks);
        context.sendBroadcast(new Intent(NanoResidencyBridge.ACTION)
                .setPackage(ExtensionGate.GSA_PACKAGE)
                .putExtra("bridge_id", UUID.randomUUID().toString()).putExtra("request_id", id)
                .putExtra("body", request.toString()).putExtra("reply", reply), null,
                BroadcastOptions.makeBasic().setShareIdentityEnabled(true).toBundle());
        if (received.await(2, TimeUnit.SECONDS))
            throw new AssertionError("Untrusted caller unexpectedly received a relay response");
        System.out.println("Valid residency envelope rejected for Android UID " + Process.myUid());
        System.exit(0);
    }
}
