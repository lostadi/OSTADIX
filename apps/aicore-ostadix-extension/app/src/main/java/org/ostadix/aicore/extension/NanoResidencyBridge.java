package org.ostadix.aicore.extension;

import android.app.BroadcastOptions;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Bundle;
import android.os.ResultReceiver;
import android.os.SystemClock;
import android.util.Log;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONObject;
import org.ostadix.terminal.HostMcpClient;

/** AICore has no network permission. Only pinned Google relays fixed residency operations. */
final class NanoResidencyBridge {
    static final String ACTION = "org.ostadix.gemini.NANO_RESIDENCY";
    private static final long REPLY_TIMEOUT_MS = 10000L;
    private static final long RECEIVER_TIMEOUT_MS = 8000L;
    private static final ScheduledThreadPoolExecutor DEADLINES = deadlines();
    private static final ThreadPoolExecutor WORKER = new ThreadPoolExecutor(1, 1,
            30, TimeUnit.SECONDS, new ArrayBlockingQueue<Runnable>(1), runnable -> {
                Thread thread = new Thread(runnable, "OstadixNanoResidency");
                thread.setDaemon(true);
                return thread;
            }, new ThreadPoolExecutor.AbortPolicy());
    // Disconnect may itself block in a transport implementation. Keep it off the
    // deadline thread so every PendingResult still finishes before Android's ANR.
    private static final ThreadPoolExecutor CANCELLATIONS = new ThreadPoolExecutor(1, 1,
            30, TimeUnit.SECONDS, new ArrayBlockingQueue<Runnable>(1), runnable -> {
                Thread thread = new Thread(runnable, "OstadixNanoResidencyCancel");
                thread.setDaemon(true);
                return thread;
            }, new ThreadPoolExecutor.DiscardPolicy());

    static void register(Context context) {
        context.registerReceiver(new BroadcastReceiver() {
            @Override public void onReceive(Context ignored, Intent intent) {
                // These identities exist only during the Android receiver callback.
                final int uid = getSentFromUid();
                final String caller = getSentFromPackage();
                try {
                    int expectedUid = context.getPackageManager().getApplicationInfo(
                            ExtensionGate.AICORE_PACKAGE, 0).uid;
                    if (!ExtensionGate.aicoreCallerIdentityMatches(uid, caller, expectedUid)) {
                        Log.w("OstadixNanoResidency", "event=caller_rejected uid=" + uid);
                        return;
                    }
                    if (intent == null || !ACTION.equals(intent.getAction())
                            || !ExtensionGate.isExplicitlyEnabled(context)) return;
                    Bundle extras = intent.getExtras();
                    if (extras == null || !extras.keySet().equals(new HashSet<String>(Arrays.asList(
                            "bridge_id", "request_id", "body", "reply")))) return;
                    final String bridgeId = intent.getStringExtra("bridge_id");
                    final String requestId = intent.getStringExtra("request_id");
                    final String body = intent.getStringExtra("body");
                    final ResultReceiver reply = intent.getParcelableExtra("reply", ResultReceiver.class);
                    if (!validBridgeId(bridgeId) || !validRequestId(requestId) || reply == null
                            || body == null || body.getBytes(StandardCharsets.UTF_8).length > 1024) return;
                    final JSONObject request = new JSONObject(body);
                    validateRequest(requestId, fields(request));
                    final PendingResult pending = goAsync();
                    final Completion completion = new Completion(pending::finish);
                    final AtomicReference<HostMcpClient> active = new AtomicReference<HostMcpClient>();
                    final ScheduledFuture<?> expiry;
                    try {
                        // Foreground delivery wakes a cached receiver but allows only 10s.
                        // Queueing and identity checks count toward our shorter deadline.
                        expiry = DEADLINES.schedule(() -> {
                            completion.expire();
                            HostMcpClient host = active.get();
                            if (host != null) CANCELLATIONS.execute(host::close);
                        },
                                RECEIVER_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                    } catch (RuntimeException unavailable) {
                        completion.complete(null);
                        return;
                    }
                    try {
                        WORKER.execute(() -> {
                            try {
                                if (completion.isComplete()) return;
                                if (!ExtensionGate.acceptsAicoreCaller(context, uid, caller)
                                        || !ExtensionGate.isExplicitlyEnabled(context)) {
                                    completion.complete(() -> send(reply, bridgeId, requestId, null));
                                    return;
                                }
                                if (completion.isComplete()) return;
                                try (HostMcpClient host = new HostMcpClient()) {
                                    active.set(host);
                                    if (completion.isComplete()) return;
                                    JSONObject response = host.residency(context, request, requestId);
                                    completion.complete(() -> send(reply, bridgeId, requestId,
                                            response.toString()));
                                }
                            } catch (Throwable failure) {
                                ExtensionGate.rethrowIfVmFatal(failure);
                                completion.complete(() -> send(reply, bridgeId, requestId, null));
                            } finally {
                                active.set(null);
                                expiry.cancel(false);
                                completion.complete(null);
                            }
                        });
                    } catch (RejectedExecutionException busy) {
                        // A full queue must not invoke a potentially blocking Binder reply
                        // on the receiver thread. The caller's deadline fails closed.
                        completion.complete(null);
                        expiry.cancel(false);
                    }
                } catch (Throwable failure) {
                    ExtensionGate.rethrowIfVmFatal(failure);
                    // Malformed/untrusted envelopes receive no capability or private details.
                }
            }
        }, new IntentFilter(ACTION), null, null, Context.RECEIVER_EXPORTED);
        Log.i("OstadixNanoResidency", "event=receiver_registered");
    }

    private static ScheduledThreadPoolExecutor deadlines() {
        ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1, runnable -> {
            Thread thread = new Thread(runnable, "OstadixNanoResidencyDeadline");
            thread.setDaemon(true);
            return thread;
        });
        executor.setRemoveOnCancelPolicy(true);
        return executor;
    }

    /** The timeout and worker race for one reply and one PendingResult.finish(). */
    static final class Completion {
        private final AtomicBoolean completed = new AtomicBoolean();
        private final AtomicBoolean finished = new AtomicBoolean();
        private final Runnable finish;
        Completion(Runnable finish) { this.finish = finish; }
        boolean isComplete() { return completed.get(); }
        void expire() {
            completed.set(true);
            finishOnce();
        }
        private void finishOnce() { if (finished.compareAndSet(false, true)) finish.run(); }
        void complete(Runnable reply) {
            if (!completed.compareAndSet(false, true)) return;
            try { if (reply != null) reply.run(); }
            finally { finishOnce(); }
        }
    }

    private static void send(ResultReceiver reply, String bridgeId, String requestId, String json) {
        Bundle result = new Bundle();
        result.putString("bridge_id", bridgeId);
        result.putString("request_id", requestId);
        if (json != null && json.getBytes(StandardCharsets.UTF_8).length <= 2048)
            result.putString("result_json", json);
        else result.putString("error", "Nano residency transport unavailable; no allocation authorized");
        reply.send(json == null ? 1 : 0, result);
    }

    static JSONObject exchange(Context context, JSONObject request, String requestId) throws Exception {
        if (!ExtensionGate.AICORE_PACKAGE.equals(context.getPackageName()))
            throw new IOException("Original AICore application context required");
        validateRequest(requestId, fields(request));
        if (!ExtensionGate.gsaMatches(context))
            throw new IOException("Reviewed Google transport unavailable; not dispatched");
        final String bridgeId = UUID.randomUUID().toString();
        final CountDownLatch ready = new CountDownLatch(1);
        final AtomicReference<Bundle> answer = new AtomicReference<Bundle>();
        final AtomicBoolean done = new AtomicBoolean();
        final long deadline = SystemClock.elapsedRealtime() + REPLY_TIMEOUT_MS;
        ResultReceiver reply = new ResultReceiver(null) {
            @Override protected void onReceiveResult(int code, Bundle data) {
                try {
                    if (data != null && replyMatches(bridgeId, requestId,
                            data.getString("bridge_id"), data.getString("request_id"))
                            && SystemClock.elapsedRealtime() < deadline && done.compareAndSet(false, true)) {
                        answer.set(data);
                        ready.countDown();
                    }
                } catch (RuntimeException malformed) { /* Ignore malformed Binder reply. */ }
            }
        };
        Intent intent = new Intent(ACTION).setPackage(ExtensionGate.GSA_PACKAGE)
                .addFlags(Intent.FLAG_RECEIVER_FOREGROUND)
                .putExtra("bridge_id", bridgeId).putExtra("request_id", requestId)
                .putExtra("body", request.toString()).putExtra("reply", reply);
        try {
            context.sendBroadcast(intent, null, BroadcastOptions.makeBasic()
                    .setShareIdentityEnabled(true)
                    .setDeferralPolicy(BroadcastOptions.DEFERRAL_POLICY_NONE).toBundle());
            long remaining = deadline - SystemClock.elapsedRealtime();
            if (remaining <= 0 || !ready.await(remaining, TimeUnit.MILLISECONDS)
                    || SystemClock.elapsedRealtime() >= deadline)
                throw new IOException("Nano residency reply timeout; reservation state unknown");
            Bundle response = answer.get();
            String json = response == null ? null : response.getString("result_json");
            if (json == null || json.getBytes(StandardCharsets.UTF_8).length > 2048)
                throw new IOException("Nano residency transport rejected; not dispatched");
            return new JSONObject(json);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Nano residency interrupted; reservation state unknown", interrupted);
        } finally {
            // Timeout/disconnect never sends a release or replays native work.
            done.set(true);
        }
    }

    private static Map<String, Object> fields(JSONObject object) throws Exception {
        Map<String, Object> values = new HashMap<String, Object>();
        Iterator<String> keys = object.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            values.put(key, object.get(key));
        }
        return values;
    }

    static boolean validRequestId(String value) {
        return value != null && value.matches("[A-Za-z0-9._:-]{1,80}");
    }

    static boolean validBridgeId(String value) {
        return value != null && value.matches("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    }

    static boolean replyMatches(String bridgeId, String requestId, String actualBridgeId, String actualRequestId) {
        return validBridgeId(bridgeId) && validRequestId(requestId)
                && bridgeId.equals(actualBridgeId) && requestId.equals(actualRequestId);
    }

    static void validateRequest(String requestId, Map<String, Object> request) throws IOException {
        if (!validRequestId(requestId) || request == null) throw new IOException("Invalid residency request");
        if ("acquire".equals(request.get("operation"))) {
            if (!request.keySet().equals(new HashSet<String>(Arrays.asList(
                    "operation", "request_id", "pid", "start_ticks")))
                    || !requestId.equals(request.get("request_id"))
                    || !(request.get("pid") instanceof Integer) || ((Integer) request.get("pid")) < 2
                    || !(request.get("start_ticks") instanceof String))
                throw new IOException("Invalid residency acquire");
            String ticks = (String) request.get("start_ticks");
            if (!ticks.matches("[1-9][0-9]{0,19}")) throw new IOException("Invalid process start identity");
            try { Long.parseUnsignedLong(ticks); }
            catch (NumberFormatException invalid) { throw new IOException("Invalid process start identity"); }
        } else if ("release".equals(request.get("operation"))) {
            if (!request.keySet().equals(new HashSet<String>(Arrays.asList(
                    "operation", "lease", "cleanup_complete")))
                    || !Boolean.TRUE.equals(request.get("cleanup_complete"))
                    || !(request.get("lease") instanceof String)
                    || !((String) request.get("lease")).matches("[0-9a-f]{32}"))
                throw new IOException("Invalid residency release");
        } else throw new IOException("Unsupported residency operation");
    }
}
