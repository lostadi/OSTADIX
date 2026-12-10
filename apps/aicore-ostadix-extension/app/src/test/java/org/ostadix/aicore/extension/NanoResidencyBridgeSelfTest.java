package org.ostadix.aicore.extension;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/** Pure wire/caller boundaries; live Android tests separately prove sender attribution. */
public final class NanoResidencyBridgeSelfTest {
    private static final String ID = "native-admission-test";
    private static Map<String, Object> acquire() {
        Map<String, Object> result = new HashMap<String, Object>();
        result.put("operation", "acquire"); result.put("request_id", ID);
        result.put("pid", 1234); result.put("start_ticks", "4567");
        return result;
    }
    private static Map<String, Object> release() {
        Map<String, Object> result = new HashMap<String, Object>();
        result.put("operation", "release"); result.put("lease", "0123456789abcdef0123456789abcdef");
        result.put("cleanup_complete", true);
        return result;
    }
    private static void rejected(String id, Map<String, Object> body) throws Exception {
        try {
            NanoResidencyBridge.validateRequest(id, body);
            throw new AssertionError("untrusted residency payload accepted");
        } catch (IOException expected) { }
    }
    public static void main(String[] args) throws Exception {
        AtomicInteger finishes = new AtomicInteger();
        AtomicInteger replies = new AtomicInteger();
        NanoResidencyBridge.Completion expired = new NanoResidencyBridge.Completion(finishes::incrementAndGet);
        expired.expire();
        expired.complete(replies::incrementAndGet);
        if (!expired.isComplete() || finishes.get() != 1 || replies.get() != 0)
            throw new AssertionError("expired receiver must finish once and suppress late replies");
        NanoResidencyBridge.Completion brokenReply = new NanoResidencyBridge.Completion(finishes::incrementAndGet);
        try {
            brokenReply.complete(() -> { throw new IllegalStateException("dead reply"); });
            throw new AssertionError("reply exception missing");
        } catch (IllegalStateException expected) { }
        brokenReply.complete(replies::incrementAndGet);
        if (finishes.get() != 2 || replies.get() != 0)
            throw new AssertionError("reply failure must still finish exactly once");
        NanoResidencyBridge.Completion race = new NanoResidencyBridge.Completion(finishes::incrementAndGet);
        CountDownLatch start = new CountDownLatch(1);
        Thread[] racers = new Thread[32];
        for (int i = 0; i < racers.length; i++) {
            final boolean timeout = i % 2 == 0;
            racers[i] = new Thread(() -> {
                try { start.await(); } catch (InterruptedException failure) { throw new AssertionError(failure); }
                if (timeout) race.expire();
                else race.complete(replies::incrementAndGet);
            });
            racers[i].start();
        }
        start.countDown();
        for (Thread racer : racers) racer.join();
        if (finishes.get() != 3 || replies.get() > 1)
            throw new AssertionError("concurrent deadline/reply must finish once");
        CountDownLatch inReply = new CountDownLatch(1);
        CountDownLatch leaveReply = new CountDownLatch(1);
        NanoResidencyBridge.Completion stalledReply = new NanoResidencyBridge.Completion(finishes::incrementAndGet);
        Thread stuck = new Thread(() -> stalledReply.complete(() -> {
            inReply.countDown();
            try { leaveReply.await(); } catch (InterruptedException failure) { throw new AssertionError(failure); }
        }));
        stuck.start();
        inReply.await();
        stalledReply.expire();
        if (finishes.get() != 4) throw new AssertionError("deadline must finish even while reply is blocked");
        leaveReply.countDown();
        stuck.join();
        if (finishes.get() != 4) throw new AssertionError("late reply must not finish twice");
        NanoResidencyBridge.validateRequest(ID, acquire());
        NanoResidencyBridge.validateRequest(ID, release());
        for (String missing : acquire().keySet()) {
            Map<String, Object> body = acquire(); body.remove(missing); rejected(ID, body);
        }
        for (String extra : new String[]{"url", "source", "caller_uid", "boot_id"}) {
            Map<String, Object> body = acquire(); body.put(extra, "not trusted"); rejected(ID, body);
        }
        Object[][] changes = {{"operation", "execute"}, {"request_id", "other"},
                {"pid", 0}, {"pid", 1}, {"pid", -1}, {"pid", true}, {"pid", "1234"},
                {"pid", 1234.0}, {"start_ticks", "0"}, {"start_ticks", "-1"},
                {"start_ticks", "18446744073709551616"}, {"start_ticks", "123\n"},
                {"start_ticks", 1234}};
        for (Object[] change : changes) {
            Map<String, Object> body = acquire(); body.put((String) change[0], change[1]); rejected(ID, body);
        }
        for (Object value : new Object[]{false, "true", 1, null}) {
            Map<String, Object> body = release(); body.put("cleanup_complete", value); rejected(ID, body);
        }
        for (Object value : new Object[]{"", "abcdef", new String(new char[32]).replace('\0', 'g'), 123}) {
            Map<String, Object> body = release(); body.put("lease", value); rejected(ID, body);
        }
        for (String id : new String[]{null, "", "newline\n", "not a valid id",
                new String(new char[81]).replace('\0', 'a')}) rejected(id, acquire());
        String bridge = "12345678-1234-1234-1234-123456789abc";
        if (!NanoResidencyBridge.replyMatches(bridge, ID, bridge, ID)
                || NanoResidencyBridge.replyMatches(bridge, ID, bridge, "other")
                || NanoResidencyBridge.replyMatches(bridge, ID, "00000000-1234-1234-1234-123456789abc", ID)
                || NanoResidencyBridge.replyMatches(bridge, ID, null, ID))
            throw new AssertionError("reply must bind both correlation identities");
        if (!ExtensionGate.aicoreCallerIdentityMatches(10173, ExtensionGate.AICORE_PACKAGE, 10173))
            throw new AssertionError("reviewed Android caller identity");
        for (int uid : new int[]{-1, 0, 2000, 10402, 10191})
            if (ExtensionGate.aicoreCallerIdentityMatches(uid, ExtensionGate.AICORE_PACKAGE, 10173))
                throw new AssertionError("foreign Android UID accepted");
        for (String name : new String[]{null, "", "com.termux", ExtensionGate.GSA_PACKAGE})
            if (ExtensionGate.aicoreCallerIdentityMatches(10173, name, 10173))
                throw new AssertionError("foreign Android package accepted");
        System.out.println("Nano residency relay: fixed payloads, caller identity and reply correlation passed");
    }
}
