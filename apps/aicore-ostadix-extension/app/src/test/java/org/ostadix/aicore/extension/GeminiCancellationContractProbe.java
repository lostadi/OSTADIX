package org.ostadix.aicore.extension;
import java.lang.reflect.*;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Isolated ART test for Google 301844507; exercises no hooks or assistant requests. */
public final class GeminiCancellationContractProbe {
    static ClassLoader loader;
    static Object contract;
    static Class<?> type(String name) throws Exception {
        return GeminiLocalResponse.type(loader, name);
    }
    static Object value(String name) throws Exception {
        Field f = contract.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(contract);
    }
    static Object invoke(String name, Object owner, Object... args) throws Throwable {
        return GeminiLocalResponse.call((Method) value(name), owner, args);
    }
    static void require(boolean b, String s) {
        if (!b)
            throw new AssertionError(s);
    }
    public static void main(String[] args) {
        try {
            if (args.length != 1 || !"301844507".equals(args[0]))
                throw new IllegalArgumentException("Expected the exact Google APK version 301844507");
            run();
        } catch (Throwable t) {
            t.printStackTrace();
            System.exit(1);
        }
    }
    static void run() throws Throwable {
        loader = GeminiCancellationContractProbe.class.getClassLoader();
        GeminiHostSymbols.configure(301844507L);
        Class<?> c =
            Class.forName("org.ostadix.aicore.extension.GeminiNanoActionHooks$FlowContract", false, loader);
        Constructor<?> ctor = c.getDeclaredConstructor(ClassLoader.class);
        ctor.setAccessible(true);
        contract = ctor.newInstance(loader);
        Class<?> function = type("kotlin.jvm.functions.Function1");
        Constructor<?> nodeCtor = type("hdwb").getDeclaredConstructor(function);
        nodeCtor.setAccessible(true);
        Constructor<?> referenceCtor = type("hdwf").getDeclaredConstructor(Object.class);
        referenceCtor.setAccessible(true);
        Class<?> jobType = Class.forName("hzpf", false, loader);
        Constructor<?> jobCtor = jobType.getConstructor(boolean.class);
        Method cancel = type("hdwc").getMethod("o", CancellationException.class);
        for (int mode = 0; mode < 3; mode++) {
            Object job = jobCtor.newInstance(true);
            AtomicInteger calls = new AtomicInteger();
            AtomicReference<Object> failure = new AtomicReference<>();
            Object callback = Proxy.newProxyInstance(loader, new Class<?>[] {function}, (p, m, a) -> {
                if (m.getName().equals("a") || m.getName().equals("invoke")) {
                    calls.incrementAndGet();
                    failure.set(a[0]);
                    return value("unit");
                }
                if (m.getName().equals("toString"))
                    return "synthetic cancellation observer";
                if (m.getName().equals("hashCode"))
                    return System.identityHashCode(p);
                if (m.getName().equals("equals"))
                    return p == a[0];
                throw new UnsupportedOperationException(m.toString());
            });
            CancellationException reason = new CancellationException("synthetic compatibility cancellation");
            if (mode == 1)
                GeminiLocalResponse.call(cancel, job, reason);
            Object ref = referenceCtor.newInstance(nodeCtor.newInstance(callback));
            Object registration = invoke("jobListen", job, true, true, ref);
            if (mode == 2)
                invoke("dispose", registration);
            GeminiLocalResponse.call(cancel, job, reason);
            GeminiLocalResponse.call(cancel, job, reason);
            require(calls.get() == (mode == 2 ? 0 : 1), "cancel callback count mode " + mode);
            if (mode != 2)
                require(failure.get() == reason, "cancel reason identity mode " + mode);
            invoke("dispose", registration);
        }
        System.out.println(
            "PASS production coroutine methods with real stock Job: active cancellation, already-cancelled "
            + "immediate notification, disposed listener, repeated cancellation exactly once");
        RuntimeException marker = new RuntimeException("synthetic marker");
        Object encoded = invoke("fail", null, marker);
        try {
            invoke("checkFailure", null, encoded);
            throw new AssertionError("failure not rethrown");
        } catch (RuntimeException t) {
            require(t == marker, "failure identity");
        }
        invoke("checkFailure", null, value("unit"));
        System.out.println("PASS stock Kotlin failure encoding/rethrow identity and Unit success");
        Method empty = GeminiNanoActionHooks.class.getDeclaredMethod("emptySideStream", ClassLoader.class);
        empty.setAccessible(true);
        Object stream = GeminiLocalResponse.call(empty, null, loader);
        AtomicInteger emits = new AtomicInteger(), resumes = new AtomicInteger();
        Object collector = Proxy.newProxyInstance(loader, new Class<?>[] {type("heac")}, (p, m, a) -> {
            emits.incrementAndGet();
            return value("unit");
        });
        Object completion = Proxy.newProxyInstance(loader, new Class<?>[] {type("hdkj")}, (p, m, a) -> {
            if (m.getName().equals("getContext"))
                return Class.forName("hzdb", false, loader).getField("a").get(null);
            if (m.getName().equals("resumeWith")) {
                resumes.incrementAndGet();
                return null;
            }
            throw new UnsupportedOperationException(m.toString());
        });
        Method collect = type("heab").getMethod("ju", type("heac"), type("hdkj"));
        Object result = GeminiLocalResponse.call(collect, stream, collector, completion);
        require(result == value("unit") && emits.get() == 0 && resumes.get() == 0,
            "empty closed channel completes synchronously without values");
        System.out.println("PASS production closed side stream completes without emission or suspension");
        System.out.println("No hook, assistant request, model inference, or Ostadix execution dispatched");
    }
}
