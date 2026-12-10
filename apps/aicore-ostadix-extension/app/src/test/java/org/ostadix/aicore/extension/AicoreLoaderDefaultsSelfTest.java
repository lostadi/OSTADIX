package org.ostadix.aicore.extension;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Map;
import java.util.function.Supplier;

/** Pure wire regression test, plus optional read-only ART validation against AICore 563233. */
public final class AicoreLoaderDefaultsSelfTest {
    // files["x"] = 123, modelName = "m", modelKind = 1; no lazy-load field.
    private static final byte[] BASE = {0x12, 5, 0x0a, 1, 'x', 0x10, 123, 0x1a, 1, 'm', 0x20, 1};

    public static void main(String[] args) {
        try {
            run();
            if (args.length == 1 && "563233".equals(args[0])) installed();
            else if (args.length != 0) throw new IllegalArgumentException("Expected exact version 563233");
        } catch (Throwable failure) {
            failure.printStackTrace();
            System.exit(1);
        }
    }

    private static void run() {
        for (long legacy : new long[]{494417L, 494585L}) {
            require(Arrays.equals(BASE, AicoreRuntimeContract.forVersion(legacy)
                    .modelLoadConfiguration(BASE.clone())), "legacy loader wire changed");
        }
        byte[] original = BASE.clone();
        byte[] current = AicoreRuntimeContract.forVersion(563233L).modelLoadConfiguration(original);
        require(current.length == BASE.length + 2, "current option size");
        require(Arrays.equals(BASE, original), "caller input mutated");
        require(Arrays.equals(BASE, Arrays.copyOf(current, BASE.length)), "base loader fields changed");
        require(current[BASE.length] == 0x38 && current[BASE.length + 1] == 1,
                "lazy loading must be wire field 7, true");
        System.out.println("PASS legacy wire unchanged and current lazy-load option without input mutation");
    }

    private static void installed() throws Exception {
        ClassLoader loader = AicoreLoaderDefaultsSelfTest.class.getClassLoader();
        Class<?> wrapper = Class.forName(
                "com.google.android.apps.aicore.runtime.wrapper.RuntimeModelLoaderWrapper", false, loader);
        Constructor<?> constructor = wrapper.getDeclaredConstructor(Supplier.class);
        Object stock = constructor.newInstance((Object) null);
        Method stockLazy = wrapper.getDeclaredMethod("a");
        stockLazy.setAccessible(true);
        require(Boolean.TRUE.equals(stockLazy.invoke(stock)), "stock Supplier-only lazy-load default");

        Class<?> protoBase = Class.forName("nbf", false, loader);
        Class<?> registry = Class.forName("nas", false, loader);
        Class<?> modelConfig = Class.forName("hnq", false, loader);
        Object defaults = modelConfig.getField("a").get(null);
        Method parse = protoBase.getMethod("y", protoBase, byte[].class, registry);
        Object registryValue = registry.getMethod("a").invoke(null);
        Object withoutOption = parse.invoke(null, defaults, BASE, registryValue);
        require(Boolean.FALSE.equals(modelConfig.getField("g").get(withoutOption)),
                "omitted lazy-load field must remain false");
        byte[] current = AicoreRuntimeContract.forVersion(563233L).modelLoadConfiguration(BASE);
        Object parsed = parse.invoke(null, defaults, current, registryValue);
        require(Boolean.TRUE.equals(modelConfig.getField("g").get(parsed)), "stock parsed lazy-load value");
        require(((Integer) modelConfig.getField("b").get(parsed) & 32) != 0,
                "stock lazy-load presence bit");
        require("m".equals(modelConfig.getField("e").get(parsed)), "model name preserved");
        require(Integer.valueOf(1).equals(modelConfig.getField("f").get(parsed)), "model kind preserved");
        require(Integer.valueOf(123).equals(((Map<?, ?>) modelConfig.getField("d").get(parsed)).get("x")),
                "file descriptor mapping preserved");
        require(Arrays.equals(current, (byte[]) modelConfig.getMethod("h").invoke(parsed)),
                "stock canonical protobuf roundtrip");
        System.out.println("PASS actual Supplier-only default and stock loader protobuf field 7 roundtrip");
        System.out.println("No JNI initialization, native model allocation, or assistant request dispatched");
    }

    private static void require(boolean condition, String description) {
        if (!condition) throw new AssertionError(description);
    }
}
