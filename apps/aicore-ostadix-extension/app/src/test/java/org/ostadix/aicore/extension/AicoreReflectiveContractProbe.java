package org.ostadix.aicore.extension;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/** Read-only app_process probe against one installed, explicitly selected AICore APK. */
public final class AicoreReflectiveContractProbe {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Exact AICore version code required");
        long version = Long.parseLong(args[0]);
        AicoreRuntimeContract contract = AicoreRuntimeContract.forVersion(version);
        ClassLoader loader = AicoreReflectiveContractProbe.class.getClassLoader();
        String prefix = "com.google.android.apps.aicore.runtime.wrapper.";
        Class<?> runtime = Class.forName(
                "com.google.android.apps.aicore.runtime.impl.edgetpu.RuntimeEdgetpu", false, loader);
        Class<?> modelLoader = Class.forName(prefix + "RuntimeModelLoaderWrapper", false, loader);
        Class<?> model = Class.forName(prefix + "LargeLanguageModelWrapper", false, loader);
        Class<?> session = Class.forName(prefix + "StatefulSessionWrapper", false, loader);
        Class<?> controller = Class.forName(prefix + "StatefulSessionWrapper$Controller", false, loader);

        for (String initializer : contract.libraryInitializers(true)) {
            require(Class.forName(initializer, false, loader).isEnum(), "library initializer enum");
        }
        Constructor<?> loaderConstructor = contract.runtimeConstructor(loader, modelLoader);
        Constructor<?> modelConstructor = contract.modelConstructor(loader, model);
        session.getDeclaredConstructor(long.class);
        require(loaderConstructor.getParameterCount() == contract.runtimeArguments().length,
                "loader constructor arguments");
        require(modelConstructor.getParameterCount() == contract.modelArguments(1L).length,
                "model constructor arguments");
        Method tokens = contract.tokenInfo(loader, model);
        Method generate = contract.generateResponse(loader, session, controller);
        require(tokens.getParameterCount() == contract.tokenArguments(1L, new byte[0]).length,
                "token-info arguments");
        require(generate.getParameterCount()
                        == contract.generationArguments(1L, new byte[0], null).length,
                "generation arguments");
        nativeMethod(runtime.getDeclaredMethod("nativeCreate"), long.class, true);
        nativeMethod(modelLoader.getDeclaredMethod("nativeLoadModel", long.class, byte[].class),
                long.class, true);
        nativeMethod(modelLoader.getDeclaredMethod("nativeFree", long.class), void.class, false);
        nativeMethod(model.getDeclaredMethod("nativeCreateSession", long.class, byte[].class),
                long.class, false);
        nativeMethod(model.getDeclaredMethod("nativeUnload", long.class), void.class, false);
        nativeMethod(session.getDeclaredMethod("nativeUnload", long.class), void.class, false);
        nativeMethod(tokens, byte[].class, false);
        nativeMethod(generate, byte[].class, false);
        require(controller.getDeclaredMethod("process", float.class).getReturnType() == int.class,
                "cancellation controller ABI");

        try {
            AicoreRuntimeContract.forVersion(version + 1);
            throw new AssertionError("Unreviewed adjacent version accepted");
        } catch (IllegalStateException expected) { }
        System.out.println("PASS production AICore runtime contract for " + version);
        System.out.println("PASS constructors, native method parameters/returns/static flags, controller ABI");
        System.out.println("PASS unreviewed-version rejection");
        System.out.println("No class initialization, hooks, model load or native calls were requested");
    }

    private static void nativeMethod(Method method, Class<?> result, boolean isStatic) {
        require(Modifier.isNative(method.getModifiers()), "native modifier: " + method);
        require(Modifier.isStatic(method.getModifiers()) == isStatic, "static modifier: " + method);
        require(method.getReturnType() == result, "native return type: " + method);
    }

    private static void require(boolean condition, String description) {
        if (!condition) throw new AssertionError(description);
    }
}
