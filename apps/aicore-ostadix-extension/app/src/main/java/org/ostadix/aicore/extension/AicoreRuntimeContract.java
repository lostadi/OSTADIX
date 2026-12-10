package org.ostadix.aicore.extension;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.function.Supplier;

/** Exact reviewed Java/JNI shapes; package identity admission remains in ExtensionGate. */
final class AicoreRuntimeContract {
    private final boolean bitmapArguments;

    private AicoreRuntimeContract(boolean bitmapArguments) {
        this.bitmapArguments = bitmapArguments;
    }

    static AicoreRuntimeContract forVersion(long version) {
        if (version == 494417L || version == 494585L) {
            return new AicoreRuntimeContract(false);
        }
        if (version == 563233L) {
            return new AicoreRuntimeContract(true);
        }
        throw new IllegalStateException("Unsupported AICore runtime version: " + version);
    }

    String[] libraryInitializers(boolean generation) {
        if (bitmapArguments) {
            return generation ? new String[]{"hto", "hua", "htw", "huf"}
                    : new String[]{"hto", "hua", "htw"};
        }
        return generation ? new String[]{"cja", "cji", "cje", "cjn"}
                : new String[]{"cja", "cji", "cje"};
    }

    Constructor<?> runtimeConstructor(ClassLoader loader, Class<?> runtimeWrapper)
            throws ReflectiveOperationException {
        // The November Supplier-only constructor stores a null flags provider;
        // direct nativeFree does not consult it or invoke the supplier.
        return bitmapArguments ? runtimeWrapper.getDeclaredConstructor(Supplier.class)
                : runtimeWrapper.getDeclaredConstructor(Supplier.class,
                        Class.forName("cba", false, loader));
    }

    Object[] runtimeArguments() {
        return bitmapArguments ? new Object[]{null} : new Object[]{null, null};
    }

    byte[] modelLoadConfiguration(byte[] baseConfiguration) {
        if (!bitmapArguments) return baseConfiguration;
        // The current Supplier-only stock wrapper defaults enable_lazy_load_llm
        // to true. Its hnq protobuf stores that option at field 7 (presence bit 5).
        // The caller's base contains only the existing location/files/kind fields.
        byte[] result = java.util.Arrays.copyOf(baseConfiguration, baseConfiguration.length + 2);
        result[baseConfiguration.length] = (byte) (7 << 3);
        result[baseConfiguration.length + 1] = 1;
        return result;
    }

    Constructor<?> modelConstructor(ClassLoader loader, Class<?> model)
            throws ReflectiveOperationException {
        return bitmapArguments ? model.getDeclaredConstructor(long.class,
                Class.forName("ges", false, loader), Class.forName("hil", false, loader))
                : model.getDeclaredConstructor(long.class, Class.forName("bos", false, loader));
    }

    Object[] modelArguments(long handle) {
        // Reviewed constructors store the bookkeeping references. The probe
        // owns native handles directly and never calls the Java close method.
        return bitmapArguments ? new Object[]{handle, null, null} : new Object[]{handle, null};
    }

    Method tokenInfo(ClassLoader loader, Class<?> model) throws ReflectiveOperationException {
        return bitmapArguments ? model.getDeclaredMethod("nativeGetTokenInfo", long.class,
                byte[].class, Class.forName("[Landroid.graphics.Bitmap;", false, loader))
                : model.getDeclaredMethod("nativeGetTokenInfo", long.class, byte[].class);
    }

    Object[] tokenArguments(long handle, byte[] request) {
        // Stock November callers pass null for Bitmap[] when the input has no images.
        return bitmapArguments ? new Object[]{handle, request, null} : new Object[]{handle, request};
    }

    Method generateResponse(ClassLoader loader, Class<?> session, Class<?> controller)
            throws ReflectiveOperationException {
        return bitmapArguments ? session.getDeclaredMethod("nativeGenerateResponse", long.class,
                byte[].class, Class.forName("[Landroid.graphics.Bitmap;", false, loader), controller)
                : session.getDeclaredMethod("nativeGenerateResponse", long.class, byte[].class,
                        controller);
    }

    Object[] generationArguments(long handle, byte[] request, Object controller) {
        return bitmapArguments ? new Object[]{handle, request, null, controller}
                : new Object[]{handle, request, controller};
    }
}
