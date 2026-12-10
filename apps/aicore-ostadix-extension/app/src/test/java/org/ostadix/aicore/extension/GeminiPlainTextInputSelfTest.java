package org.ostadix.aicore.extension;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;

/** Checks that local routing cannot discard attachments, voice or tool/context data. */
public final class GeminiPlainTextInputSelfTest {
    private enum Source { TEXT, VOICE, CONVERSATION_MODE, OTHER, POST_CONVERSATION_MODE_SUMMARY, MEMORY_SUMMARY_REQUEST }
    private enum FeatureMode { FEATURE_MODE_UNSPECIFIED, FEATURE_MODE_IMAGE_GENERATION, FEATURE_MODE_AGENT }
    private static final String LISTS = "c d e W x z A L N ae af ag";
    private static final String OBJECTS = "g m X Z t aa y B D E ah K ai O am an ao ap Q U";
    private static final String STRINGS = "h Y F ac ad H I J aq";
    private static final String FLAGS = "f n s G M aj ak al S";
    private static final Object DEFAULT_AUDIO = new Object();
    private static final String CURRENT_LISTS = "c d e f g h D F G K M W X ac at";
    private static final String CURRENT_OBJECTS = "j ay p s w y A C E H P R aF aG V Y Z aa aI ae aM aN af ag am an ao aR aP au aB aC";
    private static final String CURRENT_STRINGS = "k o r O aD aE S T U ah ak al";
    private static final String CURRENT_FLAGS = "ax i q x az I aA Q aH aJ aK aL aO aj aq ar";

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "installed".equals(args[0])) {
            try { installedCurrentContract(); }
            catch (Throwable failure) { failure.printStackTrace(System.err); System.exit(1); }
            return;
        }
        require(GeminiPlainTextInput.reviewedSuggestionReference(null, Object.class)
                && !GeminiPlainTextInput.reviewedSuggestionReference(new Object(), Object.class)
                && !GeminiPlainTextInput.reviewedSuggestionReference("reference", String.class),
                "unreviewed suggestion reference type admitted");
        Map<String, Object> plain = plain();
        require(eligible(plain), "reviewed plain typed input rejected");
        require(GeminiPlainTextInput.rejectionFields(plain::get, DEFAULT_AUDIO) == null,
                "eligible input has a rejection diagnostic");
        Map<String, Object> several = plain();
        several.put("c", Collections.singletonList("PRIVATE_ATTACHMENT_VALUE"));
        several.put("aq", "PRIVATE_CONFIRMATION_VALUE");
        several.put("p", 314159);
        String reason = GeminiPlainTextInput.rejectionFields(several::get, DEFAULT_AUDIO);
        require("fields:c,aq,p".equals(reason) && !reason.contains("PRIVATE") && !reason.contains("314159")
                && !reason.contains((String) several.get("a")) && !eligible(several),
                "rejection diagnostic failed to combine field names without exposing values");
        require("input_type".equals(GeminiPlainTextInput.rejectionReason(null, Object.class))
                && !GeminiPlainTextInput.eligible(null, Object.class)
                && "input_layout".equals(GeminiPlainTextInput.rejectionReason(new Object(), Object.class))
                && !GeminiPlainTextInput.eligible(new Object(), Object.class),
                "public eligibility and rejection reasons disagree");
        for (Source source : Source.values()) {
            Map<String, Object> candidate = plain(); candidate.put("b", source);
            require(eligible(candidate) == (source == Source.TEXT), "non-text source admitted: " + source);
        }
        reject("b", "TEXT"); reject("b", null); reject("a", " "); reject("a", null);
        for (String name : LISTS.split(" ")) {
            reject(name, Arrays.asList("attached/context/tool value"));
            reject(name, null); reject(name, "[]");
        }
        for (String name : OBJECTS.split(" ")) {
            reject(name, new Object()); reject(name, Collections.emptyList());
        }
        for (String name : STRINGS.split(" ")) {
            reject(name, "context value"); reject(name, 0);
            Map<String, Object> empty = plain(); empty.put(name, "");
            require(eligible(empty), "empty optional text metadata treated as a supplied context");
        }
        for (String name : FLAGS.split(" ")) { reject(name, true); reject(name, null); reject(name, 0); }
        reject("o", null); reject("o", new Object());
        reject("p", 0); reject("p", null); reject("p", "-1");
        reject("ar", 1); reject("ar", null); reject("ar", "0");
        Map<String, Object> missing = plain(); missing.remove("x");
        try { eligible(missing); throw new AssertionError("missing field treated as empty"); }
        catch (NoSuchFieldException expected) { }
        require(!GeminiPlainTextInput.eligible(new Object(), Object.class)
                && !GeminiPlainTextInput.eligible(null, Object.class)
                && !GeminiPlainTextInput.eligible(new Object(), String.class), "unreviewed input class/layout admitted");
        Set<String> names = new HashSet<>();
        for (char c = 'a'; c <= 'z'; c++) { names.add("" + c); names.add("" + Character.toUpperCase(c)); }
        for (char c = 'a'; c <= 'r'; c++) { names.add("a" + c); }
        require(GeminiPlainTextInput.reviewedFieldNames(names), "reviewed MessageInput field set rejected");
        names.add("newAttachment");
        require(!GeminiPlainTextInput.reviewedFieldNames(names), "unknown field layout admitted");
        names.remove("newAttachment"); names.remove("c");
        require(!GeminiPlainTextInput.reviewedFieldNames(names), "missing attachment field admitted");
        currentContract();
        System.out.println("Plain-text eligibility: typed source, every attachment/tool/context guard, "
                + "nullable metadata, default audio and unknown-layout stock fallback passed");
    }

    private static void currentContract() throws Exception {
        require(currentReason(currentPlain()) == null, "current plain typed input rejected");
        for (Source source : Source.values()) {
            Map<String, Object> value = currentPlain(); value.put("b", source);
            require((currentReason(value) == null) == (source == Source.TEXT),
                    "current source classification changed: " + source);
        }
        currentReject("a", " "); currentReject("b", "TEXT");
        for (String field : CURRENT_LISTS.split(" ")) {
            currentReject(field, Collections.singletonList("PRIVATE_ATTACHMENT"));
            currentReject(field, null); currentReject(field, "[]");
        }
        for (String field : CURRENT_OBJECTS.split(" ")) { currentReject(field, new Object()); }
        for (String field : CURRENT_STRINGS.split(" ")) {
            currentReject(field, "PRIVATE_CONTEXT"); currentReject(field, 0);
            Map<String, Object> value = currentPlain(); value.put(field, "");
            require(currentReason(value) == null, "empty current optional string rejected");
        }
        for (String field : CURRENT_FLAGS.split(" ")) {
            currentReject(field, true); currentReject(field, null); currentReject(field, 0);
        }
        currentReject("u", 0); currentReject("t", null); currentReject("t", new Object());
        for (String field : new String[]{"av", "aw", "aQ"}) { currentReject(field, 1); currentReject(field, null); }
        for (FeatureMode mode : FeatureMode.values()) {
            Map<String, Object> value = currentPlain(); value.put("L", mode);
            require((currentReason(value) == null) == (mode == FeatureMode.FEATURE_MODE_UNSPECIFIED),
                    "current non-text feature mode admitted: " + mode);
        }
        currentReject("L", "FEATURE_MODE_UNSPECIFIED");
        Map<String, Object> privateValues = currentPlain();
        privateValues.put("g", Collections.singletonList("PRIVATE_SKILL"));
        privateValues.put("ah", "PRIVATE_ACTION");
        require("fields:g,ah".equals(currentReason(privateValues)), "current diagnostic leaks or misses fields");
        Map<String, Object> missing = currentPlain(); missing.remove("at");
        try { currentReason(missing); throw new AssertionError("missing consent field admitted"); }
        catch (NoSuchFieldException expected) { }
    }

    private static Map<String, Object> currentPlain() {
        Map<String, Object> values = new HashMap<>();
        values.put("a", "Use Ostadix to calculate 2 + 2"); values.put("b", Source.TEXT);
        values.put("t", DEFAULT_AUDIO); values.put("u", -1); values.put("L", null);
        values.put("av", 0); values.put("aw", 0); values.put("aQ", 0);
        for (String field : CURRENT_LISTS.split(" ")) { values.put(field, Collections.emptyList()); }
        for (String field : CURRENT_OBJECTS.split(" ")) { values.put(field, null); }
        for (String field : CURRENT_STRINGS.split(" ")) { values.put(field, null); }
        for (String field : CURRENT_FLAGS.split(" ")) { values.put(field, false); }
        return values;
    }

    private static String currentReason(Map<String, Object> values) throws ReflectiveOperationException {
        return GeminiPlainTextInput.currentRejectionFields(name -> {
            if (!values.containsKey(name)) { throw new NoSuchFieldException(name); }
            return values.get(name);
        }, DEFAULT_AUDIO);
    }

    private static void currentReject(String name, Object value) throws Exception {
        Map<String, Object> candidate = currentPlain(); candidate.put(name, value);
        require(currentReason(candidate) != null, "current context admitted at " + name);
    }

    /** Creates only a synthetic typed message; never dispatches it to the assistant. */
    private static void installedCurrentContract() throws Exception {
        System.out.println("Checking installed MessageInput declaration contract");
        ClassLoader loader = GeminiPlainTextInputSelfTest.class.getClassLoader();
        Class<?> type = Class.forName("arhl", false, loader);
        require(GeminiPlainTextInput.reviewedLayout(type), "installed 96-field layout/type contract");
        System.out.println("PASS installed 96-field declaration types");
        Constructor<?> constructor = null;
        for (Constructor<?> candidate : type.getDeclaredConstructors()) {
            if (candidate.getParameterCount() == 90) { constructor = candidate; }
        }
        require(constructor != null, "reviewed primary MessageInput constructor");
        Class<?>[] types = constructor.getParameterTypes();
        Object[] values = new Object[types.length];
        for (int i = 0; i < types.length; i++) {
            if (types[i] == boolean.class) { values[i] = false; }
            else if (types[i] == int.class) { values[i] = 0; }
            else if (types[i] == java.util.List.class) { values[i] = Collections.emptyList(); }
            else if (types[i].getName().equals("j$.time.Duration")) { values[i] = types[i].getField("ZERO").get(null); }
            else if (types[i].getName().endsWith(".AudioSessionConfig")) { values[i] = types[i].getField("a").get(null); }
        }
        values[0] = "Use Ostadix to calculate 2 + 2";
        for (Object source : types[1].getEnumConstants()) {
            if (((Enum<?>) source).name().equals("TEXT")) { values[1] = source; }
        }
        values[12] = types[12].getEnumConstants()[0];
        values[22] = -1;
        values[23] = types[23].getField("a").get(null);
        constructor.setAccessible(true);
        Object message = constructor.newInstance(values);
        require(GeminiPlainTextInput.eligible(message, type),
                "installed typed fixture rejected: " + GeminiPlainTextInput.rejectionReason(message, type));
        Field skills = type.getDeclaredField("g"); skills.setAccessible(true);
        skills.set(message, Collections.singletonList("SYNTHETIC_SKILL"));
        require("fields:g".equals(GeminiPlainTextInput.rejectionReason(message, type)),
                "installed selected skill was not preserved for stock routing");
        skills.set(message, Collections.emptyList());
        Field mode = type.getDeclaredField("L"); mode.setAccessible(true);
        for (Object value : mode.getType().getEnumConstants()) {
            if (((Enum<?>) value).name().equals("FEATURE_MODE_IMAGE_GENERATION")) { mode.set(message, value); }
        }
        require("fields:L".equals(GeminiPlainTextInput.rejectionReason(message, type)),
                "installed image-generation mode was not preserved for stock routing");
        System.out.println("PASS installed 96-field MessageInput types, default typed message, skill and image-mode rejection");
        System.out.println("No hook or assistant/model request was dispatched");
    }

    private static Map<String, Object> plain() {
        Map<String, Object> values = new HashMap<>();
        values.put("a", "Use Ostadix for this request"); values.put("b", Source.TEXT); values.put("o", DEFAULT_AUDIO);
        values.put("p", -1); values.put("ar", 0);
        for (String name : LISTS.split(" ")) { values.put(name, Collections.emptyList()); }
        for (String name : OBJECTS.split(" ")) { values.put(name, null); }
        for (String name : STRINGS.split(" ")) { values.put(name, null); }
        for (String name : FLAGS.split(" ")) { values.put(name, false); }
        return values;
    }

    private static boolean eligible(Map<String, Object> values) throws ReflectiveOperationException {
        return GeminiPlainTextInput.eligibleFields(name -> {
            if (!values.containsKey(name)) { throw new NoSuchFieldException(name); }
            return values.get(name);
        }, DEFAULT_AUDIO);
    }

    private static void reject(String name, Object value) throws Exception {
        Map<String, Object> values = plain(); values.put(name, value);
        require(!eligible(values), "unsupported input admitted at " + name);
    }

    private static void require(boolean condition, String message) {
        if (!condition) { throw new AssertionError(message); }
    }
}
