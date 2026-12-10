package org.ostadix.aicore.extension;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.HashSet;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** Eligibility only: unsupported inputs retain Google's original request and streams. */
final class GeminiPlainTextInput {
    // Reviewed from both pinned MessageInput implementations (auja/aumw).
    private static final String[] EMPTY_LISTS = {
        "c", "d", "e", "W", "x", "z", "A", "L", "N", "ae", "af", "ag"
    };
    private static final String[] ABSENT_OBJECTS = {
        "g", "m", "X", "Z", "t", "aa", "y", "B", "D", "E", "ah", "K", "ai", "O",
        "am", "an", "ao", "ap", "Q", "U"
    };
    private static final String[] EMPTY_STRINGS = {"h", "Y", "F", "ac", "ad", "H", "I", "J", "aq"};
    private static final String[] FALSE_FLAGS = {"f", "n", "s", "G", "M", "aj", "ak", "al", "S"};

    // Google 301844507 MessageInput (arhl): all 96 declared fields are reviewed.
    // New skills, plugin, browser, agentic, remote-device and offline-voice
    // payloads remain with the stock assistant instead of becoming local text.
    private static final String[] CURRENT_LISTS = "c d e f g h D F G K M W X ac at".split(" ");
    private static final String[] CURRENT_OBJECTS =
            "j ay p s w y A C E H P R aF aG V Y Z aa aI ae aM aN af ag am an ao aR aP au aB aC".split(" ");
    private static final String[] CURRENT_STRINGS = "k o r O aD aE S T U ah ak al".split(" ");
    private static final String[] CURRENT_FLAGS =
            "ax i q x az I aA Q aH aJ aK aL aO aj aq ar".split(" ");
    private static final String[] CURRENT_TYPES = {
        "A:gzlr", "B:boolean", "C:gwkb", "D:java.util.List", "E:arfz",
        "F:java.util.List", "G:java.util.List", "H:gyto", "I:boolean", "J:gxfn",
        "K:java.util.List", "L:gwoh", "M:java.util.List", "N:java.lang.Boolean",
        "O:java.lang.String", "P:gxnr", "Q:boolean", "R:apcl", "S:java.lang.String",
        "T:java.lang.String", "U:java.lang.String", "V:hlld", "W:java.util.List",
        "X:java.util.List", "Y:gxam", "Z:gxai", "a:java.lang.String", "aA:boolean",
        "aB:java.lang.Integer", "aC:java.lang.Integer", "aD:java.lang.String",
        "aE:java.lang.String", "aF:arhk", "aG:gxfe", "aH:boolean", "aI:gyhi",
        "aJ:boolean", "aK:boolean", "aL:boolean", "aM:gvue", "aN:gvbv", "aO:boolean",
        "aP:gxhx", "aQ:int", "aR:hzcc", "aa:gygn", "ab:boolean", "ac:java.util.List",
        "ad:java.util.List", "ae:gvcc", "af:gvbz",
        "ag:com.google.android.apps.search.assistant.surfaces.voice.robin.remotedevice.RemoteDeviceUiModel",
        "ah:java.lang.String", "ai:boolean", "aj:boolean", "ak:java.lang.String",
        "al:java.lang.String", "am:gvcl", "an:gxtu", "ao:gxck", "ap:boolean",
        "aq:boolean", "ar:boolean", "as:j$.time.Duration", "at:java.util.List", "au:arhi",
        "av:int", "aw:int", "ax:boolean", "ay:gzmj", "az:boolean", "b:arid",
        "c:java.util.List", "d:java.util.List", "e:java.util.List", "f:java.util.List",
        "g:java.util.List", "h:java.util.List", "i:boolean", "j:android.net.Uri",
        "k:java.lang.String", "l:gxqv", "m:arhh", "n:j$.time.Duration",
        "o:java.lang.String", "p:hlll", "q:boolean", "r:java.lang.String", "s:gvwc",
        "t:com.google.android.apps.search.assistant.surfaces.voice.robin.speech.AudioSessionConfig",
        "u:int", "v:gwha", "w:gwhd", "x:boolean", "y:hina", "z:axan"
    };

    /** pinnedInputType must come from the already version/hash-checked Google class loader. */
    static boolean eligible(Object input, Class<?> pinnedInputType) {
        return rejectionReason(input, pinnedInputType) == null;
    }

    /** Only fixed field names are returned; never request values or exception messages. */
    static String rejectionReason(Object input, Class<?> pinnedInputType) {
        if (input == null || pinnedInputType == null || input.getClass() != pinnedInputType) { return "input_type"; }
        try {
            if ("arhl".equals(pinnedInputType.getName())) {
                return currentRejectionReason(input, pinnedInputType);
            }
            if (!reviewedLayout(pinnedInputType)) { return "input_layout"; }
            Field audio = pinnedInputType.getDeclaredField("o");
            if (!audio.getType().getName().equals(
                    "com.google.android.apps.search.assistant.surfaces.voice.robin.speech.AudioSessionConfig")) {
                return "audio_type";
            }
            Field defaultAudio = audio.getType().getDeclaredField("a");
            if (!Modifier.isStatic(defaultAudio.getModifiers()) || defaultAudio.getType() != audio.getType()) {
                return "audio_default";
            }
            defaultAudio.setAccessible(true);
            return rejectionFields(name -> {
                Field field = pinnedInputType.getDeclaredField(name);
                field.setAccessible(true);
                Object value = field.get(input);
                // The typed overlay supplies a numeric suggestion-tree tracking reference.
                // Keep the original input object intact; X/t below reject selected
                // suggestions and screen context before local execution can start.
                return "m".equals(name) && reviewedSuggestionReference(value, field.getType()) ? null : value;
            }, defaultAudio.get(null));
        } catch (ReflectiveOperationException | RuntimeException | LinkageError error) {
            return "unavailable_fields";
        }
    }

    static boolean reviewedSuggestionReference(Object value, Class<?> pinnedType) {
        if (value == null) { return true; }
        return pinnedType != null && value.getClass() == pinnedType
                && ("grbq".equals(pinnedType.getName()) || "gpxw".equals(pinnedType.getName()));
    }

    static boolean reviewedLayout(Class<?> type) {
        if ("arhl".equals(type.getName())) { return reviewedCurrentLayout(type); }
        Set<String> names = new HashSet<>();
        for (Field field : type.getDeclaredFields()) {
            if (Modifier.isStatic(field.getModifiers())) { return false; }
            names.add(field.getName());
        }
        return reviewedFieldNames(names);
    }

    static boolean reviewedFieldNames(Set<String> names) {
        if (names.size() != 70) { return false; }
        for (char name = 'a'; name <= 'z'; name++) {
            if (!names.contains(String.valueOf(name)) || !names.contains(String.valueOf(Character.toUpperCase(name)))) {
                return false;
            }
        }
        for (char name = 'a'; name <= 'r'; name++) {
            if (!names.contains("a" + name)) { return false; }
        }
        return true;
    }

    private static boolean reviewedCurrentLayout(Class<?> type) {
        if (type.getDeclaredFields().length != CURRENT_TYPES.length) { return false; }
        try {
            for (String expected : CURRENT_TYPES) {
                String[] pair = expected.split(":", 2);
                Field field = type.getDeclaredField(pair[0]);
                if (Modifier.isStatic(field.getModifiers())
                        || !field.getType().getName().equals(pair[1])) { return false; }
            }
            return true;
        } catch (ReflectiveOperationException error) { return false; }
    }

    private static String currentRejectionReason(Object input, Class<?> type)
            throws ReflectiveOperationException {
        if (!reviewedCurrentLayout(type)) { return "input_layout"; }
        Field audio = type.getDeclaredField("t");
        Field defaultAudio = audio.getType().getDeclaredField("a");
        if (!Modifier.isStatic(defaultAudio.getModifiers())
                || defaultAudio.getType() != audio.getType()) { return "audio_default"; }
        defaultAudio.setAccessible(true);
        return currentRejectionFields(name -> {
            Field field = type.getDeclaredField(name);
            field.setAccessible(true);
            Object value = field.get(input);
            // hlll contains only the numeric hdht/hdhs suggestion-tree tracking
            // reference. Selected suggestions and their context are ay/y above.
            return "p".equals(name) && (value == null || value.getClass() == field.getType())
                    ? null : value;
        }, defaultAudio.get(null));
    }

    static String currentRejectionFields(Fields fields, Object defaultAudio)
            throws ReflectiveOperationException {
        List<String> rejected = new ArrayList<>();
        Object text = fields.get("a");
        Object source = fields.get("b");
        if (!(text instanceof String) || ((String) text).trim().isEmpty()) { rejected.add("a"); }
        if (!(source instanceof Enum) || !"TEXT".equals(((Enum<?>) source).name())) { rejected.add("b"); }
        for (String name : CURRENT_LISTS) {
            Object value = fields.get(name);
            if (!(value instanceof List) || !((List<?>) value).isEmpty()) { rejected.add(name); }
        }
        for (String name : CURRENT_OBJECTS) { if (fields.get(name) != null) { rejected.add(name); } }
        for (String name : CURRENT_STRINGS) {
            Object value = fields.get(name);
            if (value != null && (!(value instanceof String) || !((String) value).isEmpty())) { rejected.add(name); }
        }
        for (String name : CURRENT_FLAGS) { if (!Boolean.FALSE.equals(fields.get(name))) { rejected.add(name); } }
        if (!Integer.valueOf(-1).equals(fields.get("u"))) { rejected.add("u"); }
        for (String name : new String[]{"av", "aw", "aQ"}) {
            if (!Integer.valueOf(0).equals(fields.get(name))) { rejected.add(name); }
        }
        Object mode = fields.get("L");
        if (mode != null && (!(mode instanceof Enum)
                || !"FEATURE_MODE_UNSPECIFIED".equals(((Enum<?>) mode).name()))) { rejected.add("L"); }
        Object audio = fields.get("t");
        if (defaultAudio == null || audio == null || audio.getClass() != defaultAudio.getClass()
                || !defaultAudio.equals(audio)) { rejected.add("t"); }
        // l/m/n/v/z/J/N/ad/as are retained logging, source, timing and experiment
        // metadata. B/ab/ai/ap retain TTS, personal-context, notification and
        // process-session preferences. The original request is never rewritten.
        return rejected.isEmpty() ? null : "fields:" + String.join(",", rejected);
    }

    interface Fields { Object get(String name) throws ReflectiveOperationException; }

    /** Pure value checks shared with the JVM regression test; no Google method is invoked except value equality. */
    static boolean eligibleFields(Fields fields, Object defaultAudio) throws ReflectiveOperationException {
        return rejectionFields(fields, defaultAudio) == null;
    }

    static String rejectionFields(Fields fields, Object defaultAudio) throws ReflectiveOperationException {
        List<String> rejected = new ArrayList<>();
        Object text = fields.get("a");
        Object source = fields.get("b");
        if (!(text instanceof String) || ((String) text).trim().isEmpty()) { rejected.add("a"); }
        if (!(source instanceof Enum) || !"TEXT".equals(((Enum<?>) source).name())) { rejected.add("b"); }
        for (String name : EMPTY_LISTS) {
            Object value = fields.get(name);
            if (!(value instanceof List) || !((List<?>) value).isEmpty()) { rejected.add(name); }
        }
        for (String name : ABSENT_OBJECTS) { if (fields.get(name) != null) { rejected.add(name); } }
        for (String name : EMPTY_STRINGS) {
            Object value = fields.get(name);
            if (value != null && (!(value instanceof String) || !((String) value).isEmpty())) { rejected.add(name); }
        }
        for (String name : FALSE_FLAGS) { if (!Boolean.FALSE.equals(fields.get(name))) { rejected.add(name); } }
        if (!Integer.valueOf(-1).equals(fields.get("p"))) { rejected.add("p"); }
        if (!Integer.valueOf(0).equals(fields.get("ar"))) { rejected.add("ar"); }
        Object audio = fields.get("o");
        if (defaultAudio == null || audio == null || audio.getClass() != defaultAudio.getClass()
                || !defaultAudio.equals(audio)) { rejected.add("o"); }
        return rejected.isEmpty() ? null : "fields:" + String.join(",", rejected);
    }

    private GeminiPlainTextInput() {}
}
