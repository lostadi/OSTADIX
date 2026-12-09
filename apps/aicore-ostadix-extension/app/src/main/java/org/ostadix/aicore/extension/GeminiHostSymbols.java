package org.ostadix.aicore.extension;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/** Exact APK-specific names; unknown versions and unmapped symbols fail closed. */
final class GeminiHostSymbols {
    private static volatile long version;
    private static final Map<String, String> CURRENT;
    private static final Map<String, String> DECEMBER;
    static {
        Map<String, String> names = new HashMap<>();
        String[][] pairs = {
            {"asew", "ashd"}, {"asff", "ashm"}, {"asfw", "asid"}, {"asgm", "asit"},
            {"asue", "asxd"}, {"asuo", "asxn"}, {"asvw", "asyv"}, {"asws", "aszs"},
            {"ataa", "atdf"}, {"atma", "atpw"}, {"audl", "auhh"}, {"auja", "aumw"},
            {"aygj", "aymv"}, {"aygx", "aynj"}, {"ayij", "ayov"}, {"ayiz", "aypl"},
            {"aykm", "ayqy"}, {"ayko", "ayra"}, {"aylb", "ayrn"}, {"ayld", "ayrp"},
            {"gaik", "gbjv"}, {"goqd", "gptx"}, {"vko", "vli"},
            {"hdhg", "henb"}, {"hdhs", "henn"}, {"hdkj", "heqe"}, {"hdkl", "heqg"},
            {"hdko", "heqj"}, {"hdkp", "heqk"}, {"hdkt", "heqo"}, {"hdne", "hesz"},
            {"hdvj", "hfbb"}, {"hdwb", "hfbt"}, {"hdwc", "hfbu"}, {"hdwf", "hfbx"},
            {"hdzk", "hffc"}, {"hdzo", "hffg"}, {"hdzp", "hffh"}, {"hdzx", "hffp"},
            {"heab", "hfft"}, {"heac", "hffu"}
        };
        for (String[] pair : pairs) { names.put(pair[0], pair[1]); }
        CURRENT = Collections.unmodifiableMap(names);
        Map<String, String> december = new HashMap<>();
        String[][] decemberPairs = {
            {"asew", "anxe"}, {"asff", "anxo"}, {"asfw", "anyo"}, {"asgm", "anzm"},
            {"asue", "aovw"}, {"asuo", "aowg"}, {"asvw", "aoxs"},
            {"ataa", "apcx"}, {"audl", "arbd"}, {"auja", "arhl"}, {"aygx", "axff"},
            {"gaik", "gwan"}, {"goqd", "hkow"}, {"vko", "wqp"},
            {"hdhg", "hyzy"}, {"hdhs", "hyzw"}, {"hdkj", "hzcu"}, {"hdkl", "hzcw"},
            {"hdko", "hzcz"}, {"hdkp", "hzda"}, {"hdkt", "hzde"}, {"hdne", "hzfp"},
            {"hdvj", "hzny"}, {"hdwb", "hzoq"}, {"hdwc", "hzor"}, {"hdwf", "hzou"},
            {"hdzk", "hzsd"}, {"hdzo", "hzsh"}, {"hdzp", "hzsi"}, {"hdzx", "hzsq"},
            {"heab", "hzsu"}, {"heac", "hzsv"}
        };
        for (String[] pair : decemberPairs) { december.put(pair[0], pair[1]); }
        DECEMBER = Collections.unmodifiableMap(december);
    }

    static void configure(long code) {
        if (code != 301803623L && code != 301806951L && code != 301844507L) {
            throw new IllegalStateException("Unsupported Google app version: " + code);
        }
        version = code;
    }

    static boolean current() {
        if (version == 0) { throw new IllegalStateException("Google app symbols not configured"); }
        return version == 301806951L;
    }

    static boolean december() {
        if (version == 0) { throw new IllegalStateException("Google app symbols not configured"); }
        return version == 301844507L;
    }

    static String callbackInputField() { return december() ? "d" : "f"; }

    static String sideMethod() { return december() ? "B" : "c"; }

    static String[] sideParameters() {
        return december()
                ? new String[]{"audl", "auja", "asgm", "asfw", "aygx", "asff", "ataa", "boolean", "hdne", "hdkj"}
                : new String[]{"audl", "auja", "asgm", "asfw", "aygx", "asff", "ataa", "hdne", "hdkj"};
    }

    static String name(String original) {
        if (original.indexOf('.') >= 0) { return original; }
        if (!december() && !current()) { return original; }
        String mapped = (december() ? DECEMBER : CURRENT).get(original);
        if (mapped == null) { throw new IllegalArgumentException("Unreviewed Google app symbol: " + original); }
        return mapped;
    }

    private GeminiHostSymbols() {}
}
