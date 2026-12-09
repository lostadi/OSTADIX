package org.ostadix.aicore.extension;

/** Exercises the production identity selector without Android services or package mutation. */
public final class ExtensionGateSelfTest {
    private static final String LEGACY =
            "google/blazer/blazer:17/CP2A.260805.005/15828068:user/release-keys";
    private static final String CURRENT =
            "google/blazer/blazer:17/CP3A.261005.005/16271449:user/release-keys";

    public static void main(String[] args) {
        identity(CURRENT, "com.google.android.googlequicksearchbox", 301844507L,
                "17.80.14.sa.arm64",
                "b97a35a108969624f8be8132195731458641f74bd6200f4b80ca3b3b9fa148c5",
                "7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053");
        identity(CURRENT, "com.google.android.aicore", 563233L,
                "26.11.12.4.release.prod_aicore_20261112.00_RC04",
                "fd94b61c92966a84e67d8ba8d22b67068331c625c999f2d0d02c9ea6671fd63b",
                "b7971ccc10a03932e14a3557a1b4c2a84be0ecb506777f0c72dd46cf5d7093c6");
        identity(LEGACY, "com.google.android.googlequicksearchbox", 301806951L,
                "17.58.16.sa.arm64",
                "711714ac6df264bf5d319358f9dc8bae867f8a89ee13e7fc5d0e4d3df2611ff9",
                "7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053");
        identity(LEGACY, "com.google.android.aicore", 494585L,
                "0.release.prod_aicore_20260723.00_RC13.981368508",
                "d3f749159f6d4b691093d6c8118b64fe3e7892b77180e8d473577e79114c864e",
                "b7971ccc10a03932e14a3557a1b4c2a84be0ecb506777f0c72dd46cf5d7093c6");
        for (String host : new String[]{ExtensionGate.GSA_PROCESS, ExtensionGate.AICORE_PACKAGE}) {
            require(early(37, CURRENT, host, "Vector", 102), "current process");
            require(!early(36, CURRENT, host, "Vector", 102), "wrong SDK");
            require(!early(37, CURRENT + "x", host, "Vector", 102), "wrong firmware");
            require(!early(37, CURRENT, host, "other", 102), "wrong framework");
            require(!early(37, CURRENT, host, "Vector", 103), "wrong API");
        }
        require(!early(37, CURRENT, ExtensionGate.GSA_PACKAGE, "Vector", 102), "main Google process");
        require(!early(37, CURRENT, ExtensionGate.ASI_PROCESS, "Vector", 102), "unreviewed current ASI");
        require(!early(37, CURRENT, ExtensionGate.ASOSS_PROCESS, "Vector", 102), "unreviewed current ASOSS");
        require(early(37, LEGACY, ExtensionGate.ASI_PROCESS, "Vector", 102), "legacy ASI retained");
        require(early(37, LEGACY, ExtensionGate.ASOSS_PROCESS, "Vector", 102), "legacy ASOSS retained");
        require(!early(37, null, null, null, 102), "null identity");
        System.out.println("PASS exact package/firmware identities; mismatched code, name, hash, signer, firmware, process, SDK and framework rejected");
    }

    private static void identity(String firmware, String name, long code, String version,
            String apk, String signer) {
        require(accept(firmware, name, code, version, apk, signer), "reviewed identity");
        require(!accept(firmware, name + ".other", code, version, apk, signer), "wrong package");
        require(!accept(firmware, name, code + 1, version, apk, signer), "wrong version code");
        require(!accept(firmware, name, code, version + ".other", apk, signer), "wrong version name");
        require(!accept(firmware, name, code, version, "00", signer), "wrong APK");
        require(!accept(firmware, name, code, version, apk, "00"), "wrong signer");
        require(!accept(firmware.equals(CURRENT) ? LEGACY : CURRENT, name, code, version, apk, signer),
                "cross-firmware identity");
        require(!accept(null, name, code, version, apk, signer), "null firmware");
        require(!accept(firmware, null, code, version, apk, signer), "null package");
        require(!accept(firmware, name, code, null, apk, signer), "null version");
        require(!accept(firmware, name, code, version, null, signer), "null APK");
        require(!accept(firmware, name, code, version, apk, null), "null signer");
    }

    private static boolean early(int sdk, String firmware, String process, String framework, int api) {
        return ExtensionGate.matchesEarlyProcess(sdk, firmware, process, framework, api);
    }
    private static boolean accept(String firmware, String name, long code, String version,
            String apk, String signer) {
        return ExtensionGate.acceptsPackageIdentity(firmware, name, code, version, apk, signer);
    }
    private static void require(boolean condition, String message) {
        if (!condition) { throw new AssertionError(message); }
    }
}
