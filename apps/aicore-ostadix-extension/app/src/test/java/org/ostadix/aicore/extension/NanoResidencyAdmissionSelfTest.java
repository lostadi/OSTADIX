package org.ostadix.aicore.extension;

import java.io.IOException;

/** Pure admission boundary checks; device tests separately exercise the lease. */
public final class NanoResidencyAdmissionSelfTest {
    public static void main(String[] args) throws Exception {
        if (NanoResidencyLease.requireMemoryHeadroom("MemAvailable: 4194304 kB") != 4194304L)
            throw new AssertionError("exact admission boundary");
        for (String value : new String[]{"MemAvailable: 4194303 kB", "MemFree: 9000000 kB",
                "MemAvailable: -1 kB", "MemAvailable: 999999999999999999999999999 kB",
                "MemAvailable: 8000000 MB", null}) {
            try { NanoResidencyLease.requireMemoryHeadroom(value); throw new AssertionError(value); }
            catch (IOException expected) { }
        }
        String stat = "123 (name ) with spaces\nand newline) S";
        for (int index = 1; index < 19; index++) stat += " 0";
        stat += " 123456 1 2 3";
        if (!"123456".equals(NanoResidencyLease.startTicks(stat)))
            throw new AssertionError("start ticks must follow the final command parenthesis");
        for (String value : new String[]{"", "123 (x) S 1", null}) {
            try { NanoResidencyLease.startTicks(value); throw new AssertionError(value); }
            catch (IOException expected) { }
        }
        System.out.println("Nano residency admission checks passed");
    }
}
