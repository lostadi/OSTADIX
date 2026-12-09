package org.ostadix.aicore.extension;

import android.content.Context;
import android.os.Process;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;

/** Exclusive reservation against the separately supervised Termux NPU model. */
final class NanoResidencyLease {
    // Current factory model measured 3,124,104 KiB peak demand. This conservative
    // device/profile admission leaves the existing 512 MiB watchdog intact; it is
    // not a guarantee against other applications allocating memory afterward.
    static final long MIN_AVAILABLE_KIB = 4L * 1024L * 1024L;
    private final Context context;
    private final String requestId;
    private final String lease;

    private NanoResidencyLease(Context context, String requestId, String lease) {
        this.context = context;
        this.requestId = requestId;
        this.lease = lease;
    }

    static NanoResidencyLease acquire(Context context, String requestId) throws Exception {
        String stat;
        try (FileInputStream input = new FileInputStream("/proc/self/stat");
                ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] bytes = new byte[1024];
            int count;
            while ((count = input.read(bytes)) != -1) {
                if (output.size() + count > 8192) throw new IOException("Process identity exceeds bound");
                output.write(bytes, 0, count);
            }
            stat = new String(output.toByteArray(), StandardCharsets.UTF_8);
        }
        JSONObject request = new JSONObject().put("operation", "acquire")
                .put("request_id", requestId).put("pid", Process.myPid())
                .put("start_ticks", startTicks(stat));
        JSONObject result;
        try {
            result = exchange(context, requestId, request);
        } catch (IOException firstFailure) {
            // Only the reservation is idempotent. Recover its same opaque token
            // after a lost response; no model allocation has occurred or retries.
            try { result = exchange(context, requestId, request); }
            catch (Exception recoveryFailure) {
                firstFailure.addSuppressed(recoveryFailure);
                throw firstFailure;
            }
        }
        String lease = result.getString("lease");
        if (!lease.matches("[0-9a-f]{32}") || !"idle".equals(result.getString("residency"))) {
            throw new IOException("Exclusive Nano residency was not confirmed; not dispatched");
        }
        return new NanoResidencyLease(context, requestId, lease);
    }

    private static JSONObject exchange(Context context, String requestId, JSONObject request)
            throws Exception {
        JSONObject response = NanoResidencyBridge.exchange(context, request, requestId);
        if (!response.getBoolean("ok")) throw new IOException("Nano reservation rejected");
        return response.getJSONObject("result");
    }

    void releaseAfterCleanup() throws Exception {
        JSONObject result = exchange(context, requestId, new JSONObject().put("operation", "release")
                .put("lease", lease).put("cleanup_complete", true));
        if (!Boolean.TRUE.equals(result.opt("released")))
            throw new IOException("Nano residency release was not confirmed");
    }

    static long requireMemoryHeadroom() throws IOException {
        try (BufferedReader input = new BufferedReader(new FileReader("/proc/meminfo"))) {
            String line;
            while ((line = input.readLine()) != null) {
                if (line.startsWith("MemAvailable:")) return requireMemoryHeadroom(line);
            }
        }
        throw new IOException("Available memory is unknown; no native allocation authorized");
    }

    static long requireMemoryHeadroom(String line) throws IOException {
        if (line == null || !line.matches("MemAvailable:\\s+[0-9]+\\s+kB\\s*")) {
            throw new IOException("Invalid available-memory evidence; not dispatched");
        }
        long available;
        try { available = Long.parseLong(line.trim().split("\\s+")[1]); }
        catch (NumberFormatException failure) { throw new IOException("Invalid memory size", failure); }
        if (available < MIN_AVAILABLE_KIB) {
            throw new IOException("Local Nano needs 4 GiB available before loading; not dispatched");
        }
        return available;
    }

    static String startTicks(String stat) throws IOException {
        int end = stat == null ? -1 : stat.lastIndexOf(") ");
        if (end < 0) throw new IOException("Process identity is unavailable; not dispatched");
        String[] fields = stat.substring(end + 2).split("\\s+");
        if (fields.length <= 19 || !fields[19].matches("[1-9][0-9]{0,19}")) {
            throw new IOException("Process start identity is invalid; not dispatched");
        }
        return fields[19];
    }
}
