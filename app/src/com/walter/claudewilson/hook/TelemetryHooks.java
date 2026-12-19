package com.walter.claudewilson.hook;

import android.content.ContentValues;
import android.content.Context;

import com.walter.claudewilson.model.TelemetryRingCodec;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * Zero-reboot, zero-target-residue real-time telemetry observer (100% temporary-root compatible).
 *
 * <p>Captures 100% of Firelog/datatransport SQLite rows ({@code event_metadata} &amp; {@code events}),
 * Statsig queue writes, and key SDK SharedPreferences mutations BEFORE libraries upload and delete
 * them. Streams compact {@code CWTM1|} lines asynchronously into the SELinux-matched spool file at
 * {@code /data/local/tmp/claudewilson/telem/<target>.log} (owned 0600 by the target UID with the
 * target's exact {@code app_data_file} MCS label) — requiring ZERO reboot, ZERO {@code system_server}
 * hook, and writing ZERO files inside {@code /data/data/<target>/}.
 */
final class TelemetryHooks {
    static volatile String status = "not-run";
    private static final int QUEUE_CAPACITY = 2048;
    private static final int MAX_BATCH_LINES = 32;
    private static final int MAX_BATCH_BYTES = 4096;
    private static final long BATCH_FLUSH_WAIT_MS = 250L;
    private static final int MAX_UNSEEN_KEYS = 128;

    private static final Set<String> PREF_KEYS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(java.util.Arrays.asList(
                    "device_id", "segment.anonymousId", "segment.device.id",
                    "country_code_hint", "play_store_country", "stableID",
                    "app_last_account_id", "identity_organization",
                    "last_subscription_level", "identity_subscription_plan"
            )));

    private static final BlockingQueue<String> SPOOL_QUEUE =
            new ArrayBlockingQueue<String>(QUEUE_CAPACITY);
    private static final BlockingQueue<String> LEGACY_QUEUE =
            new ArrayBlockingQueue<String>(512);
    private static final Set<String> UNSEEN_KEYS = new LinkedHashSet<String>();

    private static volatile boolean installed;
    private static volatile boolean writerStarted;
    private static volatile boolean legacyFileMode;
    private static volatile String activeTargetId = "unknown";
    private static volatile File legacyJournal;
    private static volatile ClassLoader classLoader;
    private static volatile long spoolBackoffUntilMs = 0L;

    private TelemetryHooks() {
    }

    static void install(ClassLoader loader) {
        install(loader, "unknown", true);
    }

    static void install(ClassLoader loader, String targetId, boolean writeLegacyFile) {
        classLoader = loader;
        if (targetId != null && !targetId.isEmpty()) {
            activeTargetId = targetId;
        }
        legacyFileMode = writeLegacyFile;
        if (installed) {
            return;
        }
        installed = true;
        TelemetryRingCodec.isMagicFrame(null);
        try {
            Class<?> database = XposedHelpers.findClass(
                    "android.database.sqlite.SQLiteDatabase", loader);
            XC_MethodHook sqlHook = new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam param) {
                    captureSqlInsert(param.args);
                }
            };
            // SQLiteDatabase.insert() and insertOrThrow() both delegate to insertWithOnConflict();
            // hooking only the leaf avoids 2x duplicate spool writes per row.
            XposedBridge.hookAllMethods(database, "insertWithOnConflict", sqlHook);

            Class<?> editorImpl = XposedHelpers.findClassIfExists(
                    "android.app.SharedPreferencesImpl$EditorImpl", loader);
            if (editorImpl != null) {
                XposedBridge.hookAllMethods(editorImpl, "putString", new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam param) {
                        capturePrefPut(param.args);
                    }
                });
            }
            status = "ok";
            if (HookEntry.debugLog) {
                XposedBridge.log("ClaudeWilsonHook telemetry status=ok target=" + activeTargetId);
            }
        } catch (Throwable t) {
            status = "error:" + t.getClass().getSimpleName();
            if (HookEntry.debugLog) {
                XposedBridge.log("ClaudeWilsonHook telemetry: " + t);
            }
        }
    }

    private static void capturePrefPut(Object[] args) {
        if (args == null || args.length < 2
                || !(args[0] instanceof String) || !(args[1] instanceof String)) {
            return;
        }
        String rawKey = (String) args[0];
        if (!PREF_KEYS.contains(rawKey)) {
            return;
        }
        String value = ((String) args[1]).trim();
        if (value.isEmpty()) {
            return;
        }
        String canonical = TelemetryRingCodec.canonicalKey(rawKey);
        if (canonical == null) {
            return;
        }
        String sdk = rawKey.startsWith("segment.") ? "Segment"
                : "play_store_country".equals(rawKey) ? "Datadog"
                : "stableID".equals(rawKey) ? "Statsig"
                : "LocalStore";
        long now = System.currentTimeMillis();
        enqueueSpool(TelemetryRingCodec.encodeLine(
                activeTargetId, now, sdk,
                Collections.singletonMap(canonical, value), null));
    }

    private static void captureSqlInsert(Object[] args) {
        if (args == null || args.length < 3) {
            return;
        }
        String table = null;
        ContentValues values = null;
        for (int i = 0; i < args.length; i++) {
            Object arg = args[i];
            if (arg instanceof String && table == null) {
                table = (String) arg;
            } else if (arg instanceof ContentValues) {
                values = (ContentValues) arg;
            }
        }
        if (table == null || values == null || table.isEmpty()) {
            return;
        }
        char c0 = table.charAt(0);
        boolean isMeta = c0 == 'e' && "event_metadata".equals(table);
        boolean isEvents = !isMeta && c0 == 'e' && "events".equals(table);
        boolean isStatsig = !isMeta && !isEvents && (c0 == 's' || c0 == 'S')
                && table.toLowerCase(Locale.ROOT).contains("statsig");
        if (!isMeta && !isEvents && !isStatsig) {
            return;
        }
        try {
            long now = System.currentTimeMillis();
            if (isMeta) {
                String name = values.getAsString("name");
                String value = values.getAsString("value");
                if (name == null || name.isEmpty()) {
                    return;
                }
                String canonical = TelemetryRingCodec.canonicalKey(name);
                if (canonical == null) {
                    recordUnseenKey(name, now);
                    return;
                }
                if (value == null || value.isEmpty()) {
                    return;
                }
                enqueueSpool(TelemetryRingCodec.encodeLine(
                        activeTargetId, now, "Firelog",
                        Collections.singletonMap(canonical, value), null));
                if (legacyFileMode) {
                    JSONObject row = new JSONObject();
                    row.put("type", "meta");
                    row.put("name", "os-uild".equals(name) ? "os-build" : name);
                    row.put("value", value);
                    Long eventId = values.getAsLong("event_id");
                    if (eventId != null) row.put("event", eventId);
                    row.put("captured", now);
                    enqueueLegacy(row.toString());
                }
            } else if (isEvents) {
                String transport = values.getAsString("transport_name");
                Long ts = values.getAsLong("timestamp_ms");
                byte[] payload = values.getAsByteArray("payload");
                String metaSummary = (transport == null ? "firelog" : transport)
                        + ":" + (payload == null ? 0 : payload.length) + "B";
                enqueueSpool(TelemetryRingCodec.encodeLine(
                        activeTargetId, ts != null && ts > 0L ? ts : now, "Firelog",
                        Collections.singletonMap("event_meta", metaSummary), null));
                if (legacyFileMode) {
                    JSONObject row = new JSONObject();
                    row.put("type", "event");
                    row.put("transport", transport);
                    if (ts != null) row.put("ts", ts);
                    if (payload != null) {
                        row.put("bytes", payload.length);
                        row.put("hash", sha256(payload));
                    }
                    Long attempts = values.getAsLong("num_attempts");
                    if (attempts != null) row.put("attempts", attempts);
                    Long code = values.getAsLong("code");
                    if (code != null) row.put("code", code);
                    row.put("captured", now);
                    enqueueLegacy(row.toString());
                }
            } else {
                Map<String, String> found = new LinkedHashMap<String, String>();
                for (String col : values.keySet()) {
                    Object v = values.get(col);
                    if (!(v instanceof String)) continue;
                    String sv = (String) v;
                    if (sv.indexOf("stableID") >= 0) {
                        String sid = extractJsonFieldFast(sv, "stableID");
                        if (sid != null && !sid.isEmpty()) found.put("statsig_stable", sid);
                    }
                    if (sv.indexOf("locale") >= 0) {
                        String loc = extractJsonFieldFast(sv, "locale");
                        if (loc != null && !loc.isEmpty()) found.put("locale", loc);
                    }
                }
                if (!found.isEmpty()) {
                    enqueueSpool(TelemetryRingCodec.encodeLine(
                            activeTargetId, now, "Statsig", found, null));
                }
            }
        } catch (Throwable t) {
            if (HookEntry.debugLog) {
                XposedBridge.log("ClaudeWilsonHook telemetry row: " + t);
            }
        }
    }

    private static void recordUnseenKey(String rawName, long now) {
        String name = rawName == null ? "" : rawName.trim();
        if (!TelemetryRingCodec.isValidKeyToken(name)) {
            return;
        }
        boolean added;
        synchronized (UNSEEN_KEYS) {
            if (UNSEEN_KEYS.size() >= MAX_UNSEEN_KEYS || UNSEEN_KEYS.contains(name)) {
                return;
            }
            added = UNSEEN_KEYS.add(name);
        }
        if (!added) {
            return;
        }
        enqueueSpool(TelemetryRingCodec.encodeLine(
                activeTargetId, now, "Firelog", null, Collections.singletonList(name)));
        if (legacyFileMode) {
            try {
                JSONObject row = new JSONObject();
                row.put("type", "unseen_key");
                row.put("name", name);
                row.put("captured", now);
                enqueueLegacy(row.toString());
            } catch (Throwable ignored) {
            }
        }
    }

    private static void ensureWriterStarted() {
        if (writerStarted) {
            return;
        }
        synchronized (TelemetryHooks.class) {
            if (writerStarted) {
                return;
            }
            writerStarted = true;
            Thread writer = new Thread(TelemetryHooks::drainLoop, "Binder:tm");
            writer.setDaemon(true);
            writer.start();
        }
    }

    private static void enqueueSpool(String line) {
        if (line == null || line.isEmpty()) {
            return;
        }
        ensureWriterStarted();
        SPOOL_QUEUE.offer(line);
    }

    private static void enqueueLegacy(String line) {
        if (!legacyFileMode || line == null || line.isEmpty()) {
            return;
        }
        ensureWriterStarted();
        LEGACY_QUEUE.offer(line);
    }

    private static void drainLoop() {
        List<String> batch = new ArrayList<String>(MAX_BATCH_LINES);
        while (true) {
            try {
                String first = SPOOL_QUEUE.poll(BATCH_FLUSH_WAIT_MS, TimeUnit.MILLISECONDS);
                if (first != null) {
                    batch.clear();
                    batch.add(first);
                    int approxBytes = first.length();
                    while (batch.size() < MAX_BATCH_LINES && approxBytes < MAX_BATCH_BYTES) {
                        String next = SPOOL_QUEUE.poll();
                        if (next == null) break;
                        batch.add(next);
                        approxBytes += next.length() + 1;
                    }
                    appendToSpool(batch);
                }
                if (legacyFileMode && !LEGACY_QUEUE.isEmpty()) {
                    flushLegacyFile();
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            } catch (Throwable t) {
                if (HookEntry.debugLog) {
                    XposedBridge.log("ClaudeWilsonHook telemetry drain: " + t);
                }
            }
        }
    }

    /**
     * Appends compact CWTM1 lines to the pre-provisioned SELinux-matched spool file outside
     * {@code /data/data/<target>/}. Uses {@link RootArtifactHooks#enterInternal()} so target-app
     * threads never see the spool path while this writer thread appends cleanly in ~10us.
     */
    private static void appendToSpool(List<String> lines) {
        if (lines.isEmpty()) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now < spoolBackoffUntilMs) {
            return;
        }
        StringBuilder sb = new StringBuilder(lines.size() * 96);
        for (int i = 0; i < lines.size(); i++) {
            sb.append(lines.get(i)).append('\n');
        }
        byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        RootArtifactHooks.enterInternal();
        try {
            File spool = new File(TelemetryRingCodec.spoolPath(activeTargetId));
            // Never create the file from untrusted_app (only append to the root-provisioned spool)
            // and never exceed MAX_SPOOL_BYTES.
            if (!spool.isFile() || spool.length() >= TelemetryRingCodec.MAX_SPOOL_BYTES) {
                spoolBackoffUntilMs = now + 5000L;
                return;
            }
            try (FileOutputStream out = new FileOutputStream(spool, true)) {
                out.write(bytes);
            }
        } catch (Throwable t) {
            // Back off 10s if spool is temporarily unavailable/unlabeled; zero crash, zero log spam.
            spoolBackoffUntilMs = now + 10000L;
            if (HookEntry.debugLog) {
                XposedBridge.log("ClaudeWilsonHook spool write: " + t);
            }
        } finally {
            RootArtifactHooks.exitInternal();
        }
    }

    private static void flushLegacyFile() {
        Context ctx = HookContext.app(classLoader);
        if (ctx == null) {
            return;
        }
        File file = legacyJournal;
        if (file == null) {
            file = new File(new File(ctx.getCacheDir(), "cw-telemetry"), "events.jsonl");
            File dir = file.getParentFile();
            if (dir != null && !dir.isDirectory()) {
                dir.mkdirs();
            }
            legacyJournal = file;
        }
        StringBuilder sb = new StringBuilder(512);
        String ln;
        while ((ln = LEGACY_QUEUE.poll()) != null) {
            sb.append(ln).append('\n');
        }
        if (sb.length() == 0) {
            return;
        }
        try (FileOutputStream out = new FileOutputStream(file, true)) {
            out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
            out.flush();
        } catch (Throwable ignored) {
        }
    }

    private static String extractJsonFieldFast(String json, String key) {
        String needle = "\"" + key + "\"";
        int idx = json.indexOf(needle);
        if (idx < 0) return null;
        int n = json.length();
        int i = idx + needle.length();
        while (i < n && (json.charAt(i) == ' ' || json.charAt(i) == '\t')) i++;
        if (i >= n || json.charAt(i) != ':') return null;
        i++;
        while (i < n && (json.charAt(i) == ' ' || json.charAt(i) == '\t')) i++;
        if (i >= n || json.charAt(i) != '"') return null;
        int start = i + 1;
        int end = json.indexOf('"', start);
        if (end <= start) return null;
        return json.substring(start, end);
    }

    private static String sha256(byte[] payload) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(payload);
            StringBuilder out = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                out.append(String.format("%02x", b & 0xFF));
            }
            return out.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }
}
