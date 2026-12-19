package com.walter.claudewilson;

import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * High-speed observation store with in-memory mirror, incremental SQLite {@code _id} watermark,
 * and complete wipe support.
 *
 * <p>Captures ALL queued datatransport events since the last watermark (never just {@code MAX(_id)})
 * with real event timestamps, eliminates redundant per-scan {@code fsync()} stalls, and clears
 * cleanly on ledger wipe, data clean, or target reinstall so stale leaks never resurrect.
 */
final class TelemetryStore {
    private static final String DIR = "telemetry";
    private static final String VERSION = "1";
    private static final long MIN_TOUCH_PERSIST_MS = 60000L;

    private static final java.util.Set<String> TRANSPORT_KEYS = new java.util.HashSet<>(
            java.util.Arrays.asList("country", "locale", "mcc_mnc", "tz-offset",
                    "fingerprint", "net-type", "mobile-subtype", "os-build",
                    "manufacturer", "model", "device", "product", "hardware",
                    "sdk-version", "application_build"));
    private static final java.util.Set<String> HOOK_KEYS = new java.util.HashSet<>(
            java.util.Arrays.asList("engine", "target", "target_pkg", "armed", "selfcheck",
                    "pid", "telemetry", "location", "location_served", "location_last",
                    "wifi", "wifi_scan", "wifi_connection", "ble", "ble_scan", "ble_bonded",
                    "sensors", "sensor_events", "webview"));

    private static final ConcurrentHashMap<String, Map<String, Entry>> MEM_CACHE =
            new ConcurrentHashMap<String, Map<String, Entry>>();
    private static final ConcurrentHashMap<String, Long> LAST_EVENT_ID =
            new ConcurrentHashMap<String, Long>();

    static final class Entry {
        final String value;
        final long firstSeen;
        final long lastSeen;
        final int count;
        final String source;

        Entry(String value, long firstSeen, long lastSeen, int count, String source) {
            this.value = value;
            this.firstSeen = firstSeen;
            this.lastSeen = lastSeen;
            this.count = count;
            this.source = source;
        }
    }

    private TelemetryStore() {
    }

    /** Completely clears all persisted and in-memory telemetry caches for {@code target}. */
    static synchronized void clear(Context context, String target) {
        if (target == null || target.isEmpty()) {
            return;
        }
        String key = safe(target);
        MEM_CACHE.remove(key);
        LAST_EVENT_ID.remove(key);
        if (context == null) {
            return;
        }
        File d = dir(context, target);
        deleteQuiet(new File(d, "latest.json"));
        deleteQuiet(new File(d, "latest.json.tmp"));
        deleteQuiet(new File(d, "history.jsonl"));
        deleteQuiet(new File(d, "unseen_keys.json"));
        deleteQuiet(new File(d, "unseen_keys.json.tmp"));
    }

    private static void deleteQuiet(File f) {
        try {
            if (f != null && f.exists()) {
                f.delete();
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Reads ALL queued rows from the target's datatransport SQLite DB with incremental {@code _id}
     * watermarking (capturing every event since the previous scan, with real event timestamps).
     */
    static synchronized boolean ingestDatabase(Context context, String target, String pkg) {
        if (context == null || target == null || pkg == null
                || !com.walter.claudewilson.model.ShellQuote.packageName(pkg)) {
            return false;
        }
        File dir = new File(context.getCacheDir(), "cw-db");
        if (!dir.isDirectory() && !dir.mkdirs()) {
            return false;
        }
        File db = new File(dir, "transport.db");
        File wal = new File(dir, "transport.db-wal");
        File shm = new File(dir, "transport.db-shm");
        String rel = "/data/data/" + pkg + "/databases/com.google.android.datatransport.events";
        String cmd = "B=\"/proc/1/root" + rel + "\"; [ -f \"$B\" ] || B=\"" + rel + "\"; "
                + "cp -f \"$B\" " + db.getAbsolutePath() + " 2>/dev/null; "
                + "cp -f \"$B-wal\" " + wal.getAbsolutePath() + " 2>/dev/null; "
                + "cp -f \"$B-shm\" " + shm.getAbsolutePath() + " 2>/dev/null; "
                + "chmod 644 " + db.getAbsolutePath() + " " + wal.getAbsolutePath() + " "
                + shm.getAbsolutePath() + " 2>/dev/null; true";
        RootShell.run(cmd, 1024);
        if (!db.isFile()) {
            return false;
        }
        Map<String, String> latestFields = new LinkedHashMap<String, String>();
        List<LedgerDb.ObsEntry> ledgerBatch = new ArrayList<LedgerDb.ObsEntry>();
        java.util.Set<String> unseen = new java.util.LinkedHashSet<String>();
        String tKey = safe(target);
        Long prevIdObj = LAST_EVENT_ID.get(tKey);
        long prevId = prevIdObj == null ? 0L : prevIdObj.longValue();
        long maxSeenId = prevId;
        boolean sqlQueried = false;
        SQLiteDatabase database = null;
        Cursor cursor = null;
        try {
            database = SQLiteDatabase.openDatabase(db.getAbsolutePath(), null,
                    SQLiteDatabase.OPEN_READONLY);
            // Detect DB recreation / reset (e.g. after reinstall or clear) where MAX(_id) dropped.
            Cursor maxC = database.rawQuery("SELECT MAX(_id) FROM events", null);
            try {
                if (maxC.moveToFirst() && !maxC.isNull(0)) {
                    long curMax = maxC.getLong(0);
                    if (curMax < prevId) {
                        prevId = 0L;
                    }
                    maxSeenId = curMax;
                }
            } finally {
                maxC.close();
            }
            cursor = database.rawQuery(
                    "SELECT e._id, e.timestamp_ms, m.name, m.value FROM event_metadata m "
                            + "JOIN events e ON e._id = m.event_id "
                            + "WHERE e._id > ? ORDER BY e._id ASC",
                    new String[]{String.valueOf(prevId)});
            long fallbackNow = System.currentTimeMillis();
            while (cursor.moveToNext()) {
                long eid = cursor.getLong(0);
                if (eid > maxSeenId) maxSeenId = eid;
                long ts = cursor.isNull(1) ? fallbackNow : cursor.getLong(1);
                if (ts <= 0L) ts = fallbackNow;
                String name = cursor.isNull(2) ? null : cursor.getString(2);
                String value = cursor.isNull(3) ? null : cursor.getString(3);
                String norm = normalize(name);
                if (norm == null || norm.isEmpty()) {
                    continue;
                }
                if (allowed(norm)) {
                    if (value != null && !value.trim().isEmpty()) {
                        String trimmed = value.trim();
                        latestFields.put(norm, trimmed);
                        String canon = LedgerIngestor.canonicalTelemetryKey(norm);
                        if (canon != null) {
                            ledgerBatch.add(new LedgerDb.ObsEntry(canon, trimmed, "Firelog", ts));
                        }
                    }
                } else if (validUnseenKey(norm)) {
                    unseen.add(norm);
                }
            }
            if (maxSeenId > 0L) {
                LAST_EVENT_ID.put(tKey, Long.valueOf(maxSeenId));
            }
            sqlQueried = true;
        } catch (Throwable ignored) {
        } finally {
            if (cursor != null) {
                cursor.close();
            }
            if (database != null) {
                database.close();
            }
        }
        // Only fall back to printable scan when SQLite itself failed to open/query; never scrape
        // freed/deleted SQLite pages after a valid 0-row query (those contain old ghost values).
        if (!sqlQueried && latestFields.isEmpty() && prevId == 0L) {
            latestFields.putAll(printableFields(db));
        }
        db.delete();
        wal.delete();
        shm.delete();
        if (!ledgerBatch.isEmpty()) {
            updateLocalStoreOnly(context, target, latestFields, "target-db");
            LedgerIngestor.ingestBatchEntries(context, target, Dashboard.activeUserId(),
                    ledgerBatch);
        } else if (!latestFields.isEmpty()) {
            ingest(context, target, latestFields, "target-db");
        }
        if (!unseen.isEmpty()) {
            recordUnseenKeys(context, target, unseen);
        }
        return sqlQueried;
    }

    private static Map<String, String> printableFields(File file) {
        Map<String, String> out = new LinkedHashMap<>();
        try {
            byte[] bytes = Files.readAllBytes(file.toPath());
            StringBuilder run = new StringBuilder();
            for (byte b : bytes) {
                int value = b & 0xFF;
                if (value >= 0x20 && value < 0x7F) {
                    run.append((char) value);
                } else {
                    parseRun(run.toString(), out);
                    run.setLength(0);
                }
            }
            parseRun(run.toString(), out);
        } catch (Throwable ignored) {
        }
        return out;
    }

    private static void parseRun(String line, Map<String, String> out) {
        if (line.length() < 6) {
            return;
        }
        String[] keys = {"country", "locale", "mcc_mnc", "tz-offset", "fingerprint",
                "net-type", "mobile-subtype", "os-build", "os-uild", "manufacturer",
                "model", "device", "product", "hardware", "sdk-version", "application_build"};
        for (String key : keys) {
            if (line.startsWith(key) && line.length() > key.length()) {
                String canonical = "os-uild".equals(key) ? "os-build" : key;
                String value = line.substring(key.length()).trim();
                if (!value.isEmpty() && allowed(canonical)) {
                    out.put(canonical, value);
                }
                return;
            }
        }
    }

    static synchronized Map<String, Entry> read(Context context, String target) {
        if (target == null || target.isEmpty()) {
            return new LinkedHashMap<>();
        }
        String key = safe(target);
        Map<String, Entry> cached = MEM_CACHE.get(key);
        if (cached != null) {
            return new LinkedHashMap<>(cached);
        }
        Map<String, Entry> out = new LinkedHashMap<>();
        if (context == null) {
            return out;
        }
        File file = file(context, target);
        if (!file.isFile()) {
            MEM_CACHE.put(key, out);
            return new LinkedHashMap<>(out);
        }
        try {
            JSONObject root = new JSONObject(readText(file));
            JSONObject fields = root.optJSONObject("fields");
            if (fields == null) {
                MEM_CACHE.put(key, out);
                return new LinkedHashMap<>(out);
            }
            java.util.Iterator<String> it = fields.keys();
            while (it.hasNext()) {
                String k = it.next();
                if (!allowed(k)) {
                    continue;
                }
                JSONObject value = fields.optJSONObject(k);
                if (value == null) {
                    continue;
                }
                out.put(k, new Entry(value.optString("v", ""),
                        value.optLong("first", 0L), value.optLong("last", 0L),
                        value.optInt("count", 1), value.optString("source", "")));
            }
        } catch (Throwable ignored) {
        }
        MEM_CACHE.put(key, out);
        return new LinkedHashMap<>(out);
    }

    static synchronized void ingest(Context context, String target,
            Map<String, String> fields, String source) {
        if (context == null || target == null || fields == null || fields.isEmpty()) {
            return;
        }
        boolean changed = updateLocalStoreOnly(context, target, fields, source);
        if (changed) {
            LedgerIngestor.ingestTelemetryFields(context, target, Dashboard.activeUserId(),
                    fields, source);
        }
    }

    /** Updates in-memory + on-disk latest.json only when values actually changed or touch aged. */
    private static boolean updateLocalStoreOnly(Context context, String target,
            Map<String, String> fields, String source) {
        Map<String, Entry> current = read(context, target);
        long now = System.currentTimeMillis();
        boolean dirty = false;
        boolean valueChanged = false;
        for (Map.Entry<String, String> field : fields.entrySet()) {
            String key = normalize(field.getKey());
            String value = field.getValue();
            if (key == null || value == null || value.isEmpty() || !allowed(key)) {
                continue;
            }
            Entry old = current.get(key);
            if (old != null && old.value.equals(value)) {
                if ((now - old.lastSeen) >= MIN_TOUCH_PERSIST_MS) {
                    current.put(key, new Entry(value, old.firstSeen, now, old.count + 1, source));
                    dirty = true;
                }
            } else {
                current.put(key, new Entry(value, now, now, 1, source));
                appendHistory(context, target, key, value, source, now);
                dirty = true;
                valueChanged = true;
            }
        }
        if (dirty) {
            MEM_CACHE.put(safe(target), new LinkedHashMap<>(current));
            write(context, target, current);
        }
        return dirty || valueChanged;
    }

    /** Parse the target-process JSONL journal written by legacy debugTelemetry mode. */
    static synchronized void ingestJournal(Context context, String target, String text) {
        if (context == null || target == null || text == null || text.isEmpty()) {
            return;
        }
        Map<String, String> fields = new LinkedHashMap<>();
        java.util.Set<String> unseen = new java.util.LinkedHashSet<>();
        for (String line : text.split("\\n")) {
            String row = line.trim();
            if (row.isEmpty()) {
                continue;
            }
            try {
                JSONObject object = new JSONObject(row);
                String type = object.optString("type", "");
                if ("unseen_key".equals(type)) {
                    String name = normalize(object.optString("name", ""));
                    if (name != null && !allowed(name) && validUnseenKey(name)) {
                        unseen.add(name);
                    }
                    continue;
                }
                if (!"meta".equals(type)) {
                    continue;
                }
                String name = normalize(object.optString("name", ""));
                String value = object.optString("value", "");
                if (name != null && !value.isEmpty()) {
                    fields.put(name, value);
                }
            } catch (Throwable ignored) {
            }
        }
        ingest(context, target, fields, "hook-journal");
        if (!unseen.isEmpty()) {
            recordUnseenKeys(context, target, unseen);
        }
    }

    /** Returns passively discovered unseen Firelog metadata key names (never values). */
    static synchronized java.util.List<String> unseenKeys(Context context, String target) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (context == null || target == null) {
            return out;
        }
        File file = unseenFile(context, target);
        if (!file.isFile()) {
            return out;
        }
        try {
            JSONObject root = new JSONObject(readText(file));
            org.json.JSONArray arr = root.optJSONArray("keys");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    String key = normalize(arr.optString(i, ""));
                    if (key != null && !allowed(key) && validUnseenKey(key) && !out.contains(key)) {
                        out.add(key);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        java.util.Collections.sort(out);
        return out;
    }

    static synchronized void recordUnseenKeys(Context context, String target,
            java.util.Collection<String> keys) {
        if (context == null || target == null || keys == null || keys.isEmpty()) {
            return;
        }
        java.util.TreeSet<String> merged = new java.util.TreeSet<>(unseenKeys(context, target));
        int before = merged.size();
        for (String raw : keys) {
            if (merged.size() >= 128) {
                break;
            }
            String key = normalize(raw);
            if (key != null && !allowed(key) && validUnseenKey(key)) {
                merged.add(key);
            }
        }
        if (merged.size() == before) {
            return;
        }
        try {
            File file = unseenFile(context, target);
            File dir = file.getParentFile();
            if (dir != null && !dir.isDirectory() && !dir.mkdirs()) {
                return;
            }
            org.json.JSONArray arr = new org.json.JSONArray();
            for (String key : merged) {
                arr.put(key);
            }
            JSONObject root = new JSONObject();
            root.put("version", VERSION);
            root.put("keys", arr);
            File temp = new File(file.getPath() + ".tmp");
            try (FileOutputStream out = new FileOutputStream(temp)) {
                out.write(root.toString().getBytes(StandardCharsets.UTF_8));
            }
            if (!temp.renameTo(file)) {
                Files.copy(temp.toPath(), file.toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                temp.delete();
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean validUnseenKey(String key) {
        if (key == null || key.isEmpty() || key.length() > 64) {
            return false;
        }
        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '_' || c == '.' || c == ':' || c == '/' || c == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static File unseenFile(Context context, String target) {
        return new File(dir(context, target), "unseen_keys.json");
    }

    static String latest(Map<String, Entry> entries, String key) {
        Entry entry = entries.get(normalize(key));
        return entry == null ? null : entry.value;
    }

    static long lastSeen(Map<String, Entry> entries, String key) {
        Entry entry = entries.get(normalize(key));
        return entry == null ? 0L : entry.lastSeen;
    }

    private static String normalize(String key) {
        if (key == null) {
            return null;
        }
        String value = key.trim();
        if ("os-uild".equals(value)) {
            return "os-build";
        }
        return value;
    }

    private static boolean allowed(String key) {
        if (TRANSPORT_KEYS.contains(key) || key.startsWith("cookie.")) {
            return true;
        }
        if (key.startsWith("hook.")) {
            return HOOK_KEYS.contains(key.substring("hook.".length()));
        }
        return false;
    }

    private static void write(Context context, String target, Map<String, Entry> entries) {
        try {
            File file = file(context, target);
            File dir = file.getParentFile();
            if (dir != null && !dir.isDirectory() && !dir.mkdirs()) {
                return;
            }
            JSONObject fields = new JSONObject();
            for (Map.Entry<String, Entry> item : entries.entrySet()) {
                Entry entry = item.getValue();
                JSONObject value = new JSONObject();
                value.put("v", entry.value);
                value.put("first", entry.firstSeen);
                value.put("last", entry.lastSeen);
                value.put("count", entry.count);
                value.put("source", entry.source);
                fields.put(item.getKey(), value);
            }
            JSONObject root = new JSONObject();
            root.put("version", VERSION);
            root.put("fields", fields);
            File temp = new File(file.getPath() + ".tmp");
            try (FileOutputStream out = new FileOutputStream(temp)) {
                out.write(root.toString().getBytes(StandardCharsets.UTF_8));
            }
            if (!temp.renameTo(file)) {
                Files.copy(temp.toPath(), file.toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                temp.delete();
            }
        } catch (Throwable ignored) {
        }
    }

    private static void appendHistory(Context context, String target, String key,
            String value, String source, long now) {
        try {
            File file = new File(dir(context, target), "history.jsonl");
            JSONObject row = new JSONObject();
            row.put("t", now);
            row.put("k", key);
            row.put("v", value);
            row.put("s", source);
            try (FileOutputStream out = new FileOutputStream(file, true)) {
                out.write((row + "\n").getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable ignored) {
        }
    }

    private static File dir(Context context, String target) {
        return new File(new File(context.getFilesDir(), DIR), safe(target));
    }

    private static File file(Context context, String target) {
        return new File(dir(context, target), "latest.json");
    }

    private static String safe(String target) {
        return target.replaceAll("[^A-Za-z0-9_.-]", "_");
    }

    private static String readText(File file) throws IOException {
        return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
    }
}
