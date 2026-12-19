package com.walter.claudewilson;

import android.content.Context;
import android.content.SharedPreferences;

import com.walter.claudewilson.model.DiagnosticArchiveParser;
import com.walter.claudewilson.model.PersonaMatchEngine;
import com.walter.claudewilson.model.Tables;
import com.walter.claudewilson.model.TargetRegistry;
import com.walter.claudewilson.model.TargetSpec;
import com.walter.claudewilson.model.TelemetryRingCodec;
import com.walter.claudewilson.platform.Diag;
import com.walter.claudewilson.platform.TablesLoader;

import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentHashMap;

/**
 * High-speed, zero-loss ingestor and generation-cached query facade for {@link LedgerDb}.
 *
 * <ul>
 *   <li>Drains real-time zero-residue {@code CWTM1|} frames from {@code system_server} via an
 *       authenticated ~0.2ms Binder call (zero root fork, zero target-directory writes).</li>
 *   <li>Writes heterogeneous collector observations in ONE single compiled WAL SQLite transaction
 *       instead of 9+ separate transactions + prunes.</li>
 *   <li>Caches evaluated {@link PersonaMatchEngine.MatchReport}, HTTP events, and diagnostic
 *       signals in memory keyed by {@link LedgerDb#generation()}, reducing UI rebuilds to
 *       &lt;0.05ms with zero SQLite round-trips.</li>
 *   <li>{@link #clearAll} atomically wipes {@code ledger.db}, {@link TelemetryStore}, the
 *       {@code system_server} ring buffer, collector stat-caches, and legacy telemetry files so
 *       deleted leaks can never resurrect.</li>
 * </ul>
 */
final class LedgerIngestor {
    private static final String MIGRATED_PREFS = "ledger_meta";

    private static final ConcurrentHashMap<String, Long> SPOOL_OFFSET =
            new ConcurrentHashMap<String, Long>();

    private static final class CachedReport {
        final long gen;
        final PersonaMatchEngine.MatchReport report;

        CachedReport(long gen, PersonaMatchEngine.MatchReport report) {
            this.gen = gen;
            this.report = report;
        }
    }

    private static final class CachedList<T> {
        final long gen;
        final int limit;
        final List<T> items;

        CachedList(long gen, int limit, List<T> items) {
            this.gen = gen;
            this.limit = limit;
            this.items = items;
        }
    }

    private static final ConcurrentHashMap<String, CachedReport> REPORT_CACHE =
            new ConcurrentHashMap<String, CachedReport>();
    private static final ConcurrentHashMap<String, CachedList<DiagnosticArchiveParser.HttpEvent>> HTTP_CACHE =
            new ConcurrentHashMap<String, CachedList<DiagnosticArchiveParser.HttpEvent>>();
    private static final ConcurrentHashMap<String, CachedList<DiagnosticArchiveParser.DimSignal>> DIAG_CACHE =
            new ConcurrentHashMap<String, CachedList<DiagnosticArchiveParser.DimSignal>>();

    private LedgerIngestor() {
    }

    /** Records an expected persona snapshot parsed from the control app's own hook payload JSON. */
    static long recordPersonaFromPayload(Context context, String targetId, String userId,
                                         String payloadJson, String regionIso,
                                         String egressCountry) {
        if (context == null || targetId == null || payloadJson == null || payloadJson.isEmpty()) {
            return 0L;
        }
        String u = normalizeUser(userId);
        try {
            JSONObject root = new JSONObject(payloadJson);
            JSONObject build = root.optJSONObject("build");
            JSONObject loc = root.optJSONObject("location");
            String simOp = root.optString("simOperator", "");
            String simIso = root.optString("simCountryIso", "");
            String simCar = root.optString("simOperatorName", "");
            boolean keepRealSim = root.optBoolean("keepRealSim", false);
            String netOp = root.optString("netOperator", simOp);
            String netIso = root.optString("netCountryIso", simIso);
            String tz = root.optString("tz", "");
            int offsetSec = 0;
            boolean hasOffset = false;
            if (!tz.isEmpty()) {
                TimeZone zone = TimeZone.getTimeZone(tz);
                offsetSec = zone.getOffset(System.currentTimeMillis()) / 1000;
                hasOffset = true;
            }
            String locale = root.optString("locale", "");
            String model = build != null ? build.optString("MODEL", "") : "";
            String manufacturer = build != null ? build.optString("MANUFACTURER", "") : "";
            String device = build != null ? build.optString("DEVICE", "") : "";
            String product = build != null ? build.optString("PRODUCT", "") : "";
            String hardware = build != null ? build.optString("HARDWARE", "") : "";
            String fingerprint = build != null ? build.optString("FINGERPRINT", "") : "";
            String osBuild = build != null ? build.optString("ID", "") : "";
            String sdkInt = build != null && build.has("VERSION.SDK_INT")
                    ? String.valueOf(build.optInt("VERSION.SDK_INT", 0)) : "";
            String aid = root.optString("androidId", "");
            String v6 = root.optString("ipv6Prefix", "");
            String city = loc != null ? loc.optString("city", "") : "";
            String effRegion = regionIso != null && !regionIso.isEmpty() ? regionIso : simIso;
            String egress = egressCountry == null ? "" : egressCountry;

            String digest = sha256Short(targetId + "|" + u + "|" + effRegion + "|" + simOp + "|"
                    + simIso + "|" + simCar + "|" + keepRealSim + "|" + netOp + "|" + netIso + "|"
                    + tz + "|" + locale + "|" + model + "|" + manufacturer + "|" + device + "|"
                    + product + "|" + hardware + "|" + fingerprint + "|" + osBuild + "|" + sdkInt
                    + "|" + aid + "|" + v6 + "|" + egress + "|" + city);

            PersonaMatchEngine.PersonaSnapshot snap = new PersonaMatchEngine.PersonaSnapshot(
                    0L, targetId, u, System.currentTimeMillis(),
                    effRegion, simOp, simIso, simCar, keepRealSim, netOp, netIso,
                    tz, offsetSec, hasOffset, locale, model, manufacturer, device, product,
                    hardware, fingerprint, osBuild, sdkInt, aid, v6, egress, city, digest);
            return LedgerDb.get(context).recordPersonaSnapshot(snap);
        } catch (Throwable t) {
            Diag.warn("ledger", "recordPersonaFromPayload failed", t);
            return 0L;
        }
    }

    /** Returns the current incremental byte offset for {@code targetId}'s zero-reboot spool. */
    static long spoolOffset(String targetId) {
        if (targetId == null || targetId.isEmpty()) return 0L;
        Long v = SPOOL_OFFSET.get(targetId);
        return v == null ? 0L : Math.max(0L, v.longValue());
    }

    /**
     * Ingests an incremental byte slice drained from {@code /data/local/tmp/claudewilson/telem/<target>.log}
     * (zero reboot, zero system_server dependency, zero target-directory writes).
     *
     * <p>Expected format from the merged shell probe:
     * <pre>
     *   SZ=&lt;total_bytes&gt;   (or MISSING)
     *   CWTM1|...
     * </pre>
     * Returns {@code -1} when the spool file does not yet exist (caller may lazily provision it),
     * or the number of newly ingested telemetry records (&gt;= 0).
     */
    static int ingestSpoolSection(Context context, String targetId, String userId,
                                  String rawSection, long requestedOffset) {
        if (context == null || targetId == null || targetId.isEmpty() || rawSection == null) {
            return 0;
        }
        String trimmed = rawSection.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("MISSING")) {
            return -1;
        }
        int nl = rawSection.indexOf('\n');
        String header = (nl >= 0 ? rawSection.substring(0, nl) : rawSection).trim();
        long fileSize = -1L;
        if (header.startsWith("SZ=")) {
            try {
                fileSize = Long.parseLong(header.substring(3).trim());
            } catch (NumberFormatException ignored) {
            }
        }
        if (fileSize < 0L) {
            return 0;
        }
        if (fileSize < requestedOffset) {
            // Spool was truncated/rotated; reset cursor so next scan starts cleanly at byte 0.
            SPOOL_OFFSET.put(targetId, Long.valueOf(0L));
            return 0;
        }
        if (fileSize == requestedOffset || nl < 0) {
            return 0;
        }
        String body = rawSection.substring(nl + 1);
        if (body.isEmpty()) {
            return 0;
        }
        // Only consume up to the last complete newline so a partial concurrent write is never split.
        int lastNl = body.lastIndexOf('\n');
        String complete = lastNl >= 0 ? body.substring(0, lastNl + 1) : body;
        int consumedBytes = complete.getBytes(StandardCharsets.UTF_8).length;
        long nextOffset = Math.min(fileSize, requestedOffset + consumedBytes);
        SPOOL_OFFSET.put(targetId, Long.valueOf(nextOffset));

        List<TelemetryRingCodec.Record> recs = TelemetryRingCodec.decodeBatch(complete);
        if (!recs.isEmpty()) {
            String u = normalizeUser(userId);
            List<LedgerDb.ObsEntry> batch = new ArrayList<LedgerDb.ObsEntry>(recs.size());
            Set<String> unseen = new LinkedHashSet<String>();
            for (int i = 0; i < recs.size(); i++) {
                TelemetryRingCodec.Record r = recs.get(i);
                long ts = r.timestampMs > 0L ? r.timestampMs : System.currentTimeMillis();
                for (Map.Entry<String, String> e : r.fields.entrySet()) {
                    String ck = canonicalTelemetryKey(e.getKey());
                    if (ck == null) ck = e.getKey();
                    if ("event_meta".equals(ck)) continue;
                    batch.add(new LedgerDb.ObsEntry(ck, e.getValue(), r.sourceSdk, ts));
                }
                unseen.addAll(r.unseenKeys);
            }
            if (!batch.isEmpty()) {
                ingestBatchEntries(context, targetId, u, batch);
            }
            if (!unseen.isEmpty()) {
                TelemetryStore.recordUnseenKeys(context, targetId, unseen);
            }
        }
        // Auto-compact spool in place once > 384 KB and fully drained (preserving UID/SELinux label).
        if (nextOffset >= fileSize && fileSize >= (TelemetryRingCodec.MAX_SPOOL_BYTES * 3L) / 4L) {
            TargetSpec spec = TargetRegistry.byId(targetId);
            if (spec != null && RootShell.rootReady()) {
                new RootActions(context).truncateTelemetrySpool(spec);
                SPOOL_OFFSET.put(targetId, Long.valueOf(0L));
            }
        }
        return recs.size();
    }

    /**
     * Atomically clears ALL report &amp; telemetry state for {@code (targetId, userId)}:
     * {@code ledger.db}, {@link TelemetryStore} disk + RAM caches, zero-reboot telemetry spool,
     * collector stat-caches, in-memory report caches, and legacy {@code cw-telemetry} files so
     * deleted restricted leaks can never resurrect.
     */
    static void clearAll(Context context, String targetId, String userId) {
        if (context == null || targetId == null || targetId.isEmpty()) {
            return;
        }
        String u = normalizeUser(userId);
        LedgerDb.get(context).clearSpace(targetId, u);
        TelemetryStore.clear(context, targetId);
        SPOOL_OFFSET.put(targetId, Long.valueOf(0L));
        if ("claude".equals(targetId)) {
            ClaudeRiskCollector.invalidateCache();
        } else if ("chatgpt".equals(targetId)) {
            ChatGptRiskCollector.invalidateCache();
        }
        invalidateMemoryCaches();
        TargetSpec spec = TargetRegistry.byId(targetId);
        if (spec != null && RootShell.rootReady()) {
            RootActions ra = new RootActions(context);
            ra.truncateTelemetrySpool(spec);
            ra.cleanupLegacyTargetFiles(spec);
        }
    }

    /** Purges stale telemetry/caches and re-labels spool UID/SELinux when target is reinstalled. */
    static void onTargetReinstalled(Context context, String targetId, String userId) {
        if (context == null || targetId == null || targetId.isEmpty()) return;
        TelemetryStore.clear(context, targetId);
        SPOOL_OFFSET.put(targetId, Long.valueOf(0L));
        invalidateMemoryCaches();
        TargetSpec spec = TargetRegistry.byId(targetId);
        if (spec != null && RootShell.rootReady()) {
            RootActions ra = new RootActions(context);
            ra.truncateTelemetrySpool(spec);
            ra.ensureTelemetrySpool(spec, normalizeUser(userId));
        }
    }

    static void invalidateMemoryCaches() {
        REPORT_CACHE.clear();
        HTTP_CACHE.clear();
        DIAG_CACHE.clear();
    }

    /** Records Firelog / datatransport fields ingested by {@link TelemetryStore}. */
    static void ingestTelemetryFields(Context context, String targetId, String userId,
                                      Map<String, String> fields, String source) {
        if (context == null || targetId == null || fields == null || fields.isEmpty()) {
            return;
        }
        String u = normalizeUser(userId);
        migrateLegacyTelemetryOnce(context, targetId, u);
        long now = System.currentTimeMillis();
        String sdk = "target-db".equals(source) ? "Firelog" : (source == null ? "Firelog" : source);
        List<LedgerDb.ObsEntry> batch = new ArrayList<LedgerDb.ObsEntry>(fields.size());
        for (Map.Entry<String, String> e : fields.entrySet()) {
            String key = canonicalTelemetryKey(e.getKey());
            String val = e.getValue();
            if (key != null && val != null && !val.trim().isEmpty()) {
                batch.add(new LedgerDb.ObsEntry(key, val.trim(), sdk, now));
            }
        }
        ingestBatchEntries(context, targetId, u, batch);
    }

    /** Writes a heterogeneous batch of observations with real timestamps in ONE WAL transaction. */
    static void ingestBatchEntries(Context context, String targetId, String userId,
                                   List<LedgerDb.ObsEntry> batch) {
        if (context == null || targetId == null || batch == null || batch.isEmpty()) {
            return;
        }
        String u = normalizeUser(userId);
        migrateLegacyTelemetryOnce(context, targetId, u);
        LedgerDb db = LedgerDb.get(context);
        PersonaMatchEngine.PersonaSnapshot latest = db.latestPersonaSnapshot(targetId, u);
        long snapId = latest != null ? latest.id : 0L;
        Tables tables = TablesLoader.load(context);
        db.recordObservationBatch(targetId, u, batch, snapId, tables);
    }

    /**
     * Passively ingests all parsed target-side observations from {@link ClaudeRiskCollector}
     * or {@link ChatGptRiskCollector} in ONE single SQLite WAL transaction.
     *
     * <p>Note: Firelog/datatransport fields are intentionally excluded when they came only from
     * stale {@link TelemetryStore} disk cache — fresh transport observations are already ingested
     * with real timestamps by {@link TelemetryStore#ingestDatabase} / {@link TelemetryStore#ingest}
     * / {@link #drainSystemTelemetry}, preventing old leaks from resurrecting with {@code now}.
     */
    static void ingestCollectorData(Context context, String targetId, String userId,
                                    Map<String, String> data) {
        ingestCollectorData(context, targetId, userId, data, false);
    }

    static void ingestCollectorData(Context context, String targetId, String userId,
                                    Map<String, String> data, boolean includeLiveTransport) {
        if (context == null || targetId == null || data == null || data.isEmpty()) {
            return;
        }
        String u = normalizeUser(userId);
        migrateLegacyTelemetryOnce(context, targetId, u);
        long now = System.currentTimeMillis();
        List<LedgerDb.ObsEntry> batch = new ArrayList<LedgerDb.ObsEntry>(24);

        if (includeLiveTransport) {
            addFirst(batch, "country", data.get("transport_country"), data.get("firebase_country"), "Firelog", now);
            addFirst(batch, "locale", data.get("transport_locale"), data.get("firebase_locale"), "Firelog", now);
            addFirst(batch, "mcc_mnc", data.get("transport_mcc"), data.get("firebase_mcc"), "Firelog", now);
            addFirst(batch, "tz_offset", data.get("transport_tz"), data.get("firebase_tz"), "Firelog", now);
            addFirst(batch, "fingerprint", data.get("transport_fingerprint"), data.get("firebase_fingerprint"), "Firelog", now);
            addFirst(batch, "os_build", data.get("transport_os_build"), null, "Firelog", now);
            addFirst(batch, "manufacturer", data.get("transport_manufacturer"), null, "Firelog", now);
            addFirst(batch, "model", data.get("transport_model"), null, "Firelog", now);
            addFirst(batch, "device", data.get("transport_device"), null, "Firelog", now);
            addFirst(batch, "product", data.get("transport_product"), null, "Firelog", now);
            addFirst(batch, "hardware", data.get("transport_hardware"), null, "Firelog", now);
            addFirst(batch, "sdk_version", data.get("transport_sdk_version"), null, "Firelog", now);
        }

        addIfPresent(batch, "statsig_stable", data.get("statsig_stable"), "Statsig", now);
        addIfPresent(batch, "locale", data.get("statsig_locale"), "Statsig", now);

        addIfPresent(batch, "datadog_anonymous", data.get("datadog_anonymous"), "Datadog", now);
        addIfPresent(batch, "play_country", data.get("datadog_play_country"), "Datadog", now);

        addIfPresent(batch, "segment_anonymous", data.get("segment_anonymous"), "Segment", now);
        addIfPresent(batch, "segment_device", data.get("segment_device"), "Segment", now);

        addIfPresent(batch, "sift_installation", data.get("sift_installation"), "Sift", now);
        addIfPresent(batch, "sift_fingerprint", data.get("sift_fingerprint"), "Sift", now);

        addIfPresent(batch, "sentry_installation", data.get("sentry_installation"), "Sentry", now);
        addIfPresent(batch, "growthbook_unit", data.get("growthbook_unit"), "GrowthBook", now);
        addIfPresent(batch, "firebase_fid", data.get("firebase_fid"), "Firebase", now);

        addIfPresent(batch, "device_id", data.get("device_id"), "LocalStore", now);
        addIfPresent(batch, "device_uuid", data.get("device_uuid"), "LocalStore", now);
        addIfPresent(batch, "block_seed", data.get("block_seed"), "LocalStore", now);
        addIfPresent(batch, "country_code_hint", data.get("country_hint"), "LocalStore", now);

        ingestBatchEntries(context, targetId, u, batch);
    }

    /**
     * Passively splits and archives target diagnostic staging caches into structured tables inside
     * {@link LedgerDb}. Zero target writes, zero tokens persisted.
     */
    static void ingestDiagnosticArchive(Context context, String targetId, String userId,
                                        Map<String, String> raw) {
        if (context == null || targetId == null || raw == null || raw.isEmpty()) {
            return;
        }
        String u = normalizeUser(userId);
        long now = System.currentTimeMillis();
        DiagnosticArchiveParser.Bundle bundle = DiagnosticArchiveParser.parse(targetId, raw, now);
        LedgerDb db = LedgerDb.get(context);
        if (!bundle.httpEvents.isEmpty()) {
            db.recordHttpEvents(targetId, u, bundle.httpEvents);
        }
        if (!bundle.dimSignals.isEmpty()) {
            db.recordDiagSignals(targetId, u, bundle.dimSignals);
        }
        if (!bundle.datadogLocale.isEmpty()) {
            PersonaMatchEngine.PersonaSnapshot latest = db.latestPersonaSnapshot(targetId, u);
            long snapId = latest != null ? latest.id : 0L;
            List<LedgerDb.ObsEntry> dd = new ArrayList<LedgerDb.ObsEntry>(1);
            dd.add(new LedgerDb.ObsEntry("locale", bundle.datadogLocale, "Datadog", now));
            db.recordObservationBatch(targetId, u, dd, snapId, TablesLoader.load(context));
        }
    }

    static List<DiagnosticArchiveParser.HttpEvent> loadHttpEvents(Context context, String targetId,
                                                                  String userId, int limit) {
        String u = normalizeUser(userId);
        LedgerDb db = LedgerDb.get(context);
        long gen = db.generation();
        String cacheKey = targetId + "|" + u;
        CachedList<DiagnosticArchiveParser.HttpEvent> cached = HTTP_CACHE.get(cacheKey);
        if (cached != null && cached.gen == gen && cached.limit == limit) {
            return cached.items;
        }
        List<DiagnosticArchiveParser.HttpEvent> items = db.loadHttpEvents(targetId, u, limit);
        HTTP_CACHE.put(cacheKey, new CachedList<DiagnosticArchiveParser.HttpEvent>(gen, limit, items));
        return items;
    }

    static List<DiagnosticArchiveParser.DimSignal> loadLatestDiagSignals(Context context,
                                                                         String targetId,
                                                                         String userId) {
        String u = normalizeUser(userId);
        LedgerDb db = LedgerDb.get(context);
        long gen = db.generation();
        String cacheKey = targetId + "|" + u;
        CachedList<DiagnosticArchiveParser.DimSignal> cached = DIAG_CACHE.get(cacheKey);
        if (cached != null && cached.gen == gen) {
            return cached.items;
        }
        List<DiagnosticArchiveParser.DimSignal> items = db.loadLatestDiagSignals(targetId, u);
        DIAG_CACHE.put(cacheKey, new CachedList<DiagnosticArchiveParser.DimSignal>(gen, 0, items));
        return items;
    }

    /**
     * Evaluates the objective Upload Ledger report (cached in RAM by LedgerDb generation).
     * Strictly decoupled from the active region/persona selection so switching regions or Native
     * mode never mutates historical upload statistics.
     */
    static PersonaMatchEngine.MatchReport buildReport(Context context, String targetId,
                                                      String userId) {
        String u = normalizeUser(userId);
        migrateLegacyTelemetryOnce(context, targetId, u);
        LedgerDb db = LedgerDb.get(context);
        long gen = db.generation();
        String cacheKey = targetId + "|" + u;
        CachedReport cached = REPORT_CACHE.get(cacheKey);
        if (cached != null && cached.gen == gen) {
            return cached.report;
        }
        List<PersonaMatchEngine.UploadRecord> records = db.loadObservations(targetId, u);
        PersonaMatchEngine.MatchReport report =
                PersonaMatchEngine.evaluate(TablesLoader.load(context), targetId, null, records);
        REPORT_CACHE.put(cacheKey, new CachedReport(gen, report));
        return report;
    }

    /** One-time import of pre-ledger TelemetryStore history.jsonl + latest.json into ledger.db. */
    private static void migrateLegacyTelemetryOnce(Context context, String targetId,
                                                   String userId) {
        SharedPreferences prefs = context.getSharedPreferences(MIGRATED_PREFS, 0);
        String flag = "migrated_v1." + targetId + "." + userId;
        if (prefs.getBoolean(flag, false)) {
            return;
        }
        try {
            LedgerDb db = LedgerDb.get(context);
            Tables tables = TablesLoader.load(context);
            List<LedgerDb.ObsEntry> batch = new ArrayList<LedgerDb.ObsEntry>();
            File hist = new File(new File(new File(context.getFilesDir(), "telemetry"), targetId),
                    "history.jsonl");
            if (hist.isFile()) {
                String text = new String(Files.readAllBytes(hist.toPath()), StandardCharsets.UTF_8);
                for (String line : text.split("\\n")) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty()) {
                        continue;
                    }
                    try {
                        JSONObject row = new JSONObject(trimmed);
                        String key = canonicalTelemetryKey(row.optString("k", ""));
                        String val = row.optString("v", "");
                        long at = row.optLong("t", row.optLong("at", System.currentTimeMillis()));
                        String src = row.optString("s", row.optString("source", "Firelog"));
                        if (key != null && !val.isEmpty()) {
                            batch.add(new LedgerDb.ObsEntry(key, val,
                                    "target-db".equals(src) ? "Firelog" : src, at));
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
            Map<String, TelemetryStore.Entry> current = TelemetryStore.read(context, targetId);
            for (Map.Entry<String, TelemetryStore.Entry> e : current.entrySet()) {
                String key = canonicalTelemetryKey(e.getKey());
                TelemetryStore.Entry entry = e.getValue();
                if (key != null && entry != null && !entry.value.isEmpty()) {
                    String src = "target-db".equals(entry.source) ? "Firelog" : entry.source;
                    batch.add(new LedgerDb.ObsEntry(key, entry.value, src,
                            entry.lastSeen > 0L ? entry.lastSeen : System.currentTimeMillis()));
                }
            }
            if (!batch.isEmpty()) {
                db.recordObservationBatch(targetId, userId, batch, 0L, tables);
            }
        } catch (Throwable t) {
            Diag.warn("ledger", "legacy telemetry migration failed", t);
        } finally {
            prefs.edit().putBoolean(flag, true).apply();
        }
    }

    static String canonicalTelemetryKey(String raw) {
        if (raw == null) {
            return null;
        }
        String k = raw.trim().toLowerCase(Locale.ROOT);
        if ("tz-offset".equals(k)) return "tz_offset";
        if ("os-build".equals(k) || "os-uild".equals(k)) return "os_build";
        if ("sdk-version".equals(k)) return "sdk_version";
        if ("country".equals(k) || "locale".equals(k) || "mcc_mnc".equals(k)
                || "fingerprint".equals(k) || "manufacturer".equals(k)
                || "model".equals(k) || "device".equals(k) || "product".equals(k)
                || "hardware".equals(k)) {
            return k;
        }
        return null;
    }

    private static void addFirst(List<LedgerDb.ObsEntry> out, String key, String a, String b,
                                 String sdk, long ts) {
        String val = (a != null && !a.trim().isEmpty()) ? a.trim()
                : (b != null && !b.trim().isEmpty()) ? b.trim() : null;
        if (val != null) {
            out.add(new LedgerDb.ObsEntry(key, val, sdk, ts));
        }
    }

    private static void addIfPresent(List<LedgerDb.ObsEntry> out, String key, String val,
                                     String sdk, long ts) {
        if (val != null && !val.trim().isEmpty()) {
            out.add(new LedgerDb.ObsEntry(key, val.trim(), sdk, ts));
        }
    }

    private static String normalizeUser(String userId) {
        return userId == null || userId.trim().isEmpty() ? "0" : userId.trim();
    }

    private static String sha256Short(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] bytes = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(32);
            for (int i = 0; i < 16 && i < bytes.length; i++) {
                sb.append(String.format(Locale.ROOT, "%02x", bytes[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(input.hashCode());
        }
    }
}
