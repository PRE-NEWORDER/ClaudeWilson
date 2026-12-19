package com.walter.claudewilson.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Pure incremental stat-fingerprint diffing and reinstall watermark detector for target staging
 * collectors.
 *
 * <p>Eliminates redundant shell reads, binary {@code strings} scans, SQLite DB copies, and regex
 * parses when target files have unchanged {@code (mtime, size)} stamps. Detects uninstall/reinstall
 * via {@code firstInstallTime} changes so stale pre-reinstall telemetry never taints a fresh app.
 *
 * <p>Pure Java: zero Android imports, zero CJK characters.
 */
public final class StagingDeltaState {

    private StagingDeltaState() {
    }

    public static final class DeltaResult {
        public final Set<String> changedSections;
        public final boolean anyChanged;
        public final boolean reinstalled;

        public DeltaResult(Set<String> changedSections, boolean reinstalled) {
            this.changedSections = Collections.unmodifiableSet(changedSections);
            this.anyChanged = !changedSections.isEmpty();
            this.reinstalled = reinstalled;
        }
    }

    /**
     * Parses compact stat manifest lines formatted as {@code section|mtime|size} (or
     * {@code section|MISSING}) into a canonical {@code section -> "mtime:size"} map.
     */
    public static Map<String, String> parseStatManifest(String raw) {
        Map<String, String> out = new LinkedHashMap<String, String>();
        if (raw == null || raw.isEmpty()) {
            return out;
        }
        int n = raw.length();
        int pos = 0;
        while (pos < n) {
            int nl = raw.indexOf('\n', pos);
            int end = nl < 0 ? n : nl;
            int s = pos;
            int e = end;
            while (s < e && raw.charAt(s) <= ' ') s++;
            while (e > s && raw.charAt(e - 1) <= ' ') e--;
            if (e > s) {
                int b1 = indexOfChar(raw, '|', s, e);
                if (b1 > s) {
                    String section = raw.substring(s, b1).trim();
                    String stamp = raw.substring(b1 + 1, e).trim();
                    if (!section.isEmpty()) {
                        out.put(section, stamp);
                    }
                }
            }
            pos = end + 1;
        }
        return out;
    }

    /**
     * Parses single-process {@code stat -c '%n|%Y:%s'} lines into canonical section keys
     * (1 shell fork instead of ~29 subshell forks).
     */
    public static Map<String, String> parsePathStatManifest(String raw, String targetId) {
        Map<String, String> out = new LinkedHashMap<String, String>();
        if (raw == null || raw.isEmpty()) {
            return out;
        }
        boolean isChatGpt = "chatgpt".equals(targetId);
        int n = raw.length();
        int pos = 0;
        while (pos < n) {
            int nl = raw.indexOf('\n', pos);
            int end = nl < 0 ? n : nl;
            int s = pos;
            int e = end;
            while (s < e && raw.charAt(s) <= ' ') s++;
            while (e > s && raw.charAt(e - 1) <= ' ') e--;
            if (e > s) {
                int bar = indexOfChar(raw, '|', s, e);
                if (bar > s) {
                    String path = raw.substring(s, bar).trim();
                    String stamp = raw.substring(bar + 1, e).trim();
                    if (!path.isEmpty() && !stamp.isEmpty()) {
                        mapPathToSections(path, stamp, isChatGpt, out);
                    }
                }
            }
            pos = end + 1;
        }
        return out;
    }

    private static void mapPathToSections(String path, String stamp, boolean isChatGpt,
                                          Map<String, String> out) {
        if (path.indexOf('/') < 0) {
            out.put(path, stamp);
            return;
        }
        if (path.endsWith("/device_id_prefs.xml")) {
            out.put("device_id", stamp);
        } else if (path.endsWith("/device_id.json")) {
            out.put("device_uuid", stamp);
        } else if (path.contains("/analytics-android-")) {
            out.put("segment_prefs", stamp);
        } else if (path.endsWith("/files/INSTALLATION")) {
            out.put(isChatGpt ? "sentry_installation" : "sift_installation", stamp);
        } else if (path.endsWith("/sift_queue.preferences_pb")) {
            out.put("sift_fingerprint", stamp);
        } else if (path.endsWith("/cache/sentry")) {
            out.put("sentry_installation", stamp);
            out.put("sentry_envelopes", stamp);
        } else if (path.endsWith("/anonymous_id_key")) {
            out.put("datadog", stamp);
        } else if (path.contains("/PersistedInstallation.")) {
            out.put("firebase_fid", stamp);
        } else if (path.endsWith("/global_bootstrap/cache.json")) {
            out.put("growthbook", stamp);
            out.put("bootstrap_cache", stamp);
        } else if (path.contains("/event_outbox/")) {
            out.put("event_outbox", stamp);
        } else if (path.endsWith("/app_prefs.xml")) {
            out.put("app_prefs", stamp);
        } else if (path.endsWith("/analytics_state.xml")) {
            out.put("analytics_state", stamp);
        } else if (path.contains("/trusted_device_")) {
            out.put("trusted_device", stamp);
        } else if (path.endsWith("/com.google.android.datatransport.events")) {
            out.put(isChatGpt ? "firebase" : "transport", stamp);
        } else if (path.endsWith("/com.google.android.datatransport.events-wal")) {
            out.put(isChatGpt ? "firebase_wal" : "transport_wal", stamp);
        } else if (path.endsWith("/cw-telemetry/events.jsonl")) {
            out.put("journal", stamp);
        } else if (path.contains("/user_cookies_") || path.endsWith("/global_cookie_storage.json")) {
            out.put("cookies", stamp);
        } else if (path.endsWith("/hookcheck.txt")) {
            out.put("hookcheck", stamp);
        } else if (path.endsWith("/breadcrumbs.json")) {
            out.put("sentry_breadcrumbs", stamp);
        } else if (path.endsWith("/tags.json")) {
            out.put("sentry_tags_full", stamp);
        } else if (path.endsWith("/last_view_event")) {
            out.put("datadog_view", stamp);
        } else if (path.contains("/statsig_event_queue_")) {
            out.put("statsig", stamp);
        } else if (path.endsWith("/global_phone_country_codes.json")) {
            out.put("country_hint", stamp);
        } else {
            out.put(path, stamp);
        }
    }

    /**
     * Computes which staging sections changed between {@code previous} and {@code current}.
     * If {@code prevInstallTime > 0 && currInstallTime > 0 && prevInstallTime != currInstallTime},
     * flags {@code reinstalled = true} and marks all current sections as changed.
     */
    public static DeltaResult diff(Map<String, String> previous,
                                   Map<String, String> current,
                                   long prevInstallTime,
                                   long currInstallTime) {
        boolean reinstalled = prevInstallTime > 0L && currInstallTime > 0L
                && prevInstallTime != currInstallTime;
        Set<String> changed = new LinkedHashSet<String>();
        if (current == null || current.isEmpty()) {
            if (previous != null) changed.addAll(previous.keySet());
            return new DeltaResult(changed, reinstalled);
        }
        if (reinstalled || previous == null || previous.isEmpty()) {
            changed.addAll(current.keySet());
            return new DeltaResult(changed, reinstalled);
        }
        for (Map.Entry<String, String> e : current.entrySet()) {
            String sec = e.getKey();
            String currVal = e.getValue();
            String prevVal = previous.get(sec);
            if (prevVal == null || !prevVal.equals(currVal)) {
                changed.add(sec);
            }
        }
        for (String oldSec : previous.keySet()) {
            if (!current.containsKey(oldSec)) {
                changed.add(oldSec);
            }
        }
        return new DeltaResult(changed, false);
    }

    /** True when the datatransport SQLite DB or its WAL file stamp changed. */
    public static boolean transportDbChanged(Set<String> changedSections) {
        if (changedSections == null || changedSections.isEmpty()) {
            return false;
        }
        return changedSections.contains("transport")
                || changedSections.contains("transport_wal")
                || changedSections.contains("firebase")
                || changedSections.contains("firebase_wal");
    }

    /** True when any staging diagnostic archive section changed. */
    public static boolean diagnosticArchiveChanged(Set<String> changedSections) {
        if (changedSections == null || changedSections.isEmpty()) {
            return false;
        }
        return changedSections.contains("sentry_breadcrumbs")
                || changedSections.contains("sentry_tags_full")
                || changedSections.contains("sentry_envelopes")
                || changedSections.contains("datadog_view")
                || changedSections.contains("bootstrap_cache")
                || changedSections.contains("chatgpt_resp_cache");
    }

    private static int indexOfChar(String s, char target, int from, int end) {
        for (int i = from; i < end; i++) {
            if (s.charAt(i) == target) return i;
        }
        return -1;
    }
}
