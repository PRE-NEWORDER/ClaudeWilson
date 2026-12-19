package com.walter.claudewilson.model;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Compact wire codec and bounded in-memory ring buffer for zero-residue real-time telemetry
 * streaming from target processes to {@code system_server} and out to the control app.
 *
 * <p>Wire frame format (UTF-8, single or newline-delimited multi-record batch):
 * <pre>
 *   CWTM1|&lt;targetId&gt;|&lt;tsMs&gt;|&lt;sourceSdk&gt;|&lt;key1&gt;=&lt;val1&gt;;&lt;key2&gt;=&lt;val2&gt;
 * </pre>
 * Every batch pushed through {@code ActivityManagerService.setProcessStateSummary} is padded to at
 * least 129 bytes when needed so an unrebooted {@code system_server} (without the interceptor hook)
 * rejects it cleanly with {@code IllegalArgumentException} before touching {@code ProcessRecord}.
 *
 * <p>Pure Java: zero Android imports, zero CJK characters.
 */
public final class TelemetryRingCodec {

    public static final String MAGIC = "CWTM1|";
    public static final byte[] MAGIC_BYTES = MAGIC.getBytes(StandardCharsets.US_ASCII);
    public static final String PROBE_PREFIX = "CWTM1|PROBE|";
    public static final String SPOOL_DIR = "/data/local/tmp/claudewilson/telem";
    public static final int MIN_WIRE_BYTES = 129;
    public static final int DEFAULT_RING_CAPACITY = 4096;
    public static final int MAX_DRAIN_BYTES = 56 * 1024;
    public static final int MAX_SPOOL_BYTES = 512 * 1024;
    public static final String UNSEEN_KEY_PREFIX = "unseen:";

    /** Canonical zero-target-residue spool file path for {@code targetId}. */
    public static String spoolPath(String targetId) {
        return SPOOL_DIR + "/" + sanitizeToken(targetId) + ".log";
    }

    private static final Set<String> KNOWN_KEYS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(
                    "country", "locale", "mcc_mnc", "tz_offset", "fingerprint",
                    "net_type", "mobile_subtype", "os_build", "manufacturer", "model",
                    "device", "product", "hardware", "sdk_version", "application_build",
                    "play_country", "country_code_hint",
                    "device_id", "device_uuid", "block_seed", "growthbook_unit",
                    "statsig_stable", "segment_anonymous", "segment_device",
                    "sift_installation", "sift_fingerprint", "sentry_installation",
                    "datadog_anonymous", "firebase_fid",
                    "event_meta"
            )));

    private TelemetryRingCodec() {
    }

    public static final class Record {
        public final long seq;
        public final String targetId;
        public final long timestampMs;
        public final String sourceSdk;
        public final Map<String, String> fields;
        public final List<String> unseenKeys;

        public Record(long seq, String targetId, long timestampMs, String sourceSdk,
                      Map<String, String> fields, List<String> unseenKeys) {
            this.seq = seq;
            this.targetId = targetId == null ? "" : targetId;
            this.timestampMs = timestampMs;
            this.sourceSdk = sourceSdk == null ? "" : sourceSdk;
            this.fields = fields == null
                    ? Collections.<String, String>emptyMap()
                    : Collections.unmodifiableMap(fields);
            this.unseenKeys = unseenKeys == null
                    ? Collections.<String>emptyList()
                    : Collections.unmodifiableList(unseenKeys);
        }
    }

    public static final class DrainBatch {
        public final long nextSeq;
        public final int recordCount;
        public final int droppedCount;
        public final String payload;

        public DrainBatch(long nextSeq, int recordCount, int droppedCount, String payload) {
            this.nextSeq = nextSeq;
            this.recordCount = recordCount;
            this.droppedCount = droppedCount;
            this.payload = payload == null ? "" : payload;
        }
    }

    /** Canonicalizes raw SDK/Firelog/prefs telemetry field names into Ledger schema keys. */
    public static String canonicalKey(String raw) {
        if (raw == null) {
            return null;
        }
        String k = raw.trim();
        if (k.isEmpty() || k.length() > 64) {
            return null;
        }
        String low = k.toLowerCase(Locale.ROOT);
        if ("tz-offset".equals(low)) return "tz_offset";
        if ("os-build".equals(low) || "os-uild".equals(low)) return "os_build";
        if ("sdk-version".equals(low)) return "sdk_version";
        if ("net-type".equals(low)) return "net_type";
        if ("mobile-subtype".equals(low)) return "mobile_subtype";
        if ("play_store_country".equals(low)) return "play_country";
        if ("segment.anonymousid".equals(low)) return "segment_anonymous";
        if ("segment.device.id".equals(low)) return "segment_device";
        if ("stableid".equals(low)) return "statsig_stable";
        if (KNOWN_KEYS.contains(low)) {
            return low;
        }
        return null;
    }

    /** True when {@code raw} is a safe non-PII key token for unseen-key tracking. */
    public static boolean isValidKeyToken(String raw) {
        if (raw == null) {
            return false;
        }
        int n = raw.length();
        if (n == 0 || n > 64) {
            return false;
        }
        for (int i = 0; i < n; i++) {
            char c = raw.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '_' || c == '.' || c == ':' || c == '/' || c == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /** Returns a >= 129-byte probe packet safe against unrebooted system_server instances. */
    public static byte[] encodeProbe(String targetId) {
        StringBuilder sb = new StringBuilder(144);
        sb.append(PROBE_PREFIX).append(sanitizeToken(targetId)).append('|');
        while (sb.length() < MIN_WIRE_BYTES) {
            sb.append('_');
        }
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    public static boolean isMagicFrame(byte[] data) {
        if (data == null || data.length < MAGIC_BYTES.length) {
            return false;
        }
        for (int i = 0; i < MAGIC_BYTES.length; i++) {
            if (data[i] != MAGIC_BYTES[i]) {
                return false;
            }
        }
        return true;
    }

    public static boolean isProbeFrame(byte[] data) {
        if (!isMagicFrame(data) || data.length < PROBE_PREFIX.length()) {
            return false;
        }
        for (int i = 0; i < PROBE_PREFIX.length(); i++) {
            if (data[i] != (byte) PROBE_PREFIX.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    /** Encodes a single telemetry record line (no trailing newline). */
    public static String encodeLine(String targetId, long tsMs, String sourceSdk,
                                    Map<String, String> fields, List<String> unseenKeys) {
        StringBuilder sb = new StringBuilder(128);
        sb.append(MAGIC)
                .append(sanitizeToken(targetId)).append('|')
                .append(tsMs).append('|')
                .append(sanitizeToken(sourceSdk)).append('|');
        boolean first = true;
        if (fields != null) {
            for (Map.Entry<String, String> e : fields.entrySet()) {
                String k = e.getKey();
                String v = e.getValue();
                if (k == null || k.isEmpty() || v == null || v.isEmpty()) {
                    continue;
                }
                if (!first) sb.append(';');
                first = false;
                escapeInto(sb, k);
                sb.append('=');
                escapeInto(sb, v.length() > 256 ? v.substring(0, 256) : v);
            }
        }
        if (unseenKeys != null) {
            for (String uk : unseenKeys) {
                if (!isValidKeyToken(uk)) continue;
                if (!first) sb.append(';');
                first = false;
                sb.append(UNSEEN_KEY_PREFIX);
                escapeInto(sb, uk);
                sb.append("=1");
            }
        }
        return sb.toString();
    }

    /** Encodes a batch of lines into a UTF-8 byte frame padded to >= 129 bytes. */
    public static byte[] encodeBatchFrame(List<String> lines) {
        if (lines == null || lines.isEmpty()) {
            return new byte[0];
        }
        StringBuilder sb = new StringBuilder(Math.max(MIN_WIRE_BYTES + 16, lines.size() * 96));
        for (int i = 0; i < lines.size(); i++) {
            String ln = lines.get(i);
            if (ln == null || !ln.startsWith(MAGIC)) continue;
            if (sb.length() > 0) sb.append('\n');
            sb.append(ln);
        }
        if (sb.length() == 0) {
            return new byte[0];
        }
        byte[] raw = sb.toString().getBytes(StandardCharsets.UTF_8);
        if (raw.length >= MIN_WIRE_BYTES) {
            return raw;
        }
        // Pad with trailing spaces (trimmed cleanly during decode) so length >= 129 bytes.
        byte[] padded = new byte[MIN_WIRE_BYTES];
        System.arraycopy(raw, 0, padded, 0, raw.length);
        Arrays.fill(padded, raw.length, MIN_WIRE_BYTES, (byte) ' ');
        return padded;
    }

    /** Decodes a single-line or multi-line CWTM1 payload into structured records. */
    public static List<Record> decodeBatch(String payload) {
        if (payload == null || payload.isEmpty()) {
            return Collections.emptyList();
        }
        List<Record> out = new ArrayList<Record>();
        int n = payload.length();
        int lineStart = 0;
        while (lineStart < n) {
            int nl = payload.indexOf('\n', lineStart);
            int lineEnd = nl < 0 ? n : nl;
            Record rec = decodeLine(payload, lineStart, lineEnd);
            if (rec != null) {
                out.add(rec);
            }
            lineStart = lineEnd + 1;
        }
        return out;
    }

    private static Record decodeLine(String s, int start, int end) {
        while (start < end && s.charAt(start) <= ' ') start++;
        while (end > start && s.charAt(end - 1) <= ' ') end--;
        if (end - start <= MAGIC.length() || !s.regionMatches(start, MAGIC, 0, MAGIC.length())) {
            return null;
        }
        int p0 = start + MAGIC.length();
        int p1 = indexOfChar(s, '|', p0, end);
        if (p1 < 0) return null;
        int p2 = indexOfChar(s, '|', p1 + 1, end);
        if (p2 < 0) return null;
        int p3 = indexOfChar(s, '|', p2 + 1, end);
        if (p3 < 0) return null;

        long seq = 0L;
        String targetToken = s.substring(p0, p1);
        int colon = targetToken.indexOf(':');
        if (colon > 0) {
            seq = parseLongSafe(targetToken.substring(0, colon), 0L);
            targetToken = targetToken.substring(colon + 1);
        }
        if ("PROBE".equals(targetToken)) {
            return null;
        }
        long ts = parseLongSafe(s.substring(p1 + 1, p2), 0L);
        String sdk = s.substring(p2 + 1, p3);
        Map<String, String> fields = new LinkedHashMap<String, String>();
        List<String> unseen = new ArrayList<String>();

        int cur = p3 + 1;
        while (cur < end) {
            int semi = indexOfChar(s, ';', cur, end);
            int segEnd = semi < 0 ? end : semi;
            int eq = indexOfChar(s, '=', cur, segEnd);
            if (eq > cur && eq < segEnd - 1) {
                String key = unescape(s, cur, eq);
                String val = unescape(s, eq + 1, segEnd);
                if (key.startsWith(UNSEEN_KEY_PREFIX)) {
                    String uk = key.substring(UNSEEN_KEY_PREFIX.length());
                    if (isValidKeyToken(uk)) {
                        unseen.add(uk);
                    }
                } else if (!key.isEmpty() && !val.isEmpty()) {
                    fields.put(key, val);
                }
            }
            cur = segEnd + 1;
        }
        if (fields.isEmpty() && unseen.isEmpty()) {
            return null;
        }
        return new Record(seq, targetToken, ts, sdk, fields, unseen);
    }

    /** Bounded, thread-safe per-target ring buffer hosted in system_server RAM. */
    public static final class RingBuffer {
        private final String[] slots;
        private final long[] seqs;
        private final int capacity;
        private long nextSeq = 1L;
        private int count = 0;
        private int droppedTotal = 0;

        public RingBuffer(int capacity) {
            this.capacity = Math.max(16, capacity);
            this.slots = new String[this.capacity];
            this.seqs = new long[this.capacity];
        }

        public synchronized int offerBatch(byte[] frameBytes) {
            if (!isMagicFrame(frameBytes) || isProbeFrame(frameBytes)) {
                return 0;
            }
            String text = new String(frameBytes, StandardCharsets.UTF_8);
            int added = 0;
            int n = text.length();
            int start = 0;
            while (start < n) {
                int nl = text.indexOf('\n', start);
                int end = nl < 0 ? n : nl;
                int s = start;
                int e = end;
                while (s < e && text.charAt(s) <= ' ') s++;
                while (e > s && text.charAt(e - 1) <= ' ') e--;
                if (e - s > MAGIC.length() && text.regionMatches(s, MAGIC, 0, MAGIC.length())) {
                    String body = text.substring(s + MAGIC.length(), e);
                    if (!body.startsWith("PROBE|")) {
                        long seq = nextSeq++;
                        int idx = (int) ((seq - 1L) % capacity);
                        if (count == capacity) {
                            droppedTotal++;
                        } else {
                            count++;
                        }
                        seqs[idx] = seq;
                        slots[idx] = MAGIC + seq + ":" + body;
                        added++;
                    }
                }
                start = end + 1;
            }
            return added;
        }

        public synchronized DrainBatch drainSince(long afterSeq, int maxBytes) {
            int limit = maxBytes > 0 ? maxBytes : MAX_DRAIN_BYTES;
            if (count == 0) {
                return new DrainBatch(Math.max(afterSeq, nextSeq - 1L), 0, droppedTotal, "");
            }
            long oldestSeq = nextSeq - count;
            long startSeq = Math.max(afterSeq + 1L, oldestSeq);
            if (startSeq >= nextSeq) {
                return new DrainBatch(nextSeq - 1L, 0, droppedTotal, "");
            }
            StringBuilder sb = new StringBuilder(Math.min(limit, 4096));
            long lastIncluded = afterSeq;
            int emitted = 0;
            for (long seq = startSeq; seq < nextSeq; seq++) {
                int idx = (int) ((seq - 1L) % capacity);
                String line = slots[idx];
                if (line == null || seqs[idx] != seq) {
                    continue;
                }
                int addLen = line.length() + (sb.length() > 0 ? 1 : 0);
                if (sb.length() > 0 && sb.length() + addLen > limit) {
                    break;
                }
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(line);
                lastIncluded = seq;
                emitted++;
            }
            return new DrainBatch(lastIncluded, emitted, droppedTotal, sb.toString());
        }

        public synchronized void clear() {
            Arrays.fill(slots, null);
            Arrays.fill(seqs, 0L);
            count = 0;
            droppedTotal = 0;
        }

        public synchronized long latestSeq() {
            return nextSeq - 1L;
        }

        public synchronized int size() {
            return count;
        }
    }

    private static String sanitizeToken(String s) {
        if (s == null || s.isEmpty()) return "unknown";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "unknown" : sb.toString();
    }

    private static void escapeInto(StringBuilder sb, String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%') sb.append("%25");
            else if (c == '|') sb.append("%7C");
            else if (c == ';') sb.append("%3B");
            else if (c == '=') sb.append("%3D");
            else if (c == '\n') sb.append("%0A");
            else if (c == '\r') sb.append("%0D");
            else sb.append(c);
        }
    }

    private static String unescape(String s, int start, int end) {
        int pct = indexOfChar(s, '%', start, end);
        if (pct < 0) {
            return s.substring(start, end);
        }
        StringBuilder sb = new StringBuilder(end - start);
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < end) {
                int hi = hexVal(s.charAt(i + 1));
                int lo = hexVal(s.charAt(i + 2));
                if (hi >= 0 && lo >= 0) {
                    sb.append((char) ((hi << 4) | lo));
                    i += 2;
                    continue;
                }
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static int hexVal(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    }

    private static int indexOfChar(String s, char target, int from, int end) {
        for (int i = from; i < end; i++) {
            if (s.charAt(i) == target) return i;
        }
        return -1;
    }

    private static long parseLongSafe(String s, long def) {
        if (s == null || s.isEmpty()) return def;
        try {
            return Long.parseLong(s);
        } catch (NumberFormatException ignored) {
            return def;
        }
    }
}
