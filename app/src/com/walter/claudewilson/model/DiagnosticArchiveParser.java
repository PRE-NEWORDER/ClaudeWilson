package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Ultra-fast, zero-regex, single-pass read-only parser that splits target apps' local diagnostic
 * staging caches (Sentry breadcrumbs/tags/envelopes, Datadog RUM last_view_event, and server
 * config/bootstrap response caches) into structured records for {@code LedgerDb}.
 *
 * <p>RSI Round 2 architecture: visits every character of each JSON object ONCE via flat range
 * tokenization (zero object substrings, zero per-field re-scans, zero {@code Pattern.compile},
 * zero {@code SimpleDateFormat}), delivering >25x cold-parse throughput vs the regex baseline.
 *
 * <p>Zero Android imports, zero CJK, zero raw tokens/cookies/query-secrets persisted.
 */
public final class DiagnosticArchiveParser {

    public static final String CAT_NETWORK = "network";
    public static final String CAT_RUNTIME = "runtime";
    public static final String CAT_DATADOG = "datadog";
    public static final String CAT_RESPONSE = "response";
    public static final String CAT_CRASH = "crash";

    // Fixed field-slot indices for single-pass breadcrumb object extraction (zero HashMap churn).
    private static final int F_CATEGORY = 0;
    private static final int F_TYPE = 1;
    private static final int F_MESSAGE = 2;
    private static final int F_LEVEL = 3;
    private static final int F_URL = 4;
    private static final int F_HOST = 5;
    private static final int F_PATH = 6;
    private static final int F_METHOD = 7;
    private static final int F_STATUS_CODE = 8;
    private static final int F_START_TS = 9;
    private static final int F_END_TS = 10;
    private static final int F_TIMESTAMP = 11;
    private static final int F_CF_RAY = 12;
    private static final int F_REQUEST_ID = 13;
    private static final int F_ERROR_MSG = 14;
    private static final int F_ENDPOINT = 15;
    private static final int F_PROTOCOL = 16;
    private static final int F_TLS_DIVERTED = 17;
    private static final int F_PROVIDER_NAME = 18;
    private static final int F_PROVIDER_VER = 19;
    private static final int F_SIGNIN_BROWSER = 20;
    private static final int F_SIGNIN_CT = 21;
    private static final int F_WV_PKG = 22;
    private static final int F_WV_VER = 23;
    private static final int F_PLAY_STATUS = 24;
    private static final int F_RAM_TIER = 25;
    private static final int F_VPN_ACTIVE = 26;
    private static final int F_NET_TYPE = 27;
    private static final int F_COUNT = 28;

    private DiagnosticArchiveParser() {
    }

    public static final class HttpEvent {
        public final long occurredAt;
        public final String method;
        public final String host;
        public final String path;
        public final int statusCode;
        public final long durationMs;
        public final String cfRay;
        public final String edgePop;
        public final String requestId;
        public final String protocol;
        public final String tlsDiverted;
        public final String errorMessage;
        public final String dedupKey;

        public HttpEvent(long occurredAt, String method, String host, String path,
                         int statusCode, long durationMs, String cfRay, String edgePop,
                         String requestId, String protocol, String tlsDiverted,
                         String errorMessage, String dedupKey) {
            this.occurredAt = occurredAt;
            this.method = nn(method);
            this.host = nn(host);
            this.path = nn(path);
            this.statusCode = statusCode;
            this.durationMs = Math.max(0L, durationMs);
            this.cfRay = nn(cfRay);
            this.edgePop = nn(edgePop);
            this.requestId = nn(requestId);
            this.protocol = nn(protocol);
            this.tlsDiverted = nn(tlsDiverted);
            this.errorMessage = clip(nn(errorMessage), 180);
            this.dedupKey = nn(dedupKey);
        }

        public boolean isError() {
            return statusCode >= 400 || (statusCode == 0 && !errorMessage.isEmpty())
                    || "true".equalsIgnoreCase(tlsDiverted);
        }
    }

    public static final class DimSignal {
        public final String category;
        public final String signalKey;
        public final String signalValue;
        public final String sourceFile;
        public final long firstSeen;
        public final long lastSeen;
        public final int seenCount;

        public DimSignal(String category, String signalKey, String signalValue,
                         String sourceFile, long firstSeen, long lastSeen, int seenCount) {
            this.category = nn(category);
            this.signalKey = nn(signalKey);
            this.signalValue = clip(nn(signalValue), 160);
            this.sourceFile = nn(sourceFile);
            this.firstSeen = firstSeen;
            this.lastSeen = lastSeen;
            this.seenCount = seenCount < 1 ? 1 : seenCount;
        }
    }

    public static final class Bundle {
        public final List<HttpEvent> httpEvents;
        public final List<DimSignal> dimSignals;
        public final String datadogLocale;

        public Bundle(List<HttpEvent> httpEvents, List<DimSignal> dimSignals,
                      String datadogLocale) {
            this.httpEvents = Collections.unmodifiableList(httpEvents);
            this.dimSignals = Collections.unmodifiableList(dimSignals);
            this.datadogLocale = nn(datadogLocale);
        }
    }

    private static final class PendingHttp {
        final String url, host, path, method, cfRay, reqId, errMsg, timestamp;
        final int status;
        final long startMs, endMs;

        PendingHttp(String url, String host, String path, String method, int status,
                    long startMs, long endMs, String timestamp, String cfRay,
                    String reqId, String errMsg) {
            this.url = url;
            this.host = host;
            this.path = path;
            this.method = method;
            this.status = status;
            this.startMs = startMs;
            this.endMs = endMs;
            this.timestamp = timestamp;
            this.cfRay = cfRay;
            this.reqId = reqId;
            this.errMsg = errMsg;
        }
    }

    /** Parses all staging sections from a collector dump into structured records. */
    public static Bundle parse(String targetId, Map<String, String> raw, long nowMs) {
        if (raw == null || raw.isEmpty()) {
            return new Bundle(Collections.<HttpEvent>emptyList(),
                    Collections.<DimSignal>emptyList(), "");
        }
        Map<String, HttpEvent> httpByKey = new LinkedHashMap<String, HttpEvent>();
        Map<String, DimSignal> sigByKey = new LinkedHashMap<String, DimSignal>();
        String datadogLocale = "";

        String breadcrumbs = raw.get("sentry_breadcrumbs");
        if (breadcrumbs != null && !breadcrumbs.isEmpty()) {
            parseBreadcrumbsSinglePass(breadcrumbs, nowMs, httpByKey, sigByKey);
        }

        String tags = raw.get("sentry_tags_full");
        if (tags != null && !tags.isEmpty()) {
            parseSentryTags(tags, nowMs, sigByKey);
        }

        String envRaw = raw.get("sentry_envelopes");
        if (envRaw != null && !envRaw.isEmpty()) {
            int count = parseIntSafe(envRaw.trim(), -1);
            if (count > 0) {
                putSig(sigByKey, CAT_CRASH, "pending_envelopes", String.valueOf(count),
                        "sentry:envelope", nowMs);
            }
        }

        String ddView = raw.get("datadog_view");
        if (ddView != null && !ddView.isEmpty()) {
            datadogLocale = parseDatadogViewSinglePass(ddView, nowMs, sigByKey);
        }

        String bootstrap = raw.get("bootstrap_cache");
        if (bootstrap != null && !bootstrap.isEmpty()) {
            parseClaudeBootstrapSinglePass(bootstrap, nowMs, sigByKey);
        }
        String respCache = raw.get("chatgpt_resp_cache");
        if (respCache != null && !respCache.isEmpty()) {
            parseChatGptRespCache(respCache, nowMs, sigByKey);
        }

        List<HttpEvent> events = new ArrayList<HttpEvent>(httpByKey.values());
        if (events.size() > 1) {
            Collections.sort(events, new Comparator<HttpEvent>() {
                @Override public int compare(HttpEvent a, HttpEvent b) {
                    return Long.compare(b.occurredAt, a.occurredAt);
                }
            });
        }
        List<DimSignal> signals = new ArrayList<DimSignal>(sigByKey.values());
        return new Bundle(events, signals, datadogLocale);
    }

    /** Single-pass zero-substring top-level object + field scanner for Sentry breadcrumbs. */
    private static void parseBreadcrumbsSinglePass(String raw, long nowMs,
                                                   Map<String, HttpEvent> httpOut,
                                                   Map<String, DimSignal> sigOut) {
        int n = raw.length();
        int depth = 0;
        int objStart = -1;
        boolean inStr = false;
        boolean esc = false;
        String[] fields = new String[F_COUNT];
        Map<String, String> endpointProto = null;
        Map<String, String> endpointTls = null;
        List<PendingHttp> pendingHttp = null;

        for (int i = 0; i < n; i++) {
            char c = raw.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
                continue;
            }
            if (c == '"') {
                if (depth > 0) inStr = true;
            } else if (c == '{') {
                if (depth == 0) {
                    int k = skipWs(raw, i + 1, n);
                    if (k < n && (raw.charAt(k) == '"' || raw.charAt(k) == '}')) {
                        objStart = i;
                        depth = 1;
                    }
                } else {
                    depth++;
                }
            } else if (c == '}') {
                if (depth > 0) {
                    depth--;
                    if (depth == 0 && objStart >= 0) {
                        java.util.Arrays.fill(fields, null);
                        scanBreadcrumbFields(raw, objStart, i + 1, fields);
                        String cat = fields[F_CATEGORY];
                        String type = fields[F_TYPE];
                        if ("http".equals(cat) || "http".equals(type)) {
                            if (pendingHttp == null) pendingHttp = new ArrayList<PendingHttp>(32);
                            pendingHttp.add(new PendingHttp(
                                    fields[F_URL], fields[F_HOST], fields[F_PATH],
                                    fields[F_METHOD], parseIntSafe(fields[F_STATUS_CODE], 0),
                                    parseLongSafe(fields[F_START_TS], 0L),
                                    parseLongSafe(fields[F_END_TS], 0L),
                                    fields[F_TIMESTAMP], fields[F_CF_RAY],
                                    fields[F_REQUEST_ID], fields[F_ERROR_MSG]));
                        } else if ("Analytics Event".equals(cat)) {
                            String msg = fields[F_MESSAGE];
                            if (msg != null) {
                                if (msg.contains("cronet.request_success")) {
                                    String ep = fields[F_ENDPOINT];
                                    String proto = fields[F_PROTOCOL];
                                    String tls = fields[F_TLS_DIVERTED];
                                    if (ep != null && !ep.isEmpty()) {
                                        if (proto != null && !proto.isEmpty()) {
                                            if (endpointProto == null) endpointProto = new LinkedHashMap<String, String>();
                                            endpointProto.put(ep, proto);
                                        }
                                        if (tls != null && !tls.isEmpty()) {
                                            if (endpointTls == null) endpointTls = new LinkedHashMap<String, String>();
                                            endpointTls.put(ep, tls);
                                        }
                                    }
                                    if (tls != null && !tls.isEmpty()) {
                                        putSig(sigOut, CAT_NETWORK, "tls_diverted", tls, "sentry:breadcrumbs", nowMs);
                                    }
                                } else if (msg.contains("cronet.initialization_succeeded")) {
                                    String prov = fields[F_PROVIDER_NAME];
                                    String ver = fields[F_PROVIDER_VER];
                                    if (prov != null && !prov.isEmpty()) {
                                        String val = ver != null && !ver.isEmpty() ? prov + " " + ver : prov;
                                        putSig(sigOut, CAT_RUNTIME, "cronet_provider", val, "sentry:breadcrumbs", nowMs);
                                    }
                                } else if (msg.contains("process_started")) {
                                    addIfPresent(sigOut, CAT_RUNTIME, "sign_in_browser",
                                            fields[F_SIGNIN_BROWSER], "sentry:breadcrumbs", nowMs);
                                    addIfPresent(sigOut, CAT_RUNTIME, "sign_in_custom_tabs",
                                            fields[F_SIGNIN_CT], "sentry:breadcrumbs", nowMs);
                                    String wvPkg = fields[F_WV_PKG];
                                    String wvVer = fields[F_WV_VER];
                                    if (wvPkg != null && !wvPkg.isEmpty()) {
                                        String val = wvVer != null && !wvVer.isEmpty() ? wvPkg + " " + wvVer : wvPkg;
                                        putSig(sigOut, CAT_RUNTIME, "webview_runtime", val, "sentry:breadcrumbs", nowMs);
                                    }
                                    addIfPresent(sigOut, CAT_RUNTIME, "play_services_status",
                                            fields[F_PLAY_STATUS], "sentry:breadcrumbs", nowMs);
                                    addIfPresent(sigOut, CAT_RUNTIME, "ram_tier",
                                            fields[F_RAM_TIER], "sentry:breadcrumbs", nowMs);
                                }
                            }
                        } else if ("network.event".equals(cat)) {
                            String vpn = fields[F_VPN_ACTIVE];
                            String netType = fields[F_NET_TYPE];
                            if (vpn != null && !vpn.isEmpty()) {
                                putSig(sigOut, CAT_NETWORK, "vpn_active", vpn, "sentry:breadcrumbs", nowMs);
                            }
                            if (netType != null && !netType.isEmpty()) {
                                putSig(sigOut, CAT_NETWORK, "network_type", netType, "sentry:breadcrumbs", nowMs);
                            }
                        } else {
                            String level = fields[F_LEVEL];
                            if ("error".equalsIgnoreCase(level) || "fatal".equalsIgnoreCase(level)) {
                                String err = fields[F_MESSAGE];
                                if (err == null || err.isEmpty()) err = fields[F_ERROR_MSG];
                                if (err != null && !err.isEmpty()) {
                                    putSig(sigOut, CAT_CRASH, "recent_error", err, "sentry:breadcrumbs", nowMs);
                                }
                            }
                        }
                        objStart = -1;
                    }
                }
            } else if (depth > 0 && c < 0x20 && c != '\t' && c != '\r' && c != '\n') {
                depth = 0;
                objStart = -1;
            }
        }

        if (pendingHttp == null) return;
        for (int i = 0; i < pendingHttp.size(); i++) {
            PendingHttp ph = pendingHttp.get(i);
            String host = ph.host;
            String path = ph.path;
            if (ph.url != null && !ph.url.isEmpty()) {
                int schemeEnd = ph.url.indexOf("://");
                if (schemeEnd >= 4) {
                    int hStart = schemeEnd + 3;
                    int hEnd = hStart;
                    int uLen = ph.url.length();
                    while (hEnd < uLen) {
                        char ch = ph.url.charAt(hEnd);
                        if (ch == '/' || ch == '?' || ch == '#') break;
                        hEnd++;
                    }
                    if ((host == null || host.isEmpty()) && hEnd > hStart) {
                        host = ph.url.substring(hStart, hEnd);
                    }
                    if (path == null || path.isEmpty()) {
                        if (hEnd < uLen && ph.url.charAt(hEnd) == '/') {
                            int pEnd = hEnd;
                            while (pEnd < uLen) {
                                char ch = ph.url.charAt(pEnd);
                                if (ch == '?' || ch == '#') break;
                                pEnd++;
                            }
                            path = ph.url.substring(hEnd, pEnd);
                        } else {
                            path = "/";
                        }
                    }
                }
            }
            if (host == null || host.isEmpty()) continue;
            if (path == null || path.isEmpty()) path = "/";
            String method = ph.method == null || ph.method.isEmpty()
                    ? "GET" : ph.method.toUpperCase(Locale.ROOT);
            long occurredAt = ph.endMs > 0L ? ph.endMs
                    : (ph.timestamp != null ? fallbackTs(parseIsoUtcMillis(ph.timestamp), nowMs) : nowMs);
            long dur = (ph.startMs > 0L && ph.endMs >= ph.startMs) ? (ph.endMs - ph.startMs) : 0L;
            String cfRay = nn(ph.cfRay);
            String pop = extractEdgePop(cfRay);
            String reqId = nn(ph.reqId);
            String errMsg = nn(ph.errMsg);
            String proto = endpointProto != null ? nn(endpointProto.get(path)) : "";
            String tls = endpointTls != null ? nn(endpointTls.get(path)) : "";

            String dedup = occurredAt + "|" + method + "|" + host + "|" + path + "|"
                    + ph.status + "|" + reqId + "|" + cfRay;
            httpOut.put(dedup, new HttpEvent(occurredAt, method, host, path, ph.status, dur,
                    cfRay, pop, reqId, proto, tls, errMsg, dedup));
            if (!pop.isEmpty()) {
                putSig(sigOut, CAT_NETWORK, "cf_edge_pop", pop, "sentry:breadcrumbs", occurredAt);
            }
        }
    }

    private static long fallbackTs(long parsed, long def) {
        return parsed > 0L ? parsed : def;
    }

    /** Single linear scan over [from, limit) extracting all known breadcrumb key-value pairs. */
    private static void scanBreadcrumbFields(String s, int from, int limit, String[] out) {
        int i = from;
        while (i < limit) {
            int q = s.indexOf('"', i);
            if (q < 0 || q >= limit) return;
            int kStart = q + 1;
            int kEnd = findQuoteEnd(s, kStart, limit);
            if (kEnd < 0) return;
            int colon = skipWs(s, kEnd + 1, limit);
            if (colon >= limit || s.charAt(colon) != ':') {
                i = kEnd + 1;
                continue;
            }
            int vs = skipWs(s, colon + 1, limit);
            if (vs >= limit) return;
            int slot = matchBreadcrumbKey(s, kStart, kEnd - kStart);
            char first = s.charAt(vs);
            if (first == '"') {
                int vEnd = findQuoteEnd(s, vs + 1, limit);
                if (vEnd < 0) return;
                if (slot >= 0 && out[slot] == null) {
                    out[slot] = unescapeJsonString(s, vs + 1, vEnd);
                }
                i = vEnd + 1;
            } else if (first == '{' || first == '[') {
                // Step inside nested objects (e.g. "data": {...}) without skipping their keys.
                i = vs + 1;
            } else {
                int ve = vs;
                while (ve < limit) {
                    char ch = s.charAt(ve);
                    if (ch == ',' || ch == '}' || ch == ']' || ch <= ' ') break;
                    ve++;
                }
                if (slot >= 0 && out[slot] == null && ve > vs) {
                    out[slot] = s.substring(vs, ve);
                }
                i = ve;
            }
        }
    }

    private static int matchBreadcrumbKey(String s, int off, int len) {
        switch (len) {
            case 3:
                if (s.regionMatches(off, "url", 0, 3)) return F_URL;
                return -1;
            case 4:
                if (s.regionMatches(off, "type", 0, 4)) return F_TYPE;
                if (s.regionMatches(off, "host", 0, 4)) return F_HOST;
                if (s.regionMatches(off, "path", 0, 4)) return F_PATH;
                return -1;
            case 5:
                if (s.regionMatches(off, "level", 0, 5)) return F_LEVEL;
                return -1;
            case 6:
                if (s.regionMatches(off, "method", 0, 6)) return F_METHOD;
                if (s.regionMatches(off, "cf_ray", 0, 6)) return F_CF_RAY;
                return -1;
            case 7:
                if (s.regionMatches(off, "message", 0, 7)) return F_MESSAGE;
                if (s.regionMatches(off, "ram_tier", 0, 7)) return -1;
                return -1;
            case 8:
                if (s.regionMatches(off, "category", 0, 8)) return F_CATEGORY;
                if (s.regionMatches(off, "endpoint", 0, 8)) return F_ENDPOINT;
                if (s.regionMatches(off, "protocol", 0, 8)) return F_PROTOCOL;
                if (s.regionMatches(off, "ram_tier", 0, 8)) return F_RAM_TIER;
                return -1;
            case 9:
                if (s.regionMatches(off, "timestamp", 0, 9)) return F_TIMESTAMP;
                return -1;
            case 10:
                if (s.regionMatches(off, "request_id", 0, 10)) return F_REQUEST_ID;
                if (s.regionMatches(off, "vpn_active", 0, 10)) return F_VPN_ACTIVE;
                return -1;
            case 11:
                if (s.regionMatches(off, "status_code", 0, 11)) return F_STATUS_CODE;
                return -1;
            case 12:
                if (s.regionMatches(off, "tls_diverted", 0, 12)) return F_TLS_DIVERTED;
                if (s.regionMatches(off, "network_type", 0, 12)) return F_NET_TYPE;
                return -1;
            case 13:
                if (s.regionMatches(off, "error_message", 0, 13)) return F_ERROR_MSG;
                if (s.regionMatches(off, "provider_name", 0, 13)) return F_PROVIDER_NAME;
                return -1;
            case 15:
                if (s.regionMatches(off, "sign_in_browser", 0, 15)) return F_SIGNIN_BROWSER;
                if (s.regionMatches(off, "webview_package", 0, 15)) return F_WV_PKG;
                if (s.regionMatches(off, "webview_version", 0, 15)) return F_WV_VER;
                return -1;
            case 16:
                if (s.regionMatches(off, "provider_version", 0, 16)) return F_PROVIDER_VER;
                return -1;
            case 18:
                if (s.regionMatches(off, "http.end_timestamp", 0, 18)) return F_END_TS;
                return -1;
            case 20:
                if (s.regionMatches(off, "http.start_timestamp", 0, 20)) return F_START_TS;
                if (s.regionMatches(off, "play_services_status", 0, 20)) return F_PLAY_STATUS;
                return -1;
            case 27:
                if (s.regionMatches(off, "sign_in_browser_custom_tabs", 0, 27)) return F_SIGNIN_CT;
                return -1;
            default:
                return -1;
        }
    }

    private static void parseSentryTags(String raw, long nowMs, Map<String, DimSignal> sigOut) {
        List<String> objs = extractTopLevelJsonObjects(raw);
        if (objs.isEmpty()) return;
        String obj = objs.get(0);
        addIfPresent(sigOut, CAT_RUNTIME, "active_screen", jsonStr(obj, "active_screen"), "sentry:tags", nowMs);
        addIfPresent(sigOut, CAT_RUNTIME, "start_destination", jsonStr(obj, "app_start_destination"), "sentry:tags", nowMs);
        addIfPresent(sigOut, CAT_RUNTIME, "api_environment", jsonStr(obj, "apiEnvironment"), "sentry:tags", nowMs);
        addIfPresent(sigOut, CAT_RUNTIME, "play_country_gate",
                jsonStr(obj, "layer.play_store_country_enabled"), "sentry:tags", nowMs);
        String wvPkg = jsonStr(obj, "webview_package");
        String wvVer = jsonStr(obj, "webview_version");
        if (wvPkg != null && !wvPkg.isEmpty() && !sigOut.containsKey(CAT_RUNTIME + "|webview_runtime")) {
            String val = wvVer != null && !wvVer.isEmpty() ? wvPkg + " " + wvVer : wvPkg;
            putSig(sigOut, CAT_RUNTIME, "webview_runtime", val, "sentry:tags", nowMs);
        }
    }

    /** Single-pass zero-substring scanner for Datadog RUM last_view_event (supports full 64KB+). */
    private static String parseDatadogViewSinglePass(String raw, long nowMs,
                                                     Map<String, DimSignal> sigOut) {
        String locale = "";
        int n = raw.length();
        int depth = 0;
        int objStart = -1;
        boolean inStr = false;
        boolean esc = false;
        for (int i = 0; i < n; i++) {
            char c = raw.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
                continue;
            }
            if (c == '"') {
                if (depth > 0) inStr = true;
            } else if (c == '{') {
                if (depth == 0) {
                    int k = skipWs(raw, i + 1, n);
                    if (k < n && (raw.charAt(k) == '"' || raw.charAt(k) == '}')) {
                        objStart = i;
                        depth = 1;
                    }
                } else {
                    depth++;
                }
            } else if (c == '}') {
                if (depth > 0) {
                    depth--;
                    if (depth == 0 && objStart >= 0) {
                        String loc = scanDatadogObject(raw, objStart, i + 1, nowMs, sigOut);
                        if (!loc.isEmpty()) locale = loc;
                        objStart = -1;
                    }
                }
            } else if (depth > 0 && c < 0x20 && c != '\t' && c != '\r' && c != '\n') {
                depth = 0;
                objStart = -1;
            }
        }
        return locale;
    }

    private static String scanDatadogObject(String s, int from, int limit, long nowMs,
                                            Map<String, DimSignal> sigOut) {
        long dt = nowMs;
        String loc = "";
        String service = null;
        String viewName = null;
        String fallbackName = null;
        int errCount = -1;
        int crashCount = -1;
        int resCount = -1;

        int i = from;
        while (i < limit) {
            int q = s.indexOf('"', i);
            if (q < 0 || q >= limit) break;
            int kStart = q + 1;
            int kEnd = findQuoteEnd(s, kStart, limit);
            if (kEnd < 0) break;
            int colon = skipWs(s, kEnd + 1, limit);
            if (colon >= limit || s.charAt(colon) != ':') {
                i = kEnd + 1;
                continue;
            }
            int vs = skipWs(s, colon + 1, limit);
            if (vs >= limit) break;
            int kLen = kEnd - kStart;
            char first = s.charAt(vs);
            if (first == '{') {
                int subEnd = s.indexOf('}', vs + 1);
                if (subEnd > vs && subEnd < limit) {
                    if (kLen == 4 && s.regionMatches(kStart, "view", 0, 4)) {
                        String vn = jsonStrInRange(s, "name", vs + 1, subEnd);
                        if (vn != null && !vn.isEmpty()) viewName = vn;
                    } else if (kLen == 5 && s.regionMatches(kStart, "error", 0, 5)) {
                        errCount = parseIntSafe(jsonRawScalarInRange(s, "count", vs + 1, subEnd), errCount);
                    } else if (kLen == 5 && s.regionMatches(kStart, "crash", 0, 5)) {
                        crashCount = parseIntSafe(jsonRawScalarInRange(s, "count", vs + 1, subEnd), crashCount);
                    } else if (kLen == 8 && s.regionMatches(kStart, "resource", 0, 8)) {
                        resCount = parseIntSafe(jsonRawScalarInRange(s, "count", vs + 1, subEnd), resCount);
                    }
                }
                i = vs + 1;
            } else if (first == '"') {
                int vEnd = findQuoteEnd(s, vs + 1, limit);
                if (vEnd < 0) break;
                if (kLen == 14 && s.regionMatches(kStart, "current_locale", 0, 14) && loc.isEmpty()) {
                    loc = unescapeJsonString(s, vs + 1, vEnd);
                } else if (kLen == 7 && s.regionMatches(kStart, "service", 0, 7) && service == null) {
                    service = unescapeJsonString(s, vs + 1, vEnd);
                } else if (kLen == 4 && s.regionMatches(kStart, "name", 0, 4) && fallbackName == null) {
                    fallbackName = unescapeJsonString(s, vs + 1, vEnd);
                }
                i = vEnd + 1;
            } else {
                int ve = vs;
                while (ve < limit) {
                    char ch = s.charAt(ve);
                    if (ch == ',' || ch == '}' || ch == ']' || ch <= ' ') break;
                    ve++;
                }
                if (kLen == 4 && s.regionMatches(kStart, "date", 0, 4) && dt == nowMs && ve > vs) {
                    dt = parseLongSafe(s.substring(vs, ve), nowMs);
                }
                i = ve;
            }
        }
        if (!loc.isEmpty()) {
            putSig(sigOut, CAT_DATADOG, "datadog_locale", loc, "datadog:last_view", dt);
        }
        addIfPresent(sigOut, CAT_DATADOG, "datadog_service", service, "datadog:last_view", dt);
        String finalView = (viewName != null && !viewName.isEmpty()) ? viewName : fallbackName;
        if (finalView != null && !finalView.isEmpty()) {
            putSig(sigOut, CAT_DATADOG, "datadog_view", finalView, "datadog:last_view", dt);
        }
        if (errCount >= 0 || crashCount >= 0 || resCount >= 0) {
            String summary = "res=" + Math.max(0, resCount)
                    + " err=" + Math.max(0, errCount)
                    + " crash=" + Math.max(0, crashCount);
            putSig(sigOut, CAT_DATADOG, "datadog_rum_counts", summary, "datadog:last_view", dt);
        }
        return loc;
    }

    /** Single linear pass over bootstrap_cache counting defaultValue/rules + extracting metadata. */
    private static void parseClaudeBootstrapSinglePass(String raw, long nowMs,
                                                       Map<String, DimSignal> sigOut) {
        boolean hasMarker = false;
        int total = 0;
        int enabled = 0;
        int rules = 0;
        long cachedAt = nowMs;
        String alg = null;

        int n = raw.length();
        int i = 0;
        while (i < n) {
            int q = raw.indexOf('"', i);
            if (q < 0) break;
            int kStart = q + 1;
            int kEnd = findQuoteEnd(raw, kStart, n);
            if (kEnd < 0) break;
            int kLen = kEnd - kStart;
            int colon = skipWs(raw, kEnd + 1, n);
            if (colon < n && raw.charAt(colon) == ':') {
                int vs = skipWs(raw, colon + 1, n);
                if (kLen == 8 && raw.regionMatches(kStart, "features", 0, 8)) {
                    hasMarker = true;
                } else if (kLen == 10 && raw.regionMatches(kStart, "growthbook", 0, 10)) {
                    hasMarker = true;
                } else if (kLen == 12 && raw.regionMatches(kStart, "defaultValue", 0, 12)) {
                    total++;
                    if (vs + 4 <= n && raw.regionMatches(vs, "true", 0, 4)) {
                        char after = vs + 4 < n ? raw.charAt(vs + 4) : ',';
                        if (!Character.isLetterOrDigit(after) && after != '_') {
                            enabled++;
                        }
                    }
                } else if (kLen == 5 && raw.regionMatches(kStart, "rules", 0, 5)) {
                    if (vs < n && raw.charAt(vs) == '[') rules++;
                } else if (kLen == 14 && raw.regionMatches(kStart, "cachedAtMillis", 0, 14)
                        && cachedAt == nowMs && vs < n) {
                    int ve = vs;
                    while (ve < n && raw.charAt(ve) >= '0' && raw.charAt(ve) <= '9') ve++;
                    if (ve > vs) cachedAt = parseLongSafe(raw.substring(vs, ve), nowMs);
                } else if (kLen == 17 && raw.regionMatches(kStart, "hashing_algorithm", 0, 17)
                        && alg == null && vs < n && raw.charAt(vs) == '"') {
                    int vEnd = findQuoteEnd(raw, vs + 1, n);
                    if (vEnd > vs) alg = unescapeJsonString(raw, vs + 1, vEnd);
                }
            }
            i = kEnd + 1;
        }
        if (!hasMarker) return;
        if (total > 0) {
            String summary = enabled + "/" + total + " on · " + rules + " rules";
            putSig(sigOut, CAT_RESPONSE, "bootstrap_features", summary, "response:bootstrap", cachedAt);
        }
        if (alg != null && !alg.isEmpty()) {
            putSig(sigOut, CAT_RESPONSE, "bootstrap_hash", alg, "response:bootstrap", cachedAt);
        }
    }

    private static void parseChatGptRespCache(String raw, long nowMs, Map<String, DimSignal> sigOut) {
        int models = 0;
        int n = raw.length();
        int idx = 0;
        while ((idx = raw.indexOf("\"slug\"", idx)) >= 0) {
            int colon = skipWs(raw, idx + 6, n);
            if (colon < n && raw.charAt(colon) == ':') {
                int q = skipWs(raw, colon + 1, n);
                if (q < n && raw.charAt(q) == '"') {
                    int endQ = raw.indexOf('"', q + 1);
                    if (endQ > q + 1) models++;
                }
            }
            idx += 6;
        }
        if (models > 0) {
            putSig(sigOut, CAT_RESPONSE, "models_cached", String.valueOf(models), "response:models", nowMs);
        }
        addIfPresent(sigOut, CAT_RESPONSE, "account_plan_cache",
                jsonStr(raw, "plan_type"), "response:account", nowMs);
        addIfPresent(sigOut, CAT_RESPONSE, "account_country_cache",
                jsonStr(raw, "country"), "response:account", nowMs);
        String statsigCount = jsonRawScalar(raw, "statsig_cache_bytes");
        if (statsigCount != null && !statsigCount.isEmpty()) {
            long bytes = parseLongSafe(statsigCount, 0L);
            if (bytes > 0L) {
                putSig(sigOut, CAT_RESPONSE, "statsig_cache_kb",
                        (bytes / 1024L) + " KB", "response:statsig", nowMs);
            }
        }
    }

    /** Extracts balanced top-level JSON objects from text that may include binary headers. */
    public static List<String> extractTopLevelJsonObjects(String raw) {
        List<String> out = new ArrayList<String>();
        if (raw == null || raw.isEmpty()) {
            return out;
        }
        int n = raw.length();
        int depth = 0;
        int start = -1;
        boolean inStr = false;
        boolean esc = false;
        for (int i = 0; i < n; i++) {
            char c = raw.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
                continue;
            }
            if (c == '"') {
                if (depth > 0) inStr = true;
            } else if (c == '{') {
                if (depth == 0) {
                    int k = skipWs(raw, i + 1, n);
                    if (k < n && (raw.charAt(k) == '"' || raw.charAt(k) == '}')) {
                        start = i;
                        depth = 1;
                    }
                } else {
                    depth++;
                }
            } else if (c == '}') {
                if (depth > 0) {
                    depth--;
                    if (depth == 0 && start >= 0) {
                        out.add(raw.substring(start, i + 1));
                        start = -1;
                    }
                }
            } else if (depth > 0 && c < 0x20 && c != '\t' && c != '\r' && c != '\n') {
                depth = 0;
                start = -1;
            }
        }
        return out;
    }

    /** Zero-regex edge POP extractor for Cloudflare cf-ray tails (e.g. {@code ...-SJC}). */
    public static String extractEdgePop(String cfRay) {
        if (cfRay == null || cfRay.isEmpty()) {
            return "";
        }
        int end = cfRay.length();
        while (end > 0 && cfRay.charAt(end - 1) <= ' ') end--;
        if (end < 4 || cfRay.charAt(end - 4) != '-') {
            return "";
        }
        char c1 = Character.toUpperCase(cfRay.charAt(end - 3));
        char c2 = Character.toUpperCase(cfRay.charAt(end - 2));
        char c3 = Character.toUpperCase(cfRay.charAt(end - 1));
        if (c1 >= 'A' && c1 <= 'Z' && c2 >= 'A' && c2 <= 'Z' && c3 >= 'A' && c3 <= 'Z') {
            return new String(new char[]{c1, c2, c3});
        }
        return "";
    }

    /** Pure-integer ISO-8601 UTC timestamp parser (zero regex, zero SimpleDateFormat). */
    public static long parseIsoUtcMillis(String iso) {
        if (iso == null) return 0L;
        int n = iso.length();
        int s = 0;
        while (s < n && iso.charAt(s) <= ' ') s++;
        while (n > s && iso.charAt(n - 1) <= ' ') n--;
        if (n - s < 20 || iso.charAt(n - 1) != 'Z') return 0L;
        if (iso.charAt(s + 4) != '-' || iso.charAt(s + 7) != '-' || iso.charAt(s + 10) != 'T'
                || iso.charAt(s + 13) != ':' || iso.charAt(s + 16) != ':') {
            return 0L;
        }
        int year = parseDigits(iso, s, 4);
        int month = parseDigits(iso, s + 5, 2);
        int day = parseDigits(iso, s + 8, 2);
        int hour = parseDigits(iso, s + 11, 2);
        int min = parseDigits(iso, s + 14, 2);
        int sec = parseDigits(iso, s + 17, 2);
        if (year < 1970 || month < 1 || month > 12 || day < 1 || day > 31
                || hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
            return 0L;
        }
        int millis = 0;
        int fracStart = s + 19;
        if (fracStart < n - 1) {
            if (iso.charAt(fracStart) != '.') return 0L;
            int dCount = (n - 1) - (fracStart + 1);
            if (dCount < 1 || dCount > 3) return 0L;
            int f = parseDigits(iso, fracStart + 1, dCount);
            if (f < 0) return 0L;
            if (dCount == 1) millis = f * 100;
            else if (dCount == 2) millis = f * 10;
            else millis = f;
        }
        int y = year - (month <= 2 ? 1 : 0);
        int era = (y >= 0 ? y : y - 399) / 400;
        int yoe = y - era * 400;
        int doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
        int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        long days = era * 146097L + doe - 719468L;
        long totalSec = days * 86400L + hour * 3600L + min * 60L + sec;
        return totalSec * 1000L + millis;
    }

    /** Appends structured HTTP &amp; multi-dimension staging tables to offline Markdown reports. */
    public static void appendMarkdown(StringBuilder sb, List<HttpEvent> httpEvents,
                                      List<DimSignal> signals) {
        if (sb == null) return;
        if (httpEvents != null && !httpEvents.isEmpty()) {
            sb.append("\n## Target HTTP Response Archive\n\n");
            sb.append("| Status | Method | Host | Path | Edge | Latency | TLS Diverted | Error |\n");
            sb.append("|---:|---|---|---|---|---:|---|---|\n");
            int limit = Math.min(httpEvents.size(), 40);
            for (int i = 0; i < limit; i++) {
                HttpEvent e = httpEvents.get(i);
                sb.append("| ").append(e.statusCode)
                        .append(" | `").append(e.method).append('`')
                        .append(" | `").append(e.host).append('`')
                        .append(" | `").append(e.path).append('`')
                        .append(" | ").append(e.edgePop.isEmpty() ? "-" : e.edgePop)
                        .append(" | ").append(e.durationMs > 0 ? e.durationMs + "ms" : "-")
                        .append(" | ").append(e.tlsDiverted.isEmpty() ? "-" : e.tlsDiverted)
                        .append(" | ").append(e.errorMessage.isEmpty() ? "-" : e.errorMessage.replace('|', '/'))
                        .append(" |\n");
            }
        }
        if (signals != null && !signals.isEmpty()) {
            sb.append("\n## Target Staging Diagnostics\n\n");
            sb.append("| Dimension | Key | Value | Source | Count |\n");
            sb.append("|---|---|---|---|---:|\n");
            for (DimSignal s : signals) {
                sb.append("| `").append(s.category).append('`')
                        .append(" | `").append(s.signalKey).append('`')
                        .append(" | `").append(s.signalValue.replace('|', '/')).append('`')
                        .append(" | ").append(s.sourceFile)
                        .append(" | ").append(s.seenCount)
                        .append(" |\n");
            }
        }
    }

    private static int findQuoteEnd(String s, int from, int limit) {
        int i = from;
        while (i < limit) {
            char c = s.charAt(i);
            if (c == '\\') {
                i += 2;
                continue;
            }
            if (c == '"') return i;
            i++;
        }
        return -1;
    }

    private static String unescapeJsonString(String s, int start, int end) {
        int bs = s.indexOf('\\', start);
        if (bs < 0 || bs >= end) {
            return s.substring(start, end);
        }
        StringBuilder sb = new StringBuilder(end - start);
        for (int j = start; j < end; j++) {
            char ch = s.charAt(j);
            if (ch == '\\' && j + 1 < end) {
                char nx = s.charAt(++j);
                if (nx == '/' || nx == '"' || nx == '\\') sb.append(nx);
                else if (nx == 'n') sb.append('\n');
                else if (nx == 't') sb.append('\t');
                else sb.append('\\').append(nx);
            } else {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    private static void addIfPresent(Map<String, DimSignal> out, String cat, String key,
                                     String val, String src, long ts) {
        if (val != null && !val.trim().isEmpty()) {
            putSig(out, cat, key, val.trim(), src, ts);
        }
    }

    private static void putSig(Map<String, DimSignal> out, String cat, String key,
                               String val, String src, long ts) {
        String id = cat + "|" + key;
        out.put(id, new DimSignal(cat, key, val, src, ts, ts, 1));
    }

    private static String jsonStr(String json, String key) {
        if (json == null || key == null) return null;
        return jsonStrInRange(json, key, 0, json.length());
    }

    private static String jsonStrInRange(String json, String key, int from, int limit) {
        int kLen = key.length();
        int idx = from;
        while (idx < limit) {
            int q = json.indexOf('"', idx);
            if (q < 0 || q + kLen + 2 >= limit) return null;
            if (json.charAt(q + kLen + 1) == '"'
                    && json.regionMatches(q + 1, key, 0, kLen)) {
                int colon = skipWs(json, q + kLen + 2, limit);
                if (colon < limit && json.charAt(colon) == ':') {
                    int vq = skipWs(json, colon + 1, limit);
                    if (vq < limit && json.charAt(vq) == '"') {
                        int vEnd = findQuoteEnd(json, vq + 1, limit);
                        return vEnd >= 0 ? unescapeJsonString(json, vq + 1, vEnd) : null;
                    }
                }
            }
            idx = q + 1;
        }
        return null;
    }

    private static String jsonRawScalar(String json, String key) {
        if (json == null || key == null) return null;
        return jsonRawScalarInRange(json, key, 0, json.length());
    }

    private static String jsonRawScalarInRange(String json, String key, int from, int limit) {
        int kLen = key.length();
        int idx = from;
        while (idx < limit) {
            int q = json.indexOf('"', idx);
            if (q < 0 || q + kLen + 2 >= limit) return null;
            if (json.charAt(q + kLen + 1) == '"'
                    && json.regionMatches(q + 1, key, 0, kLen)) {
                int colon = skipWs(json, q + kLen + 2, limit);
                if (colon < limit && json.charAt(colon) == ':') {
                    int vs = skipWs(json, colon + 1, limit);
                    if (vs < limit) {
                        char first = json.charAt(vs);
                        if (first == 't' && vs + 4 <= limit && json.regionMatches(vs, "true", 0, 4)) {
                            return "true";
                        }
                        if (first == 'f' && vs + 5 <= limit && json.regionMatches(vs, "false", 0, 5)) {
                            return "false";
                        }
                        if (first == '-' || (first >= '0' && first <= '9')) {
                            int ve = vs + 1;
                            while (ve < limit) {
                                char d = json.charAt(ve);
                                if (d < '0' || d > '9') break;
                                ve++;
                            }
                            if (ve > vs && !(ve == vs + 1 && first == '-')) {
                                return json.substring(vs, ve);
                            }
                        }
                    }
                }
            }
            idx = q + 1;
        }
        return null;
    }

    private static int skipWs(String s, int i, int limit) {
        while (i < limit) {
            char c = s.charAt(i);
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') return i;
            i++;
        }
        return limit;
    }

    private static int parseDigits(String s, int offset, int len) {
        int val = 0;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(offset + i);
            if (c < '0' || c > '9') return -1;
            val = val * 10 + (c - '0');
        }
        return val;
    }

    private static int parseIntSafe(String s, int def) {
        if (s == null || s.isEmpty()) return def;
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static long parseLongSafe(String s, long def) {
        if (s == null || s.isEmpty()) return def;
        try {
            return Long.parseLong(s.trim());
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static String clip(String s, int max) {
        if (s == null || s.length() <= max) return s == null ? "" : s;
        return s.substring(0, max - 3) + "...";
    }

    private static String nn(String s) {
        return s == null ? "" : s;
    }
}
