package com.walter.claudewilson.model;

import java.util.Locale;
import java.util.Random;

/**
 * Derives a variant of a device profile instead of only picking one out of a table.
 *
 * <p>The identity fields (brand, product, device, release, hardware, board) are kept as they are;
 * the per-build fields are regenerated with the same character classes as the template, and the
 * fingerprint is rebuilt from those fields. Keeping each position's character class matters: AOSP
 * sequence suffixes ({@code .015}) stay numeric, lowercase hex suffixes ({@code R.1e31d5}) stay
 * lowercase hex, and uppercase letters stay uppercase.
 *
 * <p>This is a pure function of the profile and a seed -- no clock, no device access -- so the same
 * seed always yields the same variant and the result can be asserted in a test (in particular:
 * it passes {@code FingerprintCoherenceProbe}).
 */
public final class PersonaSynth {

    private static final String DIGITS = "0123456789";
    private static final String UPPER_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String LOWER_HEX = "abcdef";
    private static final String LOWER_ALPHA = "abcdefghijklmnopqrstuvwxyz";
    /** How many trailing characters of a build field are treated as the varying part. */
    private static final int VARY_TAIL = 4;

    private PersonaSynth() {
    }

    /**
     * Returns a copy of {@code device} (14 fields, see PersonaPanel.DEV) with ID, incremental,
     * security patch and fingerprint regenerated.
     */
    public static String[] cross(String[] device, long seed) {
        if (device == null || device.length < 14) {
            return device;
        }
        Random random = new Random(seed);
        String[] out = device.clone();
        out[9] = vary(device[9], random);
        out[10] = vary(device[10], random);
        String idPatch = securityPatchFromBuildId(out[9]);
        out[13] = idPatch != null ? idPatch : patch(device[13], random);
        // Derived from this row's own identity, never edited from a template string: a row whose
        // stored fingerprint belonged to another product used to leak that product into the build.
        out[8] = fingerprint(device[2], device[5], device[4], device[11], out[9], out[10]);
        return out;
    }

    /**
     * Anchors a 14-field device profile to the real host Android generation ({@code hostSdkInt} /
     * {@code hostRelease}) so target processes never observe a spoofed {@code SDK_INT} that
     * disagrees with host ART/Bionic APIs or {@code SDK_INT_FULL}.
     *
     * <p>When the template's SDK differs from {@code hostSdkInt}, the build ID branch/date and
     * security patch are remapped together from the same year/month to match the host generation
     * and the fingerprint is rebuilt from the aligned fields.
     */
    public static String[] alignToHostSdk(String[] device, int hostSdkInt, String hostRelease,
                                          long seed) {
        if (device == null || device.length < 14 || hostSdkInt <= 0) {
            return device;
        }
        String[] out = device.clone();
        String targetRelease = (hostRelease != null && !hostRelease.trim().isEmpty())
                ? hostRelease.trim()
                : releaseForSdk(hostSdkInt);
        int templateSdk = parseSdk(device[12]);
        out[11] = targetRelease;
        out[12] = String.valueOf(hostSdkInt);
        if (templateSdk != hostSdkInt) {
            Random random = new Random(seed ^ 0x5A17B00DL);
            int[] ym = yearMonthForSdk(hostSdkInt, random);
            out[9] = remapBuildId(out[9], hostSdkInt, ym, random);
            out[13] = formatSecurityPatch(ym);
        }
        out[8] = fingerprint(out[2], out[5], out[4], out[11], out[9], out[10]);
        return out;
    }

    /** Canonical Android release string for an API level (33..37). */
    public static String releaseForSdk(int sdkInt) {
        switch (sdkInt) {
            case 33: return "13";
            case 34: return "14";
            case 35: return "15";
            case 36: return "16";
            case 37: return "17";
            default: return String.valueOf(Math.max(13, sdkInt - 20));
        }
    }

    /** Maps an Android release string ("13".."17") to its API level, or -1 if unsupported. */
    public static int sdkForRelease(String release) {
        if (release == null) {
            return -1;
        }
        switch (release.trim()) {
            case "13": return 33;
            case "14": return 34;
            case "15": return 35;
            case "16": return 36;
            case "17": return 37;
            default: return -1;
        }
    }

    /** Canonical AOSP release build-ID prefix for API 33..37. */
    public static String buildPrefixForSdk(int sdkInt) {
        if (sdkInt <= 33) return "TQ3A";
        if (sdkInt == 34) return "AP2A";
        if (sdkInt == 35) return "AP3A";
        if (sdkInt == 36) return "BP3A";
        return "CP1A";
    }

    /** Generates a coherent pair {@code [buildId, securityPatch]} from the same year/month. */
    public static String[] buildIdAndPatchForSdk(int sdkInt, Random random) {
        int[] ym = yearMonthForSdk(sdkInt, random);
        return new String[]{formatBuildId(sdkInt, ym, random), formatSecurityPatch(ym)};
    }

    /** Generates a realistic AOSP build ID ({@code PREFIX.YYMMDD.NNN}) for API 33..37. */
    public static String syntheticBuildIdForSdk(int sdkInt, Random random) {
        return formatBuildId(sdkInt, yearMonthForSdk(sdkInt, random), random);
    }

    /** Generates a realistic security patch date ({@code YYYY-MM-05}) for API 33..37. */
    public static String securityPatchForSdk(int sdkInt, Random random) {
        return formatSecurityPatch(yearMonthForSdk(sdkInt, random));
    }

    private static String formatBuildId(int sdkInt, int[] ym, Random random) {
        int seq = 1 + random.nextInt(49);
        return String.format(Locale.US, "%s.%02d%02d05.%03d",
                buildPrefixForSdk(sdkInt), ym[0] % 100, ym[1], seq);
    }

    private static String formatSecurityPatch(int[] ym) {
        return String.format(Locale.US, "%04d-%02d-05", ym[0], ym[1]);
    }

    private static String securityPatchFromBuildId(String id) {
        if (id == null || !id.matches("[A-Z0-9]{4}\\.\\d{6}\\.\\d{3}(?:\\.[A-Za-z0-9]+)?")) {
            return null;
        }
        int yy = Integer.parseInt(id.substring(5, 7));
        int mm = Integer.parseInt(id.substring(7, 9));
        if (mm < 1 || mm > 12) {
            return null;
        }
        return String.format(Locale.US, "20%02d-%02d-05", yy, mm);
    }

    private static int[] yearMonthForSdk(int sdkInt, Random random) {
        int baseYear;
        int baseMonth;
        int span;
        if (sdkInt <= 33) {
            baseYear = 2023;
            baseMonth = 1;
            span = 9; // 2023-01 .. 2023-09
        } else if (sdkInt == 34) {
            baseYear = 2024;
            baseMonth = 1;
            span = 8; // 2024-01 .. 2024-08
        } else if (sdkInt == 35) {
            baseYear = 2024;
            baseMonth = 10;
            span = 8; // 2024-10 .. 2025-05
        } else if (sdkInt == 36) {
            baseYear = 2025;
            baseMonth = 6;
            span = 11; // 2025-06 .. 2026-04
        } else {
            baseYear = 2026;
            baseMonth = 6;
            span = 6; // 2026-06 .. 2026-11
        }
        int total = (baseYear * 12 + (baseMonth - 1)) + random.nextInt(span);
        return new int[]{total / 12, (total % 12) + 1};
    }

    private static String remapBuildId(String id, int hostSdkInt, int[] ym, Random random) {
        if (id == null || id.isEmpty()) {
            return formatBuildId(hostSdkInt, ym, random);
        }
        // Standard AOSP or OEM-prefixed dotted build ID (e.g. AP3A.241005.015,
        // UP1A.231005.007, UKQ1.230804.001, AP3A.240905.015.A2).
        if (id.matches("[A-Z0-9]{4}\\.\\d{6}\\.\\d{3}(?:\\.[A-Za-z0-9]+)?")) {
            String base = formatBuildId(hostSdkInt, ym, random);
            int thirdDot = id.indexOf('.', 12);
            return thirdDot > 0 ? base + id.substring(thirdDot) : base;
        }
        // Non-AOSP vendor IDs (e.g. OxygenOS CPH2653_15.0.0.401): keep structure intact.
        return id;
    }

    private static int parseSdk(String raw) {
        if (raw == null || raw.isEmpty()) {
            return -1;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    /**
     * Keeps the leading characters and regenerates the tail with per-character isomorphic classes:
     * digits stay digits, uppercase letters stay uppercase, lowercase hex stays lowercase hex,
     * other lowercase letters stay lowercase, and punctuation is preserved verbatim.
     */
    static String vary(String template, Random random) {
        if (template == null || template.isEmpty()) {
            return template;
        }
        boolean numeric = template.matches("\\d+");
        boolean lowercaseHexOnly = hasOnlyHexLowercase(template);
        int keep = Math.max(0, template.length() - VARY_TAIL);
        StringBuilder out = new StringBuilder(template.substring(0, keep));
        for (int i = keep; i < template.length(); i++) {
            char original = template.charAt(i);
            if (original >= '0' && original <= '9') {
                char next = DIGITS.charAt(random.nextInt(DIGITS.length()));
                // A pure numeric field must not gain a leading zero.
                if (numeric && out.length() == 0 && next == '0') {
                    next = '1';
                }
                out.append(next);
            } else if (original >= 'A' && original <= 'Z') {
                out.append(UPPER_ALPHA.charAt(random.nextInt(UPPER_ALPHA.length())));
            } else if (original >= 'a' && original <= 'z') {
                String pool = (lowercaseHexOnly && original <= 'f') ? LOWER_HEX : LOWER_ALPHA;
                out.append(pool.charAt(random.nextInt(pool.length())));
            } else {
                out.append(original);
            }
        }
        return out.toString();
    }

    private static boolean hasOnlyHexLowercase(String s) {
        boolean sawLower = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'a' && c <= 'z') {
                sawLower = true;
                if (c > 'f') {
                    return false;
                }
            }
        }
        return sawLower;
    }

    /** Moves the security patch a few months back from the template, on the first of the month. */
    static String patch(String template, Random random) {
        if (template == null || !template.matches("\\d{4}-\\d{2}-\\d{2}")) {
            return template;
        }
        int year = Integer.parseInt(template.substring(0, 4));
        int month = Integer.parseInt(template.substring(5, 7));
        int back = random.nextInt(12);
        month -= back;
        while (month < 1) {
            month += 12;
            year--;
        }
        return String.format(Locale.US, "%04d-%02d-01", year, month);
    }

    /**
     * The canonical build fingerprint of an identity: {@code brand/product/device:release/id/
     * incremental:user/release-keys}.
     *
     * <p>Single source for both layers -- the injected process and the system properties -- so the
     * two can never disagree, and no segment can come from a different device.
     */
    public static String fingerprint(String brand, String product, String device,
                                     String release, String buildId, String incremental) {
        if (brand == null || product == null || device == null || release == null
                || buildId == null || incremental == null) {
            return null;
        }
        return brand + "/" + product + "/" + device + ":" + release + "/" + buildId
                + "/" + incremental + ":user/release-keys";
    }

    /**
     * Derives coherent {@code {SOC_MANUFACTURER, SOC_MODEL, SKU}} values for a device profile so
     * {@code Build.SOC_MANUFACTURER}, {@code Build.SOC_MODEL}, {@code Build.SKU}, and the matching
     * {@code ro.soc.*} / {@code ro.boot.hardware.sku} properties agree with the spoofed device.
     */
    public static String[] socFor(String manufacturer, String model, String device,
                                  String hardware, String board) {
        String mfr = manufacturer == null ? "" : manufacturer.trim();
        String mdl = model == null ? "" : model.trim();
        String dev = device == null ? "" : device.trim().toLowerCase(Locale.ROOT);
        String hw = hardware == null ? "" : hardware.trim().toLowerCase(Locale.ROOT);
        String brd = board == null ? "" : board.trim().toLowerCase(Locale.ROOT);

        if ("google".equalsIgnoreCase(mfr)) {
            if ("lynx".equals(dev)) {
                return new String[]{"Google", "Tensor G2", "GHL1X"};
            }
            if ("husky".equals(dev)) {
                return new String[]{"Google", "Tensor G3", "GC3VE"};
            }
            if ("akita".equals(dev)) {
                return new String[]{"Google", "Tensor G3", "GKV4X"};
            }
            if ("tokay".equals(dev)) {
                return new String[]{"Google", "Tensor G4", "G2YBB"};
            }
            if ("caiman".equals(dev)) {
                return new String[]{"Google", "Tensor G4", "GR83Y"};
            }
            if ("komodo".equals(dev)) {
                return new String[]{"Google", "Tensor G4", "GGX8B"};
            }
            if ("comet".equals(dev)) {
                return new String[]{"Google", "Tensor G4", "GC15S"};
            }
            if ("tegu".equals(dev)) {
                return new String[]{"Google", "Tensor G4", "GXQ96"};
            }
            if ("blazer".equals(dev)) {
                return new String[]{"Google", "Tensor G5", "GEHN3"};
            }
            return new String[]{"Google", "Tensor", mdl.isEmpty() ? dev : mdl};
        }
        if ("sun".equals(brd)) {
            return new String[]{"QTI", "SM8750", mdl};
        }
        if ("kalama".equals(brd)) {
            String soc = mdl.toUpperCase(Locale.ROOT).startsWith("SM-S918") ? "SM8550" : "SM8650";
            return new String[]{"QTI", soc, mdl};
        }
        if ("s5e8845".equals(hw) || "erd8845".equals(brd)) {
            return new String[]{"Samsung", "Exynos 1480", mdl};
        }
        if (hw.startsWith("mt")) {
            return new String[]{"Mediatek", hw.toUpperCase(Locale.ROOT), mdl};
        }
        if ("qcom".equals(hw) || hw.startsWith("qcom")) {
            String soc = brd.isEmpty() ? "QCOM" : brd.toUpperCase(Locale.ROOT);
            return new String[]{"QTI", soc, mdl};
        }
        String fallbackMfr = mfr.isEmpty() ? "QTI" : mfr;
        String fallbackSoc = !brd.isEmpty() ? brd.toUpperCase(Locale.ROOT)
                : (!hw.isEmpty() ? hw.toUpperCase(Locale.ROOT) : "UNKNOWN");
        return new String[]{fallbackMfr, fallbackSoc, mdl};
    }

    /**
     * Derives a deterministic RFC 4122 UUIDv4 advertising identifier from the persona's seed
     * (typically {@code androidId}) so switching personas produces a distinct, stable ad ID.
     */
    public static String advertisingId(String seed) {
        if (seed == null || seed.trim().isEmpty()) {
            return "";
        }
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] h = md.digest(("cw-adid:" + seed.trim())
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            h[6] = (byte) ((h[6] & 0x0F) | 0x40);
            h[8] = (byte) ((h[8] & 0x3F) | 0x80);
            return String.format(Locale.US,
                    "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                    h[0] & 0xFF, h[1] & 0xFF, h[2] & 0xFF, h[3] & 0xFF,
                    h[4] & 0xFF, h[5] & 0xFF,
                    h[6] & 0xFF, h[7] & 0xFF,
                    h[8] & 0xFF, h[9] & 0xFF,
                    h[10] & 0xFF, h[11] & 0xFF, h[12] & 0xFF, h[13] & 0xFF,
                    h[14] & 0xFF, h[15] & 0xFF);
        } catch (Throwable ignored) {
            return "";
        }
    }

    /**
     * Derives a deterministic RFC 4122 UUIDv4 Google Play AppSet ID from the persona's seed AND
     * the target package's {@code firstInstallTime}: stays stable across normal app updates and
     * reboots, auto-rotates on target uninstall+reinstall, and rotates on persona/account reset.
     */
    public static String appSetId(String seed, long firstInstallTime) {
        if (seed == null || seed.trim().isEmpty()) {
            return "";
        }
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            String material = "cw-appset:" + seed.trim() + ":" + Math.max(0L, firstInstallTime);
            byte[] h = md.digest(material.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            h[6] = (byte) ((h[6] & 0x0F) | 0x40);
            h[8] = (byte) ((h[8] & 0x3F) | 0x80);
            return String.format(Locale.US,
                    "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                    h[0] & 0xFF, h[1] & 0xFF, h[2] & 0xFF, h[3] & 0xFF,
                    h[4] & 0xFF, h[5] & 0xFF,
                    h[6] & 0xFF, h[7] & 0xFF,
                    h[8] & 0xFF, h[9] & 0xFF,
                    h[10] & 0xFF, h[11] & 0xFF, h[12] & 0xFF, h[13] & 0xFF,
                    h[14] & 0xFF, h[15] & 0xFF);
        } catch (Throwable ignored) {
            return "";
        }
    }

    /** Derives a persona-aligned Build.BOOTLOADER string when device spoofing is active. */
    public static String syntheticBootloader(String brand, String device, String model,
                                             String buildId, String incremental) {
        String br = brand == null ? "" : brand.trim().toLowerCase(Locale.ROOT);
        String dev = sanitizeAlnum(device, "device").toLowerCase(Locale.ROOT);
        String mdl = sanitizeAlnum(model, "MODEL").toUpperCase(Locale.ROOT);
        String tag = shortBuildTag(buildId, incremental);
        if (br.contains("google")) {
            return dev + "-1.2-" + numericTail(incremental, buildId, 8);
        }
        if (br.contains("samsung")) {
            String code = mdl.startsWith("SM") && mdl.length() > 2 ? mdl.substring(2) : mdl;
            return code + "XXS1" + tag;
        }
        return dev + "-" + tag;
    }

    /** Derives a persona-aligned Build.getRadioVersion() baseband string when device spoofing is active. */
    public static String syntheticRadioVersion(String brand, String device, String model,
                                               String buildId, String incremental) {
        String br = brand == null ? "" : brand.trim().toLowerCase(Locale.ROOT);
        String mdl = sanitizeAlnum(model, "MODEL").toUpperCase(Locale.ROOT);
        String tag = shortBuildTag(buildId, incremental);
        if (br.contains("google")) {
            String ymd = buildDate6(buildId);
            return "g5300q-" + ymd + "-B-" + numericTail(incremental, buildId, 8);
        }
        if (br.contains("samsung")) {
            String code = mdl.startsWith("SM") && mdl.length() > 2 ? mdl.substring(2) : mdl;
            return code + "XXU1" + tag;
        }
        return "MPSS.DE.3.0-" + tag;
    }

    /** Derives a model-aligned MMS User-Agent string so TelephonyManager.getMmsUserAgent() never leaks host OEM. */
    public static String syntheticMmsUserAgent(String model) {
        if (model == null || model.trim().isEmpty()) {
            return "Android-Mms/2.0";
        }
        String clean = model.trim().replaceAll("[^A-Za-z0-9._-]+", "-");
        return clean.isEmpty() ? "Android-Mms/2.0" : (clean + "/Android-Mms/2.0");
    }

    private static String sanitizeAlnum(String raw, String fallback) {
        if (raw == null) return fallback;
        String s = raw.replaceAll("[^A-Za-z0-9]", "");
        return s.isEmpty() ? fallback : s;
    }

    private static String shortBuildTag(String buildId, String incremental) {
        String src = (incremental != null && !incremental.trim().isEmpty())
                ? incremental.trim() : (buildId == null ? "A1B2C3" : buildId.trim());
        String clean = src.replaceAll("[^A-Za-z0-9]", "").toUpperCase(Locale.ROOT);
        if (clean.length() >= 6) {
            return clean.substring(clean.length() - 6);
        }
        return (clean + "A1B2C3").substring(0, 6);
    }

    private static String numericTail(String incremental, String buildId, int digits) {
        String src = (incremental != null ? incremental : "") + (buildId != null ? buildId : "");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < src.length(); i++) {
            char c = src.charAt(i);
            if (c >= '0' && c <= '9') sb.append(c);
        }
        while (sb.length() < digits) sb.append('0');
        return sb.substring(sb.length() - digits);
    }

    private static String buildDate6(String buildId) {
        if (buildId != null) {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\d{6})").matcher(buildId);
            if (m.find()) return m.group(1);
        }
        return "250305";
    }

    /** Partition build fingerprint properties checked by Android {@code Build.getFingerprintedPartitions()}. */
    public static final String[] PARTITION_FINGERPRINT_PROPS = {
            "ro.system.build.fingerprint",
            "ro.system_ext.build.fingerprint",
            "ro.system_dlkm.build.fingerprint",
            "ro.product.build.fingerprint",
            "ro.vendor.build.fingerprint",
            "ro.vendor_dlkm.build.fingerprint",
            "ro.odm.build.fingerprint",
            "ro.odm_dlkm.build.fingerprint",
            "ro.bootimage.build.fingerprint",
    };

    /**
     * Aligns a {@code Build.Partition} fingerprint to {@code spoofedFingerprint} when active, and
     * sanitizes non-release build type/tags ({@code userdebug}/{@code eng}/{@code test-keys}/
     * {@code dev-keys}) to {@code user/release-keys} so partition metadata never contradicts
     * {@code Build.FINGERPRINT}, {@code Build.TYPE}, or {@code Build.TAGS}.
     */
    public static String alignPartitionFingerprint(String rawFingerprint, String spoofedFingerprint) {
        String base = (spoofedFingerprint != null && !spoofedFingerprint.trim().isEmpty())
                ? spoofedFingerprint.trim()
                : (rawFingerprint == null ? "" : rawFingerprint.trim());
        if (base.isEmpty()) {
            return base;
        }
        int lastColon = base.lastIndexOf(':');
        if (lastColon <= 0 || lastColon + 1 >= base.length()) {
            return base;
        }
        String tail = base.substring(lastColon + 1);
        int slash = tail.indexOf('/');
        if (slash <= 0 || slash + 1 >= tail.length()) {
            return base;
        }
        String type = tail.substring(0, slash);
        String tags = tail.substring(slash + 1);
        boolean dirtyType = !"user".equals(type);
        boolean dirtyTags = !"release-keys".equals(tags);
        if (!dirtyType && !dirtyTags) {
            return base;
        }
        return base.substring(0, lastColon + 1) + "user/release-keys";
    }

    /**
     * Derives a deterministic 32-byte synthetic Widevine {@code deviceUniqueId} from the persona
     * seed and target {@code firstInstallTime}: stable within one install/persona and
     * automatically rotates on persona switch, account reset, or uninstall+reinstall.
     */
    public static byte[] widevineDeviceUniqueId(String seed, long firstInstallTime) {
        if (seed == null || seed.trim().isEmpty()) {
            return new byte[0];
        }
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            String material = "cw-widevine-id-v1:" + seed.trim() + ":" + Math.max(0L, firstInstallTime);
            return md.digest(material.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    /**
     * All zero-arg {@code WifiManager.is*Supported()} hardware capability probes audited in
     * {@code Claude v1.261211.19 (26121119)}.
     */
    public static final String[] WIFI_CAPABILITY_METHODS = {
            "is5GHzBandSupported",
            "is6GHzBandSupported",
            "is60GHzBandSupported",
            "isEasyConnectSupported",
            "isEnhancedOpenSupported",
            "isEnhancedPowerReportingSupported",
            "isP2pSupported",
            "isPreferredNetworkOffloadSupported",
            "isStaApConcurrencySupported",
            "isTdlsSupported",
            "isWapiSupported",
            "isWpa3SaeSupported",
            "isWpa3SuiteBSupported",
    };

    /**
     * Returns persona-consistent Wi-Fi hardware capability flags for {@code WifiManager}.
     * <ul>
     *   <li>When {@code deviceSpoofed} is {@code false} (keeping the real hardware model), ONLY
     *       {@code isWapiSupported()} (China GB 15629.11 standard) is forced {@code false} on
     *       overseas personas; all other hardware band/protocol queries return {@code null}
     *       (pass-through real hardware so older phones never falsely claim Wi-Fi 7 / 6GHz).</li>
     *   <li>When {@code deviceSpoofed} is {@code true}, all 13 zero-arg capability flags are
     *       aligned to a modern overseas flagship profile.</li>
     * </ul>
     */
    public static Boolean wifiCapabilitySupport(String methodName, String countryIso,
                                                int hostSdkInt, boolean deviceSpoofed) {
        if (methodName == null || methodName.isEmpty()) {
            return null;
        }
        String iso = countryIso == null ? "" : countryIso.trim().toUpperCase(Locale.ROOT);
        if ("isWapiSupported".equals(methodName)) {
            if (!deviceSpoofed) {
                return (!iso.isEmpty() && !"CN".equals(iso)) ? Boolean.FALSE : null;
            }
            return Boolean.valueOf("CN".equals(iso));
        }
        if (!deviceSpoofed) {
            return null;
        }
        if ("is60GHzBandSupported".equals(methodName)) {
            return Boolean.FALSE;
        }
        if ("is6GHzBandSupported".equals(methodName)) {
            return Boolean.valueOf(hostSdkInt >= 30);
        }
        if ("is5GHzBandSupported".equals(methodName)
                || "isEasyConnectSupported".equals(methodName)
                || "isEnhancedOpenSupported".equals(methodName)
                || "isEnhancedPowerReportingSupported".equals(methodName)
                || "isP2pSupported".equals(methodName)
                || "isPreferredNetworkOffloadSupported".equals(methodName)
                || "isStaApConcurrencySupported".equals(methodName)
                || "isTdlsSupported".equals(methodName)
                || "isWpa3SaeSupported".equals(methodName)
                || "isWpa3SuiteBSupported".equals(methodName)) {
            return Boolean.TRUE;
        }
        return null;
    }

    /** Convenience overload assuming {@code deviceSpoofed = true}. */
    public static Boolean wifiCapabilitySupport(String methodName, String countryIso, int hostSdkInt) {
        return wifiCapabilitySupport(methodName, countryIso, hostSdkInt, true);
    }

    /**
     * Persona-consistent answer for {@code WifiManager.isWifiStandardSupported(int)}:
     * supports Legacy (1), 11n (4), 11ac (5), 11ax (6); denies 11ad 60GHz (7); enables 11be
     * Wi-Fi 7 (8) on Android 14+ (API 34+).
     */
    public static boolean wifiStandardSupport(int standard, int hostSdkInt) {
        switch (standard) {
            case 1: // WIFI_STANDARD_LEGACY
            case 4: // WIFI_STANDARD_11N
            case 5: // WIFI_STANDARD_11AC
            case 6: // WIFI_STANDARD_11AX
                return true;
            case 8: // WIFI_STANDARD_11BE
                return hostSdkInt >= 34;
            default:
                return false;
        }
    }

    /**
     * Decides whether an {@code InputMethodSubtype} locale/language tag is consistent with the
     * active overseas persona. Filters out restricted-region keyboard subtypes (e.g. {@code zh_CN},
     * {@code zh_HK}, {@code zh_MO}, {@code ru_RU}) unless explicitly matching the persona locale
     * or country.
     */
    public static boolean isImeSubtypeAllowed(String subtypeLocale, String subtypeLangTag,
                                              String personaLocale, String personaCountryIso) {
        String raw = (subtypeLangTag != null && !subtypeLangTag.trim().isEmpty())
                ? subtypeLangTag.trim()
                : (subtypeLocale == null ? "" : subtypeLocale.trim());
        if (raw.isEmpty()) {
            return true;
        }
        String norm = raw.replace('_', '-').toLowerCase(Locale.ROOT);
        String[] parts = norm.split("-");
        String lang = parts.length > 0 ? parts[0] : "";
        String region = "";
        for (int i = 1; i < parts.length; i++) {
            if (parts[i].length() == 2 && parts[i].matches("[a-z]{2}")) {
                region = parts[i];
                break;
            }
        }
        String pNorm = personaLocale == null ? "" : personaLocale.trim().replace('_', '-').toLowerCase(Locale.ROOT);
        String pLang = pNorm.contains("-") ? pNorm.substring(0, pNorm.indexOf('-')) : pNorm;
        String pIso = personaCountryIso == null ? "" : personaCountryIso.trim().toLowerCase(Locale.ROOT);
        if (pIso.isEmpty() && pNorm.contains("-")) {
            String[] pp = pNorm.split("-");
            for (int i = 1; i < pp.length; i++) {
                if (pp[i].length() == 2 && pp[i].matches("[a-z]{2}")) {
                    pIso = pp[i];
                    break;
                }
            }
        }
        if ("zh".equals(lang) || "cn".equals(region) || "hk".equals(region) || "mo".equals(region)) {
            if ("zh".equals(pLang) && ("tw".equals(pIso) || "sg".equals(pIso))) {
                return !"cn".equals(region) && !"hk".equals(region) && !"mo".equals(region)
                        && !norm.contains("hans");
            }
            return "cn".equals(pIso) || "hk".equals(pIso) || "mo".equals(pIso);
        }
        if ("ru".equals(lang) || "ru".equals(region) || "by".equals(region)
                || "kp".equals(region) || "ir".equals(region) || "cu".equals(region)
                || "sy".equals(region)) {
            return !pIso.isEmpty() && pIso.equals(region);
        }
        return true;
    }

    /** Standard overseas/AOSP keyboard packages allowed under an overseas persona allowlist. */
    public static final String[] STANDARD_OVERSEAS_IME_PACKAGES = {
            "com.google.android.inputmethod.latin",
            "com.samsung.android.honeyboard",
            "com.android.inputmethod.latin",
            "com.touchtype.swiftkey",
    };

    /** Returns true when the active persona targets an overseas (non-CN) region. */
    public static boolean isOverseasPersona(String countryIso, String locale) {
        String iso = countryIso == null ? "" : countryIso.trim().toUpperCase(Locale.ROOT);
        if (!iso.isEmpty()) {
            return !"CN".equals(iso);
        }
        String loc = locale == null ? "" : locale.trim().replace('_', '-').toLowerCase(Locale.ROOT);
        return !loc.isEmpty() && !loc.endsWith("-cn") && !"zh-cn".equals(loc);
    }

    /**
     * Allowlist check for IME packages under an overseas persona. Rather than playing blacklist
     * whack-a-mole against diverse domestic/custom IMEs (WeType, Sogou OEM builds, Baidu, Rime,
     * Fcitx5, etc.), only standard overseas/AOSP keyboard packages are kept.
     */
    public static boolean isImePackageAllowed(String pkg, String countryIso, String locale) {
        if (pkg == null || pkg.trim().isEmpty()) {
            return false;
        }
        if (!isOverseasPersona(countryIso, locale)) {
            return true;
        }
        String clean = pkg.trim();
        for (String allowed : STANDARD_OVERSEAS_IME_PACKAGES) {
            if (allowed.equals(clean)) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code [packageName, serviceClassName]} for the canonical overseas IME of a brand. */
    public static String[] canonicalImeComponent(String spoofBrand) {
        String br = spoofBrand == null ? "" : spoofBrand.trim().toLowerCase(Locale.ROOT);
        if (br.contains("samsung")) {
            return new String[]{
                    "com.samsung.android.honeyboard",
                    "com.samsung.android.honeyboard.service.HoneyBoardService"
            };
        }
        return new String[]{
                "com.google.android.inputmethod.latin",
                "com.android.inputmethod.latin.LatinIME"
        };
    }

    /** Returns the canonical Android Settings.Secure IME component ID ({@code pkg/cls}). */
    public static String canonicalImeId(String spoofBrand) {
        String[] comp = canonicalImeComponent(spoofBrand);
        return comp[0] + "/" + comp[1];
    }

    /**
     * Returns {@code [underscoreLocale, bcp47LanguageTag]} for synthesizing a persona-aligned
     * {@code InputMethodSubtype} (e.g. {@code ["en_US", "en-US"]}, {@code ["ja_JP", "ja-JP"]}).
     */
    public static String[] canonicalImeLocale(String personaLocale, String personaCountryIso) {
        String raw = personaLocale == null ? "" : personaLocale.trim().replace('_', '-');
        if (!raw.isEmpty() && isImeSubtypeAllowed(raw.replace('-', '_'), raw, personaLocale, personaCountryIso)) {
            String[] parts = raw.split("-");
            String lang = parts[0].toLowerCase(Locale.ROOT);
            String reg = parts.length >= 2 && parts[1].length() == 2
                    ? parts[1].toUpperCase(Locale.ROOT)
                    : (personaCountryIso != null && personaCountryIso.trim().length() == 2
                    ? personaCountryIso.trim().toUpperCase(Locale.ROOT) : "US");
            return new String[]{lang + "_" + reg, lang + "-" + reg};
        }
        String iso = personaCountryIso == null ? "" : personaCountryIso.trim().toUpperCase(Locale.ROOT);
        if ("JP".equals(iso)) return new String[]{"ja_JP", "ja-JP"};
        if ("KR".equals(iso)) return new String[]{"ko_KR", "ko-KR"};
        if ("GB".equals(iso)) return new String[]{"en_GB", "en-GB"};
        if ("AU".equals(iso)) return new String[]{"en_AU", "en-AU"};
        if ("DE".equals(iso)) return new String[]{"de_DE", "de-DE"};
        if ("FR".equals(iso)) return new String[]{"fr_FR", "fr-FR"};
        return new String[]{"en_US", "en-US"};
    }

    /**
     * Sanitizes {@code Settings.Secure.enabled_input_methods} using the overseas IME allowlist,
     * stripping subtype hashes and non-whitelisted IMEs and falling back to the canonical IME ID.
     */
    public static String sanitizeSecureEnabledImes(String raw, String spoofBrand,
                                                   String countryIso, String locale) {
        if (!isOverseasPersona(countryIso, locale)) {
            return raw == null ? "" : raw;
        }
        StringBuilder out = new StringBuilder();
        if (raw != null && !raw.trim().isEmpty()) {
            String[] entries = raw.split(":");
            for (String entry : entries) {
                String item = entry.trim();
                if (item.isEmpty()) continue;
                int semi = item.indexOf(';');
                String comp = semi >= 0 ? item.substring(0, semi) : item;
                int slash = comp.indexOf('/');
                String pkg = slash > 0 ? comp.substring(0, slash) : comp;
                if (isImePackageAllowed(pkg, countryIso, locale)) {
                    if (out.length() > 0) out.append(':');
                    out.append(comp);
                }
            }
        }
        return out.length() > 0 ? out.toString() : canonicalImeId(spoofBrand);
    }

    /** Sanitizes {@code Settings.Secure.default_input_method} using the overseas IME allowlist. */
    public static String sanitizeSecureDefaultIme(String raw, String spoofBrand,
                                                  String countryIso, String locale) {
        if (!isOverseasPersona(countryIso, locale)) {
            return raw == null ? "" : raw;
        }
        if (raw != null && !raw.trim().isEmpty()) {
            String clean = raw.trim();
            int slash = clean.indexOf('/');
            String pkg = slash > 0 ? clean.substring(0, slash) : clean;
            if (isImePackageAllowed(pkg, countryIso, locale)) {
                return clean;
            }
        }
        return canonicalImeId(spoofBrand);
    }

    /**
     * Maintained pool of domestic Chinese OEM brands/manufacturers. Devices matching this pool
     * are excluded from overseas spoof presets and receive a non-blocking recommendation to enable
     * device spoofing when running an overseas persona.
     */
    public static final String[] DOMESTIC_OEM_BRANDS = {
            "xiaomi", "redmi", "poco", "blackshark", "mi",
            "huawei", "honor",
            "oppo", "oneplus", "realme",
            "vivo", "iqoo",
            "meizu",
            "zte", "nubia", "redmagic",
            "lenovo", "zuk",
            "smartisan", "coolpad", "gionee", "leeco", "letv", "hisense", "qiku", "360",
            "tecno", "infinix", "itel", "transsion",
            "doogee", "umidigi", "oukitel", "cubot", "ulefone",
    };

    /**
     * Returns true when the given device metadata represents a China-market / domestic-ROM device
     * that should be advised to enable device spoofing on overseas personas:
     * <ul>
     *   <li>Unmistakable China-ROM firmware markers ({@code CNXM}, {@code coloros_cn},
     *       {@code originos}, {@code _cn/}, {@code /cn_}, {@code chc}, {@code zcu}, {@code zcs})
     *       match regardless of brand.</li>
     *   <li>Devices matching {@link #DOMESTIC_OEM_BRANDS} return {@code false} when they carry
     *       verified global/overseas SKU + ROM signatures (e.g. Xiaomi {@code *G} +
     *       {@code _global}/{@code _eea}/{@code MIXM}/{@code EUXM}, OnePlus/OPPO {@code CPH*} +
     *       {@code EEA}/{@code EE}, vivo {@code _eea}/{@code _global}), avoiding false positives
     *       on genuine overseas editions while still flagging China-market editions ({@code *C},
     *       {@code P*} China SKU, {@code CNXM}, LineageOS/legacy domestic hardware).</li>
     * </ul>
     */
    public static boolean isDomesticOemDevice(String manufacturer, String brand,
                                              String model, String fingerprint) {
        String fp = fingerprint == null ? "" : fingerprint.trim().toLowerCase(Locale.ROOT);
        if (!fp.isEmpty() && hasChinaFirmwareMarker(fp)) {
            return true;
        }
        boolean domesticBrand = matchesDomesticBrandToken(manufacturer)
                || matchesDomesticBrandToken(brand);
        if (!domesticBrand && !fp.isEmpty()) {
            int slash = fp.indexOf('/');
            if (slash > 0 && matchesDomesticBrandToken(fp.substring(0, slash))) {
                domesticBrand = true;
            }
        }
        String mdl = model == null ? "" : model.trim().toLowerCase(Locale.ROOT);
        if (!domesticBrand && (mdl.startsWith("mi ") || mdl.startsWith("redmi ")
                || mdl.startsWith("poco ") || mdl.startsWith("oneplus ")
                || mdl.startsWith("oppo ") || mdl.startsWith("vivo ")
                || mdl.startsWith("iqoo ") || mdl.startsWith("huawei ")
                || mdl.startsWith("honor ") || mdl.startsWith("realme ")
                || mdl.startsWith("meizu ") || mdl.startsWith("nubia "))) {
            domesticBrand = true;
        }
        if (!domesticBrand) {
            return false;
        }
        return !isVerifiedGlobalEdition(manufacturer, brand, model, fp);
    }

    private static boolean hasChinaFirmwareMarker(String lowFp) {
        return lowFp.contains("cnxm")
                || lowFp.contains("coloros_cn")
                || lowFp.contains("originos")
                || lowFp.contains("_cn/")
                || lowFp.contains("/cn_")
                || lowFp.contains("chc")
                || lowFp.contains("zcu")
                || lowFp.contains("zcs");
    }

    /**
     * Distinguishes genuine overseas/international editions of Chinese-origin brands (e.g.
     * Xiaomi Global/EEA {@code *G + MIXM/EUXM}, OnePlus EU/NA {@code CPH* + EEA/EE}) from
     * China-market SKUs or unverified/custom ROM builds.
     */
    public static boolean isVerifiedGlobalEdition(String manufacturer, String brand,
                                                  String model, String fingerprint) {
        String mfr = manufacturer == null ? "" : manufacturer.trim().toLowerCase(Locale.ROOT);
        String br = brand == null ? "" : brand.trim().toLowerCase(Locale.ROOT);
        String mdl = model == null ? "" : model.trim().toUpperCase(Locale.ROOT);
        String fp = fingerprint == null ? "" : fingerprint.trim().toLowerCase(Locale.ROOT);
        if (fp.isEmpty() || hasChinaFirmwareMarker(fp)) {
            return false;
        }
        // Reject India-only / Russia-only regional ROMs from verified Tier-1 global editions.
        if (fp.contains("_in/") || fp.contains("_ind/") || fp.contains("in/")
                || fp.contains("inxm") || fp.contains("ruxm")) {
            return false;
        }
        boolean isXiaomiFamily = mfr.contains("xiaomi") || br.contains("xiaomi")
                || br.contains("poco") || br.contains("redmi");
        if (isXiaomiFamily) {
            boolean globalModel = mdl.length() >= 7 && mdl.endsWith("G") && !mdl.endsWith("CG_CN");
            boolean globalRom = fp.contains("_global/") || fp.contains("_eea/")
                    || fp.contains("mixm") || fp.contains("euxm")
                    || fp.contains("jpxm") || fp.contains("twxm");
            return globalModel && globalRom;
        }
        boolean isOnePlusOppo = mfr.contains("oneplus") || br.contains("oneplus")
                || mfr.contains("oppo") || br.contains("oppo");
        if (isOnePlusOppo) {
            // Domestic China SKUs start with P* (PJD110, PJZ110, PHB110); international SKUs use CPH*.
            boolean globalModel = mdl.startsWith("CPH")
                    || "NE2215".equals(mdl) || "NE2213".equals(mdl)
                    || "LE2125".equals(mdl) || "LE2123".equals(mdl)
                    || "LE2115".equals(mdl) || "LE2113".equals(mdl);
            boolean globalRom = fp.contains("eea/") || fp.contains("ee/")
                    || fp.contains("_eea") || fp.contains("_eu")
                    || fp.contains("_na") || fp.contains("_global");
            return globalModel && globalRom;
        }
        boolean isVivo = mfr.contains("vivo") || br.contains("vivo");
        if (isVivo) {
            boolean chinaModel = mdl.endsWith("A");
            boolean globalRom = fp.contains("_eea/") || fp.contains("_global/");
            return !chinaModel && globalRom;
        }
        return false;
    }

    private static boolean matchesDomesticBrandToken(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        String low = raw.trim().toLowerCase(Locale.ROOT);
        for (String b : DOMESTIC_OEM_BRANDS) {
            if (low.equals(b)) {
                return true;
            }
        }
        String[] tokens = low.split("[^a-z0-9]+");
        for (String tok : tokens) {
            if (tok.isEmpty()) continue;
            for (String b : DOMESTIC_OEM_BRANDS) {
                if (tok.equals(b)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Non-blocking recommendation check: returns true when an overseas persona is active on a
     * domestic OEM host device and the user has not yet enabled device spoofing.
     */
    public static boolean shouldRecommendDeviceSpoof(boolean hasOverseasPersona,
                                                     boolean hasDeviceOverride,
                                                     String hostManufacturer,
                                                     String hostBrand,
                                                     String hostModel,
                                                     String hostFingerprint) {
        if (!hasOverseasPersona || hasDeviceOverride) {
            return false;
        }
        return isDomesticOemDevice(hostManufacturer, hostBrand, hostModel, hostFingerprint);
    }
}
