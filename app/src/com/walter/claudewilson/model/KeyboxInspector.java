package com.walter.claudewilson.model;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.security.auth.x500.X500Principal;

/**
 * Pure-Java X.509 and configuration validator for TrickyStore and PlayIntegrityFix files.
 *
 * <p>Operates strictly on JDK 8 standard crypto primitives with zero Android dependencies.
 */
public final class KeyboxInspector {

    private static final String PEM_BEGIN = "-----BEGIN CERTIFICATE-----";
    private static final String PEM_END = "-----END CERTIFICATE-----";
    private static final BigInteger AOSP_SW_SERIAL = BigInteger.valueOf(4097L);

    private KeyboxInspector() {
    }

    public static final class KeyboxReport {
        public final boolean hasBom;
        public final boolean hasDoctype;
        public final int certCount;
        public final boolean aospSoftwareChain;
        public final boolean anyExpired;
        public final boolean anyNotYetValid;
        public final long earliestNotAfterMs;
        public final String parseError;

        public KeyboxReport(boolean hasBom, boolean hasDoctype, int certCount,
                            boolean aospSoftwareChain, boolean anyExpired,
                            boolean anyNotYetValid, long earliestNotAfterMs,
                            String parseError) {
            this.hasBom = hasBom;
            this.hasDoctype = hasDoctype;
            this.certCount = certCount;
            this.aospSoftwareChain = aospSoftwareChain;
            this.anyExpired = anyExpired;
            this.anyNotYetValid = anyNotYetValid;
            this.earliestNotAfterMs = earliestNotAfterMs;
            this.parseError = parseError == null ? "" : parseError;
        }
    }

    /** Inspects raw {@code keybox.xml} bytes for UTF-8 BOM, XXE/DOCTYPE, and X.509 chain health. */
    public static KeyboxReport inspectXml(byte[] rawBytes, long nowEpochMs) {
        if (rawBytes == null || rawBytes.length == 0) {
            return new KeyboxReport(false, false, 0, false, false, false, 0L, "empty-keybox");
        }
        boolean byteBom = rawBytes.length >= 3
                && (rawBytes[0] & 0xFF) == 0xEF
                && (rawBytes[1] & 0xFF) == 0xBB
                && (rawBytes[2] & 0xFF) == 0xBF;
        int offset = byteBom ? 3 : 0;
        String text = new String(rawBytes, offset, rawBytes.length - offset, StandardCharsets.UTF_8);
        return inspectXml(text, byteBom, nowEpochMs);
    }

    /** Inspects decoded {@code keybox.xml} text combined with an optional external BOM flag. */
    public static KeyboxReport inspectXml(String xmlText, boolean externalBomFlag, long nowEpochMs) {
        if (xmlText == null) {
            return new KeyboxReport(externalBomFlag, false, 0, false, false, false, 0L,
                    "null-keybox");
        }
        boolean hasBom = externalBomFlag || (!xmlText.isEmpty() && xmlText.charAt(0) == '\uFEFF');
        String body = (!xmlText.isEmpty() && xmlText.charAt(0) == '\uFEFF')
                ? xmlText.substring(1) : xmlText;
        String upper = body.toUpperCase(Locale.ROOT);
        boolean hasDoctype = upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY");
        if (hasDoctype) {
            return new KeyboxReport(hasBom, true, 0, false, false, false, 0L,
                    "doctype-or-entity-forbidden");
        }
        List<String> pemBlocks = extractNormalizedPemBlocks(body);
        if (pemBlocks.isEmpty()) {
            return new KeyboxReport(hasBom, false, 0, false, false, false, 0L,
                    body.trim().isEmpty() ? "empty-keybox" : "no-pem-certificates");
        }
        int certCount = 0;
        boolean aospSoftware = false;
        boolean anyExpired = false;
        boolean anyNotYetValid = false;
        long earliestNotAfter = Long.MAX_VALUE;
        String parseError = "";
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            for (String pem : pemBlocks) {
                byte[] pemBytes = pem.getBytes(StandardCharsets.US_ASCII);
                X509Certificate cert = (X509Certificate) cf.generateCertificate(
                        new ByteArrayInputStream(pemBytes));
                certCount++;
                long notBefore = cert.getNotBefore().getTime();
                long notAfter = cert.getNotAfter().getTime();
                if (nowEpochMs > notAfter) {
                    anyExpired = true;
                }
                if (nowEpochMs < notBefore) {
                    anyNotYetValid = true;
                }
                if (notAfter < earliestNotAfter) {
                    earliestNotAfter = notAfter;
                }
                if (isAospSoftwareCert(cert)) {
                    aospSoftware = true;
                }
            }
        } catch (Exception e) {
            parseError = e.getClass().getSimpleName()
                    + (e.getMessage() == null ? "" : ": " + e.getMessage());
        }
        if (certCount == 0 && parseError.isEmpty()) {
            parseError = "no-valid-x509";
        }
        long earliest = certCount > 0 && earliestNotAfter != Long.MAX_VALUE ? earliestNotAfter : 0L;
        return new KeyboxReport(hasBom, false, certCount, aospSoftware, anyExpired,
                anyNotYetValid, earliest, parseError);
    }

    /** True when the certificate carries AOSP software/test attestation subject, issuer, or serial. */
    public static boolean isAospSoftwareCert(X509Certificate cert) {
        if (cert == null) {
            return false;
        }
        String subject = principalText(cert.getSubjectX500Principal());
        String issuer = principalText(cert.getIssuerX500Principal());
        if (subject.contains("android keystore software attestation")
                || issuer.contains("android keystore software attestation")) {
            return true;
        }
        BigInteger serial = cert.getSerialNumber();
        return AOSP_SW_SERIAL.equals(serial)
                && (subject.contains("android keystore") || issuer.contains("android keystore"));
    }

    private static String principalText(X500Principal principal) {
        if (principal == null) {
            return "";
        }
        return (principal.getName() + " " + principal.getName(X500Principal.RFC2253))
                .toLowerCase(Locale.ROOT);
    }

    private static List<String> extractNormalizedPemBlocks(String text) {
        List<String> blocks = new ArrayList<String>();
        int idx = 0;
        while (idx < text.length()) {
            int start = text.indexOf(PEM_BEGIN, idx);
            if (start < 0) {
                break;
            }
            int bodyStart = start + PEM_BEGIN.length();
            int end = text.indexOf(PEM_END, bodyStart);
            if (end < 0) {
                break;
            }
            String rawB64 = text.substring(bodyStart, end);
            StringBuilder clean = new StringBuilder();
            for (int i = 0; i < rawB64.length(); i++) {
                char c = rawB64.charAt(i);
                if (!Character.isWhitespace(c)) {
                    clean.append(c);
                }
            }
            StringBuilder wrapped = new StringBuilder();
            wrapped.append(PEM_BEGIN).append('\n');
            for (int i = 0; i < clean.length(); i += 64) {
                wrapped.append(clean.subSequence(i, Math.min(clean.length(), i + 64))).append('\n');
            }
            wrapped.append(PEM_END).append('\n');
            blocks.add(wrapped.toString());
            idx = end + PEM_END.length();
        }
        return blocks;
    }

    /**
     * Validates {@code target.txt} for mandatory certificate-generation {@code !} suffix on
     * {@code com.android.vending!} and {@code com.google.android.gms!}.
     */
    public static List<String> validateTargets(String targetTxt) {
        List<String> issues = new ArrayList<String>();
        boolean vendingBang = false;
        boolean vendingWeak = false;
        boolean gmsBang = false;
        boolean gmsWeak = false;
        if (targetTxt != null) {
            for (String rawLine : targetTxt.split("\\r?\\n")) {
                String line = stripComment(rawLine);
                if (line.isEmpty()) {
                    continue;
                }
                if ("com.android.vending!".equals(line)) {
                    vendingBang = true;
                } else if ("com.android.vending".equals(line)
                        || "com.android.vending?".equals(line)) {
                    vendingWeak = true;
                } else if ("com.google.android.gms!".equals(line)) {
                    gmsBang = true;
                } else if ("com.google.android.gms".equals(line)
                        || "com.google.android.gms?".equals(line)) {
                    gmsWeak = true;
                }
            }
        }
        if (!vendingBang) {
            issues.add(vendingWeak
                    ? "com.android.vending missing ! suffix"
                    : "missing com.android.vending!");
        }
        if (!gmsBang) {
            issues.add(gmsWeak
                    ? "com.google.android.gms missing ! suffix"
                    : "missing com.google.android.gms!");
        }
        return issues;
    }

    /**
     * Validates TrickyStore {@code security_patch.txt} syntax and alignment against
     * {@code expectedPatch} ({@code YYYY-MM-DD}).
     */
    public static List<String> validateSecurityPatch(String patchTxt, String expectedPatch) {
        List<String> issues = new ArrayList<String>();
        if (patchTxt == null || patchTxt.trim().isEmpty()) {
            issues.add("empty security_patch.txt");
            return issues;
        }
        String systemVal = "";
        String allVal = "";
        int seen = 0;
        for (String rawLine : patchTxt.split("\\r?\\n")) {
            String line = stripComment(rawLine);
            if (line.isEmpty()) {
                continue;
            }
            seen++;
            int eq = line.indexOf('=');
            String key = eq > 0 ? line.substring(0, eq).trim().toLowerCase(Locale.ROOT) : "all";
            String val = eq > 0 ? line.substring(eq + 1).trim() : line;
            if ("prop".equalsIgnoreCase(val) || "no".equalsIgnoreCase(val)) {
                continue;
            }
            String norm = normalizePatchDate(val);
            if (norm.isEmpty()) {
                issues.add("invalid patch date: " + line);
                continue;
            }
            if ("system".equals(key)) {
                systemVal = norm;
            } else if ("all".equals(key)) {
                allVal = norm;
            }
        }
        if (seen == 0) {
            issues.add("empty security_patch.txt");
            return issues;
        }
        String primary = !systemVal.isEmpty() ? systemVal : allVal;
        String expNorm = normalizePatchDate(expectedPatch);
        if (!primary.isEmpty() && !expNorm.isEmpty() && !patchMatches(primary, expNorm)) {
            issues.add("security_patch.txt=" + primary + " != build=" + expNorm);
        }
        return issues;
    }

    /** Extracts dangerous PlayIntegrityFix flags ({@code spoofProvider}, {@code spoofSignature}). */
    public static List<String> findDangerousPifFlags(String pifPropTxt) {
        List<String> bad = new ArrayList<String>();
        if (pifPropTxt == null || pifPropTxt.trim().isEmpty()) {
            return bad;
        }
        for (String rawLine : pifPropTxt.split("\\r?\\n")) {
            String[] kv = parsePropOrJsonKv(rawLine);
            if (kv == null) {
                continue;
            }
            String k = kv[0];
            String v = kv[1].toLowerCase(Locale.ROOT);
            if (("spoofProvider".equalsIgnoreCase(k) || "spoofSignature".equalsIgnoreCase(k))
                    && ("true".equals(v) || "1".equals(v))) {
                bad.add(k + "=" + kv[1]);
            }
        }
        return bad;
    }

    /**
     * Validates {@code pif.prop} (or {@code pif.json}) for dangerous flags as well as optional
     * fingerprint and security-patch alignment.
     */
    public static List<String> validatePifProp(String pifPropTxt, String expectedFp,
                                               String expectedPatch) {
        List<String> issues = new ArrayList<String>(findDangerousPifFlags(pifPropTxt));
        if (pifPropTxt == null || pifPropTxt.trim().isEmpty()) {
            return issues;
        }
        String pifFp = "";
        String pifPatch = "";
        for (String rawLine : pifPropTxt.split("\\r?\\n")) {
            String[] kv = parsePropOrJsonKv(rawLine);
            if (kv == null) {
                continue;
            }
            if ("FINGERPRINT".equalsIgnoreCase(kv[0])) {
                pifFp = kv[1];
            } else if ("SECURITY_PATCH".equalsIgnoreCase(kv[0])) {
                pifPatch = kv[1];
            }
        }
        String expPatchNorm = normalizePatchDate(expectedPatch);
        String pifPatchNorm = normalizePatchDate(pifPatch);
        if (!expPatchNorm.isEmpty() && !pifPatchNorm.isEmpty()
                && !patchMatches(pifPatchNorm, expPatchNorm)) {
            issues.add("pif SECURITY_PATCH=" + pifPatch + " != build=" + expectedPatch.trim());
        }
        if (expectedFp != null && !expectedFp.trim().isEmpty() && !pifFp.isEmpty()
                && !expectedFp.trim().equals(pifFp)) {
            issues.add("pif FINGERPRINT differs from expected");
        }
        return issues;
    }

    private static String[] parsePropOrJsonKv(String rawLine) {
        String line = stripComment(rawLine);
        while (line.startsWith("{")) {
            line = line.substring(1).trim();
        }
        while (line.endsWith("}") || line.endsWith(",")) {
            line = line.substring(0, line.length() - 1).trim();
        }
        if (line.isEmpty()) {
            return null;
        }
        int sep = line.indexOf('=');
        if (sep < 0) {
            sep = line.indexOf(':');
        }
        if (sep <= 0) {
            return null;
        }
        String k = unquote(line.substring(0, sep).trim());
        String v = unquote(line.substring(sep + 1).trim());
        return k.isEmpty() ? null : new String[]{k, v};
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\""))
                || (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1).trim();
        }
        return s;
    }

    private static String stripComment(String rawLine) {
        if (rawLine == null) {
            return "";
        }
        String s = rawLine.trim();
        if (!s.isEmpty() && s.charAt(0) == '\uFEFF') {
            s = s.substring(1).trim();
        }
        if (s.startsWith("#") || s.startsWith("//")) {
            return "";
        }
        int hash = s.indexOf('#');
        if (hash >= 0) {
            s = s.substring(0, hash).trim();
        }
        return s;
    }

    /** Normalizes {@code YYYY-MM-DD}, {@code YYYYMMDD}, {@code YYYY-MM}, or {@code YYYYMM}. */
    public static String normalizePatchDate(String raw) {
        if (raw == null) {
            return "";
        }
        String s = raw.trim();
        if (s.matches("\\d{4}-\\d{2}-\\d{2}")) {
            return s;
        }
        if (s.matches("\\d{8}")) {
            return s.substring(0, 4) + "-" + s.substring(4, 6) + "-" + s.substring(6, 8);
        }
        if (s.matches("\\d{4}-\\d{2}")) {
            return s;
        }
        if (s.matches("\\d{6}")) {
            return s.substring(0, 4) + "-" + s.substring(4, 6);
        }
        return "";
    }

    private static boolean patchMatches(String a, String b) {
        if (a.length() == 10 && b.length() == 10) {
            return a.equals(b);
        }
        return a.length() >= 7 && b.length() >= 7 && a.substring(0, 7).equals(b.substring(0, 7));
    }
}
