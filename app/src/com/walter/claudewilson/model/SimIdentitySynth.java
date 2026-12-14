package com.walter.claudewilson.model;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Deterministic pure-Java synthesizer for ITU-T E.118 20-digit Luhn ICCIDs ({@code 89...}),
 * 15-digit IMSIs, and valid 5/6-digit MCC+MNC fallbacks (including 3-digit MNC regions in North
 * America and India).
 */
public final class SimIdentitySynth {

    private static final Set<String> THREE_DIGIT_MNC_MCCS = new HashSet<String>(Arrays.asList(
            "302", "310", "311", "312", "313", "314", "315", "316",
            "334", "338", "342", "344", "346", "348", "350", "352",
            "354", "356", "358", "360", "364", "365", "366", "374", "376",
            "405"
    ));

    private SimIdentitySynth() {
    }

    /**
     * Returns a valid 5- or 6-digit fallback MCCMNC for a region MCC specification (such as
     * {@code "302"}, {@code "310-316"}, {@code "404/405"}, or {@code "440"}). Never emits illegal
     * 5-digit codes like {@code 30201} or {@code 31001} for 3-digit MNC countries.
     */
    public static String fallbackMccMnc(String mccSpec) {
        String mcc = firstMcc(mccSpec);
        if (mcc.isEmpty()) {
            return "310260";
        }
        if ("302".equals(mcc)) {
            return "302220";
        }
        if ("310".equals(mcc)) {
            return "310260";
        }
        if ("311".equals(mcc)) {
            return "311480";
        }
        if ("334".equals(mcc)) {
            return "334020";
        }
        if ("405".equals(mcc)) {
            return "405874";
        }
        if ("404".equals(mcc)) {
            return (mccSpec != null && mccSpec.contains("405")) ? "405874" : "40445";
        }
        if (THREE_DIGIT_MNC_MCCS.contains(mcc)) {
            return mcc + "100";
        }
        return mcc + "01";
    }

    /** True when the MCC mandates 3-digit MNCs (6-digit MCCMNC). */
    public static boolean requiresSixDigitOperator(String mcc) {
        return mcc != null && THREE_DIGIT_MNC_MCCS.contains(mcc.trim());
    }

    private static String firstMcc(String mccSpec) {
        if (mccSpec == null) {
            return "";
        }
        for (String token : mccSpec.trim().split("[/,\\-\\s]+")) {
            String t = token.trim();
            if (t.matches("\\d{3}")) {
                return t;
            }
            if (t.matches("\\d{5,6}")) {
                return t.substring(0, 3);
            }
        }
        return "";
    }

    private static String normalizeOperator(String mccMnc) {
        if (mccMnc != null) {
            String clean = mccMnc.trim();
            if (clean.matches("\\d{6}")) {
                return clean;
            }
            if (clean.matches("\\d{5}") && !requiresSixDigitOperator(clean.substring(0, 3))) {
                return clean;
            }
        }
        return fallbackMccMnc(mccMnc);
    }

    /** Computes the single Luhn check digit (0..9) for an all-digit payload prefix. */
    public static int luhnCheckDigit(String payloadDigits) {
        if (payloadDigits == null || payloadDigits.isEmpty() || !payloadDigits.matches("\\d+")) {
            throw new IllegalArgumentException("payload must be non-empty ASCII digits");
        }
        int sum = 0;
        boolean doubleDigit = true;
        for (int i = payloadDigits.length() - 1; i >= 0; i--) {
            int d = payloadDigits.charAt(i) - '0';
            if (doubleDigit) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleDigit = !doubleDigit;
        }
        return (10 - (sum % 10)) % 10;
    }

    /** True when {@code digits} is non-empty ASCII digits and passes the Luhn checksum. */
    public static boolean isValidLuhn(String digits) {
        if (digits == null || digits.length() < 2 || !digits.matches("\\d+")) {
            return false;
        }
        String payload = digits.substring(0, digits.length() - 1);
        int expected = luhnCheckDigit(payload);
        return (digits.charAt(digits.length() - 1) - '0') == expected;
    }

    /** True when {@code iccid} is a 20-digit telecom ICCID starting with {@code 89} and valid Luhn. */
    public static boolean isValidIccid(String iccid) {
        return iccid != null && iccid.length() == 20 && iccid.startsWith("89")
                && isValidLuhn(iccid);
    }

    /** Synthesizes a deterministic 20-digit Luhn-valid ICCID ({@code 89...}) for {@code mccMnc}. */
    public static String synthesizeIccid(String mccMnc, long seed) {
        String op = normalizeOperator(mccMnc);
        String mcc = op.substring(0, 3);
        String mnc = op.substring(3);
        String ccPrefix = callingPrefixForMcc(mcc);
        StringBuilder payload = new StringBuilder(19);
        payload.append("89").append(ccPrefix).append(mnc);
        while (payload.length() > 18) {
            payload.setLength(18);
        }
        long state = mix64(seed ^ hashString(op) ^ 0x49434349445F5631L);
        while (payload.length() < 19) {
            state = mix64(state + 0x9E3779B97F4A7C15L);
            int digit = (int) (Math.abs(state % 10L));
            payload.append((char) ('0' + digit));
        }
        int check = luhnCheckDigit(payload.toString());
        return payload.append((char) ('0' + check)).toString();
    }

    /** Synthesizes a deterministic 15-digit IMSI starting with a valid 5/6-digit {@code mccMnc}. */
    public static String synthesizeImsi(String mccMnc, long seed) {
        String op = normalizeOperator(mccMnc);
        StringBuilder imsi = new StringBuilder(15);
        imsi.append(op);
        long state = mix64(seed ^ hashString(op) ^ 0x494D53495F53594EL);
        boolean firstMsin = true;
        while (imsi.length() < 15) {
            state = mix64(state + 0xBF58476D1CE4E5B9L);
            int digit;
            if (firstMsin) {
                digit = 1 + (int) (Math.abs(state % 9L));
                firstMsin = false;
            } else {
                digit = (int) (Math.abs(state % 10L));
            }
            imsi.append((char) ('0' + digit));
        }
        return imsi.toString();
    }

    private static String callingPrefixForMcc(String mcc) {
        if ("302".equals(mcc) || mcc.startsWith("31")) return "01";
        if ("440".equals(mcc) || "441".equals(mcc)) return "81";
        if ("450".equals(mcc)) return "82";
        if ("234".equals(mcc) || "235".equals(mcc)) return "44";
        if ("262".equals(mcc)) return "49";
        if ("208".equals(mcc)) return "33";
        if ("505".equals(mcc)) return "61";
        if ("525".equals(mcc)) return "65";
        if ("404".equals(mcc) || "405".equals(mcc) || "406".equals(mcc)) return "91";
        if ("466".equals(mcc)) return "886";
        if ("454".equals(mcc)) return "852";
        if ("460".equals(mcc) || "461".equals(mcc)) return "86";
        return mcc.substring(0, 2);
    }

    private static long hashString(String s) {
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < s.length(); i++) {
            h ^= s.charAt(i);
            h *= 0x100000001b3L;
        }
        return h;
    }

    private static long mix64(long z) {
        z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
        z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
        return z ^ (z >>> 31);
    }
}
