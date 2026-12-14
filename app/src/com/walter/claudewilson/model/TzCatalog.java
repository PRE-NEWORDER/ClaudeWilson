package com.walter.claudewilson.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Plausible UTC hour-offset ranges per 2-letter ISO country code, including standard time, DST,
 * and truncated half-hour zones (e.g. India {@code +05:30 -> 5}, Newfoundland {@code -03:30 -> -3}).
 */
public final class TzCatalog {

    private static final Map<String, int[]> RANGES = buildRanges();

    private TzCatalog() {
    }

    private static Map<String, int[]> buildRanges() {
        Map<String, int[]> m = new LinkedHashMap<String, int[]>();
        // North & South America
        put(m, "us", -10, -4);
        put(m, "ca", -9, -3);
        put(m, "mx", -8, -5);
        put(m, "br", -5, -2);
        put(m, "ar", -3, -3);
        put(m, "cl", -6, -3);
        put(m, "co", -5, -5);
        put(m, "pe", -5, -5);
        // Europe
        put(m, "gb", 0, 1);
        put(m, "ie", 0, 1);
        put(m, "pt", -1, 1);
        put(m, "is", 0, 0);
        put(m, "es", 0, 2);
        put(m, "fr", 1, 2);
        put(m, "de", 1, 2);
        put(m, "it", 1, 2);
        put(m, "nl", 1, 2);
        put(m, "be", 1, 2);
        put(m, "ch", 1, 2);
        put(m, "at", 1, 2);
        put(m, "pl", 1, 2);
        put(m, "cz", 1, 2);
        put(m, "dk", 1, 2);
        put(m, "se", 1, 2);
        put(m, "no", 1, 2);
        put(m, "hu", 1, 2);
        put(m, "fi", 2, 3);
        put(m, "gr", 2, 3);
        put(m, "ro", 2, 3);
        put(m, "ua", 2, 3);
        put(m, "tr", 3, 3);
        put(m, "ru", 2, 12);
        // Asia-Pacific & Middle East & Africa
        put(m, "jp", 9, 9);
        put(m, "kr", 9, 9);
        put(m, "cn", 8, 8);
        put(m, "tw", 8, 8);
        put(m, "hk", 8, 8);
        put(m, "mo", 8, 8);
        put(m, "sg", 8, 8);
        put(m, "my", 8, 8);
        put(m, "ph", 8, 8);
        put(m, "mn", 7, 8);
        put(m, "vn", 7, 7);
        put(m, "th", 7, 7);
        put(m, "kh", 7, 7);
        put(m, "id", 7, 9);
        put(m, "in", 5, 6);
        put(m, "lk", 5, 6);
        put(m, "np", 5, 6);
        put(m, "bd", 6, 6);
        put(m, "pk", 5, 5);
        put(m, "ae", 4, 4);
        put(m, "om", 4, 4);
        put(m, "sa", 3, 3);
        put(m, "qa", 3, 3);
        put(m, "kw", 3, 3);
        put(m, "bh", 3, 3);
        put(m, "il", 2, 3);
        put(m, "eg", 2, 3);
        put(m, "za", 2, 2);
        put(m, "ke", 3, 3);
        put(m, "ng", 1, 1);
        put(m, "au", 8, 11);
        put(m, "nz", 12, 14);
        return Collections.unmodifiableMap(m);
    }

    private static void put(Map<String, int[]> m, String iso, int minHour, int maxHour) {
        m.put(iso, new int[]{minHour, maxHour});
    }

    /** True when {@code tzOffsetHours} is plausible for the 2-letter ISO country code. */
    public static boolean isOffsetPlausibleForIso(String isoCountry, int tzOffsetHours) {
        if (tzOffsetHours < -12 || tzOffsetHours > 14) {
            return false;
        }
        if (isoCountry == null || isoCountry.trim().isEmpty()) {
            return true;
        }
        int[] range = RANGES.get(isoCountry.trim().toLowerCase(Locale.ROOT));
        if (range == null) {
            return true;
        }
        return tzOffsetHours >= range[0] && tzOffsetHours <= range[1];
    }
}
