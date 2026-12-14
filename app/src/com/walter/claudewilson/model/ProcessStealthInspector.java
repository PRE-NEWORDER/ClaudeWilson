package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure-Java stealth scanner for process memory mappings ({@code /proc/<pid>/maps}) and per-process
 * mount tables ({@code /proc/<pid>/mountinfo}).
 */
public final class ProcessStealthInspector {

    private static final String[] MAPS_LEAK_TOKENS = {
            "rezygisk", "zygisk", "lsposed", "lspd", "lsplant",
            "frida", "gum-js", "tricky_store", "playintegrityfix",
            "cwpersona", "claudewilson", "hma_oss", "shamiko"
    };

    private static final String[] MOUNT_LEAK_TOKENS = {
            "/data/adb", "ksu", "apatch", "magisk"
    };

    private ProcessStealthInspector() {
    }

    private static final class VmaRow {
        final long start;
        final long end;
        final String perms;
        final String dev;
        final String inode;
        final String path;
        final boolean validRange;

        VmaRow(long start, long end, String perms, String dev, String inode,
               String path, boolean validRange) {
            this.start = start;
            this.end = end;
            this.perms = perms;
            this.dev = dev;
            this.inode = inode;
            this.path = path;
            this.validRange = validRange;
        }
    }

    /**
     * Counts suspicious {@code rwxp} VMAs in {@code /proc/<pid>/maps}, strictly exempting only a
     * single {@code 0x1000} (4KB) anonymous ({@code 00:00 0}) {@code rwxp} header page immediately
     * contiguous before {@code /libhoudini.so}.
     */
    public static int countSuspiciousRwxp(String mapsText) {
        if (mapsText == null || mapsText.isEmpty()) {
            return 0;
        }
        List<VmaRow> rows = new ArrayList<VmaRow>();
        for (String rawLine : mapsText.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (line.isEmpty()) {
                continue;
            }
            VmaRow row = parseVmaRow(line);
            if (row != null) {
                rows.add(row);
            }
        }
        int suspicious = 0;
        for (int i = 0; i < rows.size(); i++) {
            VmaRow cur = rows.get(i);
            if (!"rwxp".equals(cur.perms)) {
                continue;
            }
            if (isExemptHoudiniHeader(cur, i + 1 < rows.size() ? rows.get(i + 1) : null)) {
                continue;
            }
            suspicious++;
        }
        return suspicious;
    }

    private static boolean isExemptHoudiniHeader(VmaRow cur, VmaRow next) {
        if (next == null || !cur.validRange || !next.validRange) {
            return false;
        }
        if (!cur.path.isEmpty() || !"00:00".equals(cur.dev) || !"0".equals(cur.inode)) {
            return false;
        }
        if ((cur.end - cur.start) != 0x1000L || next.start != cur.end) {
            return false;
        }
        String nextPathLower = next.path.toLowerCase(Locale.ROOT);
        return nextPathLower.endsWith("/libhoudini.so") || "libhoudini.so".equals(nextPathLower);
    }

    private static VmaRow parseVmaRow(String line) {
        String[] parts = line.split("\\s+", 6);
        if (parts.length < 5) {
            return null;
        }
        int dash = parts[0].indexOf('-');
        long start = 0L;
        long end = 0L;
        boolean validRange = false;
        if (dash > 0 && dash + 1 < parts[0].length()) {
            try {
                start = Long.parseUnsignedLong(parts[0].substring(0, dash), 16);
                end = Long.parseUnsignedLong(parts[0].substring(dash + 1), 16);
                validRange = true;
            } catch (NumberFormatException ignored) {
            }
        }
        String path = parts.length >= 6 ? parts[5].trim() : "";
        return new VmaRow(start, end, parts[1], parts[3], parts[4], path, validRange);
    }

    /** Finds known injection/hooking/module tokens leaked inside {@code /proc/<pid>/maps}. */
    public static List<String> findMapsLeakTokens(String mapsText) {
        Set<String> found = new LinkedHashSet<String>();
        if (mapsText == null || mapsText.isEmpty()) {
            return new ArrayList<String>();
        }
        for (String rawLine : mapsText.split("\\r?\\n")) {
            String lower = rawLine.toLowerCase(Locale.ROOT);
            for (String token : MAPS_LEAK_TOKENS) {
                if (lower.contains(token)) {
                    found.add(token);
                }
            }
        }
        return new ArrayList<String>(found);
    }

    /**
     * Finds root/module mount leaks ({@code /data/adb}, {@code KSU}, {@code APatch}, {@code magisk})
     * exposed on system partitions inside {@code /proc/<pid>/mountinfo} or {@code /proc/mounts}.
     */
    public static List<String> findMountInfoLeaks(String mountInfoText) {
        Set<String> leaks = new LinkedHashSet<String>();
        if (mountInfoText == null || mountInfoText.isEmpty()) {
            return new ArrayList<String>();
        }
        for (String rawLine : mountInfoText.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (line.isEmpty()) {
                continue;
            }
            String mountPoint = extractMountPoint(line);
            String lower = line.toLowerCase(Locale.ROOT);
            if (isSystemPartition(mountPoint)) {
                for (String tok : MOUNT_LEAK_TOKENS) {
                    if (containsMountToken(lower, tok)) {
                        leaks.add(mountPoint + ":" + tok);
                    }
                }
            } else if (lower.contains("/data/adb")) {
                leaks.add((mountPoint.isEmpty() ? "mount" : mountPoint) + ":/data/adb");
            }
        }
        return new ArrayList<String>(leaks);
    }

    private static boolean containsMountToken(String lowerLine, String tok) {
        if ("/data/adb".equals(tok)) {
            return lowerLine.contains("/data/adb");
        }
        int idx = lowerLine.indexOf(tok);
        while (idx >= 0) {
            boolean leftOk = idx == 0 || !Character.isLetterOrDigit(lowerLine.charAt(idx - 1));
            int end = idx + tok.length();
            boolean rightOk = end >= lowerLine.length()
                    || !Character.isLetterOrDigit(lowerLine.charAt(end));
            if (leftOk && rightOk) {
                return true;
            }
            idx = lowerLine.indexOf(tok, idx + 1);
        }
        return false;
    }

    private static String extractMountPoint(String line) {
        int sep = line.indexOf(" - ");
        String[] fields = line.split("\\s+");
        if (sep > 0 && fields.length >= 5) {
            return fields[4].replace("\\040", " ");
        }
        if (fields.length >= 2) {
            return fields[1].replace("\\040", " ");
        }
        return "";
    }

    public static boolean isSystemPartition(String mountPoint) {
        if (mountPoint == null || mountPoint.isEmpty()) {
            return false;
        }
        return "/system".equals(mountPoint) || mountPoint.startsWith("/system/")
                || "/vendor".equals(mountPoint) || mountPoint.startsWith("/vendor/")
                || "/product".equals(mountPoint) || mountPoint.startsWith("/product/")
                || "/system_ext".equals(mountPoint) || mountPoint.startsWith("/system_ext/")
                || "/odm".equals(mountPoint) || mountPoint.startsWith("/odm/")
                || "/apex".equals(mountPoint) || mountPoint.startsWith("/apex/");
    }
}
