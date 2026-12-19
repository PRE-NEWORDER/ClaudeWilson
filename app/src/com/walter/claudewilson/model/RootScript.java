package com.walter.claudewilson.model;

/**
 * Root payloads, as text.
 *
 * <p>These scripts run under {@code su} and rewrite files in {@code /data/system}, so they are the
 * most dangerous strings in the app. Building them here — with the user id and package name as
 * parameters, and no Android types — means the shape of what gets executed can be asserted
 * offline instead of being eyeballed.
 *
 * <p>Quoting is *not* done here: wrap the result with {@link Command#su()}, which single-quotes
 * the whole payload so {@code $U}, {@code $O} and {@code $NEW} expand in the inner shell only.
 */
public final class RootScript {

    private RootScript() {
    }

    /** Restores the recorded SSAID for one package in one user, atomically. */
    public static String restoreSsaid(String user, String pkg) {
        validateUserAndPackage(user, pkg);
        String sedPkg = escapeSedRegex(pkg);
        return "U=" + user
                + "; P=" + pkg
                + "; F=/data/system/users/$U/settings_ssaid.xml; "
                + "B=/data/local/tmp/ssaid_orig_$U; "
                + "K=/data/local/tmp/ssaid_file_$U.abx; "
                + "[ -s $B ] || { echo aid-skip; exit 0; }; "
                + "O=$(tr -d \"\\r\\n \" < $B 2>/dev/null); "
                + "case \"$O\" in *[!0-9a-fA-F]*|\"\") echo FAIL:bad-ssaid; exit 1 ;; esac; "
                + "[ ${#O} -ge 16 ] && [ ${#O} -le 64 ] || { echo FAIL:bad-ssaid-len; exit 1; }; "
                + "[ -f $K ] || cp $F $K; "
                + "T=/data/local/tmp/ssaid_r_$U.xml; "
                + "ABX=0; [ \"$(head -c 3 $F 2>/dev/null)\" = \"ABX\" ] && ABX=1; "
                + "if [ $ABX -eq 1 ]; then abx2xml $F $T 2>/dev/null"
                + " || { echo FAIL:decode; exit 0; };"
                + " else cp $F $T 2>/dev/null"
                + " || { echo FAIL:decode; exit 0; }; fi; "
                + "sed -i \"/" + sedPkg + "/s/value=\\\"[^\\\"]*\\\"/value=\\\"$O\\\"/g\" $T; "
                + "sed -i \"/" + sedPkg + "/s/defaultValue=\\\"[^\\\"]*\\\"/defaultValue=\\\"$O\\\"/g\" $T; "
                + "W=/data/local/tmp/ssaid_w_$U.abx; "
                + "if [ $ABX -eq 1 ]; then xml2abx $T $W"
                + " || { echo FAIL:encode; exit 0; };"
                + " else cp $T $W"
                + " || { echo FAIL:encode; exit 0; }; fi; "
                + "mv $W $F && chown system:system $F"
                + " && chmod 600 $F && restorecon $F"
                + " || { echo FAIL:install; exit 0; }; "
                + "rm -f $B && echo aid-restored:$O";
    }

    /**
     * Rewrites the SSAID for one package in one user to a fresh value, keeping the original and
     * the untouched file, then reads the result back before reporting success.
     */
    public static String randomizeSsaid(String user, String pkg) {
        validateUserAndPackage(user, pkg);
        String sedPkg = escapeSedRegex(pkg);
        return "U=" + user
                + "; P=" + pkg
                + "; F=/data/system/users/$U/settings_ssaid.xml; "
                + "T=/data/local/tmp/ssaid_$U.xml; "
                + "B=/data/local/tmp/ssaid_orig_$U; "
                + "K=/data/local/tmp/ssaid_file_$U.abx; "
                + "ABX=0; [ \"$(head -c 3 $F 2>/dev/null)\" = \"ABX\" ] && ABX=1; "
                + "if [ $ABX -eq 1 ]; then abx2xml $F $T 2>/dev/null"
                + " || { echo FAIL:decode; exit 0; };"
                + " else cp $F $T 2>/dev/null"
                + " || { echo FAIL:decode; exit 0; }; fi; "
                + "grep -qF \"$P\" $T || { echo no-target-entry; exit 0; }; "
                + "[ -f $K ] || cp $F $K; "
                + "[ -s $B ] || grep -F \"$P\" $T | grep -o value=.[0-9a-fA-F]*"
                + " | head -1 | cut -d\\\" -f2 > $B; "
                + "NEW=$(cat /proc/sys/kernel/random/uuid | tr -d - | cut -c1-16); "
                + "sed -i \"/" + sedPkg + "/s/value=\\\"[^\\\"]*\\\"/value=\\\"$NEW\\\"/g\" $T; "
                + "sed -i \"/" + sedPkg + "/s/defaultValue=\\\"[^\\\"]*\\\"/defaultValue=\\\"$NEW\\\"/g\" $T; "
                + "W=/data/local/tmp/ssaid_w_$U.abx; "
                + "if [ $ABX -eq 1 ]; then xml2abx $T $W"
                + " || { echo FAIL:encode; exit 0; };"
                + " else cp $T $W"
                + " || { echo FAIL:encode; exit 0; }; fi; "
                + "mv $W $F && chown system:system $F"
                + " && chmod 600 $F && restorecon $F"
                + " || { echo FAIL:install; exit 0; }; "
                + "V=/data/local/tmp/ssaid_v_$U.xml; rm -f $V; "
                + "if [ $ABX -eq 1 ]; then abx2xml $F $V 2>/dev/null"
                + " || { echo FAIL:verify; exit 0; };"
                + " else cp $F $V 2>/dev/null"
                + " || { echo FAIL:verify; exit 0; }; fi; "
                + "grep -q $NEW $V || { echo FAIL:verify; exit 0; }; "
                + "rm -f $V && echo AID:$NEW u$U orig-saved";
    }

    /**
     * Atomically writes a base64-encoded config file inside a {@code 0755} directory via a
     * same-directory {@code .tmp.$$} staging file ({@code chmod 0644}) and {@code mv -f},
     * eliminating world-writable {@code 0777} directory tampering and symlink TOCTOU races.
     */
    public static String atomicWriteBase64(String dir, String targetPath,
                                           String base64Payload, boolean isRoot) {
        if (base64Payload == null || !base64Payload.matches("[A-Za-z0-9+/=]*")) {
            throw new IllegalArgumentException("invalid base64 payload");
        }
        String dirPerm = isRoot
                ? "chmod 0755 " + dir
                : "(chmod 0755 " + dir + " 2>/dev/null || true)";
        String tmpPath = targetPath + ".tmp.$$";
        return "mkdir -p " + dir
                + " && " + dirPerm
                + " && TMP=" + tmpPath
                + " && rm -f \"$TMP\""
                + " && printf %s '" + base64Payload + "' | base64 -d > \"$TMP\""
                + " && chmod 0644 \"$TMP\""
                + " && mv -f \"$TMP\" " + targetPath
                + " && sync";
    }

    /**
     * Atomically writes a validated token (such as {@code guard.mode}) inside a {@code 0755}
     * directory via {@code .tmp.$$}, {@code chmod 0644}, and {@code mv -f}.
     */
    public static String atomicWriteToken(String dir, String targetPath,
                                          String tokenValue, boolean isRoot) {
        if (!ShellQuote.safeToken(tokenValue)) {
            throw new IllegalArgumentException("unsafe token value");
        }
        String dirPerm = isRoot
                ? "chmod 0755 " + dir
                : "(chmod 0755 " + dir + " 2>/dev/null || true)";
        String tmpPath = targetPath + ".tmp.$$";
        return "mkdir -p " + dir
                + " && " + dirPerm
                + " && TMP=" + tmpPath
                + " && rm -f \"$TMP\""
                + " && printf '%s' '" + tokenValue + "' > \"$TMP\""
                + " && chmod 0644 \"$TMP\""
                + " && mv -f \"$TMP\" " + targetPath
                + " && sync";
    }

    /**
     * Provisions the SELinux-matched telemetry spool under {@code spoolDir} ({@code 0711}) with
     * {@code configDir} locked to {@code 0755} and the spool file {@code 0600} owned by the target UID.
     */
    public static String ensureTelemetrySpool(String configDir, String spoolDir,
                                              String spoolPath, String user, String pkg) {
        validateUserAndPackage(user, pkg);
        String pkgDir = "0".equals(user) ? "/data/data/" + pkg : "/data/user/" + user + "/" + pkg;
        return "mkdir -p " + spoolDir + " && chmod 0755 " + configDir + " && chmod 0711 " + spoolDir
                + " && P=/proc/1/root" + pkgDir + "; [ -d \"$P\" ] || P=" + pkgDir + "; "
                + "[ -d \"$P\" ] || exit 0; "
                + "F=" + spoolPath + "; [ -f \"$F\" ] || : > \"$F\"; "
                + "UG=$(stat -c '%u:%g' \"$P\" 2>/dev/null); "
                + "SC=$(ls -Zd \"$P\" 2>/dev/null | awk '{print $1}'); "
                + "[ -n \"$UG\" ] && chown \"$UG\" \"$F\" 2>/dev/null; "
                + "chmod 0600 \"$F\" 2>/dev/null; "
                + "[ -n \"$SC\" ] && chcon \"$SC\" \"$F\" 2>/dev/null; true";
    }

    private static void validateUserAndPackage(String user, String pkg) {
        if (!ShellQuote.numeric(user)) {
            throw new IllegalArgumentException("invalid user id: " + user);
        }
        if (!ShellQuote.packageName(pkg)) {
            throw new IllegalArgumentException("invalid package name: " + pkg);
        }
    }

    private static String escapeSedRegex(String pkg) {
        return pkg.replace(".", "\\.");
    }
}
