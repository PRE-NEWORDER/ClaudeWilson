package com.walter.claudewilson;

import android.content.Context;
import android.util.Base64;

import com.walter.claudewilson.model.RootScript;
import com.walter.claudewilson.model.ShellQuote;
import com.walter.claudewilson.model.TargetSpec;

/** Device-side control plane for the Vector module: config file and target self-check. */
final class RootActions {
    private static final String CONFIG_DIR = "/data/local/tmp/claudewilson";
    private static final Object IPV6_SYNC_LOCK = new Object();

    private final Context context;

    RootActions(Context context) { this.context = context.getApplicationContext(); }

    /**
     * Opens the system SIM manager across vendor ROMs (Samsung One UI) and AOSP / LineageOS.
     *
     * <p>On One UI {@code MANAGE_ALL_SIM_PROFILES_SETTINGS} resolves to Samsung's telephony UI;
     * on AOSP / LineageOS 13-15 that action either fails to resolve or has no eUICC LPA, while
     * {@code com.android.settings/.Settings$MobileNetworkListActivity} opens the native SIMs list.
     */
    static void openSimManager() {
        openSimManager(null);
    }

    static void openSimManager(Context context) {
        if (RootShell.shellReady()) {
            String selfPkg = context != null ? context.getPackageName() : "com.walter.claudewilson";
            if (!ShellQuote.packageName(selfPkg)) {
                selfPkg = "com.walter.claudewilson";
            }
            // Vendor ROMs (Samsung One UI): MANAGE_ALL_SIM_PROFILES_SETTINGS resolves outside
            // com.android.settings and opens the vendor SIM manager directly.
            // AOSP / LineageOS: when Airplane Mode is ON, SIM management pages are disabled and
            // SpaActivity immediately self-finishes, so degrade to WIRELESS_SETTINGS (Network &
            // internet). When Airplane Mode is OFF, go directly to the SIM manager first and fall
            // back to WIRELESS_SETTINGS only if the activity fails or bounces back to self.
            String cmd = "try_start() { "
                    + "OUT=$(am start -W --user 0 \"$@\" 2>&1); "
                    + "case \"$OUT\" in *Error*|*Exception*|*'does not exist'*|*'not started'*) return 1 ;; esac; "
                    + "echo \"$OUT\" | grep -q 'Starting:' || return 1; "
                    + "return 0; }; "
                    + "try_sim_direct() { "
                    + "try_start \"$@\" || return 1; "
                    + "sleep 0.45; "
                    + "TOP=$(dumpsys activity activities 2>/dev/null | grep -m1 -E 'topResumedActivity|mResumedActivity'); "
                    + "case \"$TOP\" in *\"" + selfPkg + "\"*) return 1 ;; esac; "
                    + "echo 'SIM_OPEN_OK'; return 0; }; "
                    + "RES=$(cmd package resolve-activity --brief -a android.settings.MANAGE_ALL_SIM_PROFILES_SETTINGS 2>/dev/null | tail -n 1); "
                    + "if [ -n \"$RES\" ] && echo \"$RES\" | grep -q '/' && ! echo \"$RES\" | grep -q '^com\\.android\\.settings/'; then "
                    + "  try_start -a android.settings.MANAGE_ALL_SIM_PROFILES_SETTINGS && echo 'SIM_OPEN_OK' && exit 0; "
                    + "fi; "
                    + "AIR=$(settings get global airplane_mode_on 2>/dev/null | tr -d '\\r\\n'); "
                    + "if [ \"$AIR\" != \"1\" ]; then "
                    + "  try_sim_direct -a android.settings.MANAGE_ALL_SIM_PROFILES_SETTINGS && exit 0; "
                    + "  try_sim_direct -n com.android.settings/.Settings\\$MobileNetworkListActivity && exit 0; "
                    + "fi; "
                    + "try_start -a android.settings.WIRELESS_SETTINGS && echo 'SIM_OPEN_OK' && exit 0; "
                    + "try_start -a android.settings.DATA_ROAMING_SETTINGS && echo 'SIM_OPEN_OK' && exit 0; "
                    + "try_start -a android.settings.NETWORK_OPERATOR_SETTINGS && echo 'SIM_OPEN_OK' && exit 0; "
                    + "try_start -a android.settings.SETTINGS && echo 'SIM_OPEN_OK' && exit 0; "
                    + "exit 1";
            String out = RootShell.run(cmd, 512, 8000L);
            if (out != null && out.contains("SIM_OPEN_OK")) {
                return;
            }
        }
        if (context == null) return;
        android.content.pm.PackageManager pm = context.getPackageManager();
        boolean airplane = false;
        try {
            airplane = android.provider.Settings.Global.getInt(context.getContentResolver(),
                    android.provider.Settings.Global.AIRPLANE_MODE_ON, 0) == 1;
        } catch (Throwable ignored) {
        }
        android.content.Intent simProfiles =
                new android.content.Intent("android.settings.MANAGE_ALL_SIM_PROFILES_SETTINGS");
        android.content.pm.ResolveInfo ri = pm == null ? null : pm.resolveActivity(simProfiles, 0);
        boolean vendorSimNonAosp = ri != null && ri.activityInfo != null
                && ri.activityInfo.packageName != null
                && !"com.android.settings".equals(ri.activityInfo.packageName);
        java.util.List<android.content.Intent> intents = new java.util.ArrayList<android.content.Intent>();
        if (vendorSimNonAosp || !airplane) {
            intents.add(simProfiles);
        }
        if (!vendorSimNonAosp && !airplane) {
            intents.add(new android.content.Intent().setClassName(
                    "com.android.settings",
                    "com.android.settings.Settings$MobileNetworkListActivity"));
        }
        intents.add(new android.content.Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS));
        intents.add(new android.content.Intent(android.provider.Settings.ACTION_DATA_ROAMING_SETTINGS));
        intents.add(new android.content.Intent(android.provider.Settings.ACTION_NETWORK_OPERATOR_SETTINGS));
        intents.add(new android.content.Intent(android.provider.Settings.ACTION_SETTINGS));
        for (android.content.Intent intent : intents) {
            try {
                if (pm != null && intent.resolveActivity(pm) == null) {
                    continue;
                }
                intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(intent);
                return;
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * Publishes the persona payload to the selected target. The target reads this file on its
     * next process start; no pid, no attach and no spawn are involved.
     */
    String publish(TargetSpec target, String json) {
        if (target == null || !target.hooksEnabled()) {
            return "refused: target is diagnostic-only";
        }
        if (json == null || json.isEmpty()) {
            return "refused: empty persona";
        }
        String enriched = enrichDynamicEnvironment(json);
        String out = writeConfig(target.configPath(), enriched);
        ensureTelemetrySpool(target, Dashboard.activeUserId());
        cleanupLegacyTargetFiles(target);
        return out;
    }

    /**
     * Provisions the zero-reboot, zero-target-residue SELinux-matched telemetry spool at
     * {@code /data/local/tmp/claudewilson/telem/<target>.log} owned 0600 by the target UID with
     * the target's exact {@code app_data_file} MCS label. Works immediately on temporary root.
     */
    void ensureTelemetrySpool(TargetSpec target, String userId) {
        if (target == null || !ShellQuote.packageName(target.packageName())
                || !RootShell.rootReady()) {
            return;
        }
        String u = (userId != null && ShellQuote.numeric(userId)) ? userId : "0";
        String pkg = target.packageName();
        String spool = com.walter.claudewilson.model.TelemetryRingCodec.spoolPath(target.id());
        String dir = com.walter.claudewilson.model.TelemetryRingCodec.SPOOL_DIR;
        String script = RootScript.ensureTelemetrySpool(CONFIG_DIR, dir, spool, u, pkg);
        RootShell.run(script, 256, 3000L);
    }

    /** Truncates the telemetry spool file in place (preserving UID/SELinux label). */
    void truncateTelemetrySpool(TargetSpec target) {
        if (target == null || !RootShell.rootReady()) {
            return;
        }
        String spool = com.walter.claudewilson.model.TelemetryRingCodec.spoolPath(target.id());
        RootShell.run("[ -f " + spool + " ] && : > " + spool + " 2>/dev/null || true", 128, 2000L);
    }

    /**
     * Dynamically injects the device's live virtual/tunnel network interfaces and default/CustomTabs
     * browser packages into the published payload so hooks never depend on hardcoded names alone.
     */
    private String enrichDynamicEnvironment(String json) {
        try {
            org.json.JSONObject obj = new org.json.JSONObject(json);
            java.util.List<String> tunnels = discoverTunnelInterfaces();
            org.json.JSONArray ifArr = new org.json.JSONArray();
            for (String iface : tunnels) {
                ifArr.put(iface);
            }
            obj.put("hiddenIfaces", ifArr);

            java.util.List<String> browsers = discoverCompanionBrowsers(context);
            org.json.JSONArray brArr = new org.json.JSONArray();
            for (String pkg : browsers) {
                brArr.put(pkg);
            }
            obj.put("companionBrowsers", brArr);
            return obj.toString();
        } catch (Throwable ignored) {
            return json;
        }
    }

    /** Queries the running kernel for active TUN/TAP and non-cellular POINTOPOINT interfaces. */
    java.util.List<String> discoverTunnelInterfaces() {
        if (!RootShell.shellReady()) {
            return java.util.Collections.emptyList();
        }
        String out = RootShell.run(
                "ip -o link show 2>/dev/null; echo '@@TUN@@'; ls /sys/class/net/*/tun_flags 2>/dev/null || true",
                16384, 4000L);
        if (out == null || out.isEmpty()) {
            return java.util.Collections.emptyList();
        }
        int sep = out.indexOf("@@TUN@@");
        String ipLink = sep >= 0 ? out.substring(0, sep) : out;
        String tunFlags = sep >= 0 ? out.substring(sep + 7) : "";
        return com.walter.claudewilson.model.NetworkRules.parseTunnelInterfaces(ipLink, tunFlags);
    }

    /** Dynamically resolves this device's default HTTPS browser package (never hardcoded). */
    static String resolveDefaultBrowserPackage(Context ctx) {
        if (ctx == null) {
            return "";
        }
        String selfPkg = ctx.getApplicationContext().getPackageName();
        try {
            android.content.pm.PackageManager pm = ctx.getApplicationContext().getPackageManager();
            android.content.Intent view = new android.content.Intent(
                    android.content.Intent.ACTION_VIEW, android.net.Uri.parse("https://example.com"));
            view.addCategory(android.content.Intent.CATEGORY_BROWSABLE);
            android.content.pm.ResolveInfo ri = pm.resolveActivity(
                    view, android.content.pm.PackageManager.MATCH_DEFAULT_ONLY);
            if (ri != null && ri.activityInfo != null && ri.activityInfo.packageName != null) {
                String pkg = ri.activityInfo.packageName.trim();
                if (isValidCompanionBrowserPkg(pkg, selfPkg)) {
                    return pkg;
                }
            }
        } catch (Throwable ignored) {
        }
        if (RootShell.shellReady()) {
            String out = RootShell.run(
                    "cmd package resolve-activity -a android.intent.action.VIEW -d https://example.com 2>/dev/null"
                            + " | grep -m1 'packageName=' | sed 's/.*packageName=//'",
                    256, 3000L);
            if (out != null) {
                String pkg = out.trim();
                if (isValidCompanionBrowserPkg(pkg, selfPkg)) {
                    return pkg;
                }
            }
        }
        return "";
    }

    /** Collects the device's default browser plus installed Custom Tabs providers dynamically. */
    static java.util.List<String> discoverCompanionBrowsers(Context ctx) {
        java.util.LinkedHashSet<String> pkgs = new java.util.LinkedHashSet<String>();
        if (ctx == null) {
            return java.util.Collections.emptyList();
        }
        String selfPkg = ctx.getApplicationContext().getPackageName();
        String defPkg = resolveDefaultBrowserPackage(ctx);
        if (!defPkg.isEmpty()) {
            pkgs.add(defPkg);
        }
        try {
            android.content.pm.PackageManager pm = ctx.getApplicationContext().getPackageManager();
            android.content.Intent ct = new android.content.Intent(
                    "android.support.customtabs.action.CustomTabsService");
            java.util.List<android.content.pm.ResolveInfo> services = pm.queryIntentServices(ct, 0);
            if (services != null) {
                for (android.content.pm.ResolveInfo ri : services) {
                    if (ri != null && ri.serviceInfo != null && ri.serviceInfo.packageName != null) {
                        String pkg = ri.serviceInfo.packageName.trim();
                        if (isValidCompanionBrowserPkg(pkg, selfPkg)) {
                            pkgs.add(pkg);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return new java.util.ArrayList<String>(pkgs);
    }

    private static boolean isValidCompanionBrowserPkg(String pkg, String selfPkg) {
        if (pkg == null || pkg.isEmpty() || "android".equals(pkg) || pkg.equals(selfPkg)) {
            return false;
        }
        if (!ShellQuote.packageName(pkg)) {
            return false;
        }
        return com.walter.claudewilson.model.TargetRegistry.byPackage(pkg) == null
                && !"com.google.android.gms".equals(pkg);
    }

    /**
     * Removes any leftover diagnostic files written by older builds inside the target app's
     * private or external storage so the target directory stays completely free of residue.
     */
    void cleanupLegacyTargetFiles(TargetSpec target) {
        if (target == null || !ShellQuote.packageName(target.packageName())) {
            return;
        }
        String pkg = target.packageName();
        String script = "for R in /proc/1/root \"\"; do "
                + "rm -rf $R/data/data/" + pkg + "/cache/cw-telemetry "
                + "$R/data/data/" + pkg + "/files/hookcheck.txt "
                + "$R/data/data/" + pkg + "/files/hookcheck.*.txt "
                + "$R/data/user/*/" + pkg + "/cache/cw-telemetry "
                + "$R/data/user/*/" + pkg + "/files/hookcheck.txt "
                + "$R/data/user/*/" + pkg + "/files/hookcheck.*.txt "
                + "$R/storage/emulated/*/Android/data/" + pkg + "/files/cw-hookcheck.txt "
                + "$R/storage/emulated/*/Android/data/" + pkg + "/files/cw-hookcheck.*.txt "
                + "2>/dev/null || true; done";
        RootShell.run(script, 64);
    }

    private String writeConfig(String path, String json) {
        String encoded = Base64.encodeToString(json.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                Base64.NO_WRAP);
        // base64 is available in Android's toybox on every supported release. The JSON itself is
        // never interpolated into the shell; only the base64 alphabet is. CONFIG_DIR is kept 0755
        // and replaced via a same-directory .tmp.$$ staging file (0644) + atomic mv -f to prevent
        // unprivileged local tampering and symlink TOCTOU races.
        String script = RootScript.atomicWriteBase64(CONFIG_DIR, path, encoded,
                RootShell.rootReady());
        return RootShell.runCapture(script);
    }

    /** Removes one target's payload. The legacy path is cleared only for the target that had it. */
    String clearConfig(TargetSpec target) {
        if (target == null) {
            return "refused: no target";
        }
        String script = "rm -f " + target.configPath();
        if (!target.legacyConfigPath().isEmpty()) {
            script += " " + target.legacyConfigPath();
        }
        String out = RootShell.runCapture(script + " && sync");
        cleanupLegacyTargetFiles(target);
        return out;
    }

    /** True when a canonical payload, or a legacy payload for this target, is present. */
    boolean configPresent(TargetSpec target) {
        if (target == null) {
            return false;
        }
        String check = "[ -s " + target.configPath() + " ]";
        if (!target.legacyConfigPath().isEmpty()) {
            check += " || [ -s " + target.legacyConfigPath() + " ]";
        }
        String out = RootShell.run("if " + check + "; then echo 1; else echo 0; fi", 8)
                .trim();
        return "1".equals(out);
    }

    /**
     * Synchronizes the system_server anti-restart lock state for {@code target} under
     * {@code /data/local/tmp/claudewilson/lock/}. Zero files are ever touched inside the target
     * app directory.
     */
    void syncBodyguardLock(TargetSpec target, boolean locked) {
        if (target == null || !ShellQuote.packageName(target.packageName())
                || !RootShell.rootReady()) {
            return;
        }
        String dir = CONFIG_DIR + "/lock";
        String lockFile = dir + "/" + target.id() + ".lock";
        String lockReasonFile = com.walter.claudewilson.model.IpGuardPolicy.lockReasonPath(target.id());
        String unlockFile = dir + "/" + target.id() + ".unlock";
        String now = String.valueOf(System.currentTimeMillis());
        String script;
        if (locked) {
            script = "mkdir -p " + dir
                    + " && chmod 755 " + dir
                    + " && rm -f " + unlockFile
                    + " && printf '%s' '" + now + "' > " + lockFile
                    + " && chmod 644 " + lockFile
                    + " && " + com.walter.claudewilson.model.IpGuardPolicy.shellBlockUidCommand(target.packageName())
                    + " ; am force-stop " + target.packageName()
                    + " 2>/dev/null || true";
        } else {
            script = "mkdir -p " + dir
                    + " && chmod 755 " + dir
                    + " && rm -f " + lockFile + " " + lockReasonFile
                    + " && printf '%s' '" + now + "' > " + unlockFile
                    + " && chmod 644 " + unlockFile
                    + " && " + com.walter.claudewilson.model.IpGuardPolicy.shellUnblockUidCommand(target.packageName())
                    + " 2>/dev/null || true";
        }
        RootShell.run(script, 64);
    }

    /** Reads the pinned first-use baseline IP + ISO ({@code [ip, iso]}) directly from disk. */
    static String[] readLastTargetIp(TargetSpec target) {
        if (target == null) {
            return new String[]{"", ""};
        }
        java.io.File f = new java.io.File(
                com.walter.claudewilson.model.IpGuardPolicy.lastTargetIpPath(target.id()));
        if (!f.isFile() || !f.canRead()) {
            return new String[]{"", ""};
        }
        try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
            byte[] buf = new byte[128];
            int n = in.read(buf);
            if (n <= 0) {
                return new String[]{"", ""};
            }
            String raw = new String(buf, 0, n, java.nio.charset.StandardCharsets.UTF_8).trim();
            int bar = raw.indexOf('|');
            if (bar < 0) {
                return new String[]{raw, ""};
            }
            return new String[]{
                    raw.substring(0, bar).trim(),
                    com.walter.claudewilson.model.IpGuardPolicy.normalizeIso(raw.substring(bar + 1))
            };
        } catch (Throwable ignored) {
            return new String[]{"", ""};
        }
    }

    /** Records an explicitly verified IP as the target's clean baseline for the next session. */
    void updateLastTargetIp(TargetSpec target, String liveIp, String liveIso) {
        if (target == null || !RootShell.rootReady()
                || liveIp == null || liveIp.isEmpty()
                || liveIso == null || liveIso.isEmpty()) {
            return;
        }
        String ip = liveIp.trim();
        String iso = com.walter.claudewilson.model.IpGuardPolicy.normalizeIso(liveIso);
        if (!ip.matches("[0-9a-fA-F.:]+") || iso.isEmpty()) {
            return;
        }
        String f = com.walter.claudewilson.model.IpGuardPolicy.lastTargetIpPath(target.id());
        RootShell.run("mkdir -p " + CONFIG_DIR + "/lock && printf '%s|%s' '" + ip + "' '" + iso
                + "' > " + f + " && chmod 644 " + f, 32);
    }

    /**
     * Synchronizes the root netlink + optional periodic IP Guard watchdog daemon for {@code target}.
     * Stops cleanly and clears any UID iptables block rules when Bodyguard is OFF or no region is active.
     */
    void syncIpGuardDaemon(TargetSpec target, String guardMode,
                           com.walter.claudewilson.model.IpGuardPolicy.Config cfg,
                           String expectedIso,
                           com.walter.claudewilson.model.Tables tables) {
        if (!RootShell.rootReady()) {
            return;
        }
        String selfPkg = context.getPackageName();
        if (target == null || !ShellQuote.packageName(target.packageName())
                || !ShellQuote.packageName(selfPkg)) {
            RootShell.run(com.walter.claudewilson.model.IpGuardPolicy.shellStopCommand(), 128, 6000L);
            return;
        }
        java.util.Set<String> restricted = new java.util.LinkedHashSet<String>();
        if (tables != null) {
            for (String iso : tables.restrictedRegions().keySet()) {
                if (com.walter.claudewilson.model.SimPolicy.isRestrictedIso(tables, iso, target.id())) {
                    restricted.add(iso.toUpperCase(java.util.Locale.ROOT));
                }
            }
        }
        String script = com.walter.claudewilson.model.IpGuardPolicy.shellSyncCommand(
                guardMode, cfg, selfPkg, target.id(), target.packageName(),
                target.displayName(), expectedIso, restricted);
        RootShell.run(script, 256, 8000L);
    }

    static final class IpVerifyResult {
        final boolean safe;
        final boolean proxyUp;
        final String liveIp;
        final String liveIso;
        final String failureKind;

        IpVerifyResult(boolean safe, boolean proxyUp, String liveIp, String liveIso,
                       String failureKind) {
            this.safe = safe;
            this.proxyUp = proxyUp;
            this.liveIp = liveIp == null ? "" : liveIp;
            this.liveIso = liveIso == null ? "" : liveIso;
            this.failureKind = failureKind == null ? "" : failureKind;
        }
    }

    /** Runs a quick shell-side check of proxy + egress country before unlocking an IP-locked target. */
    IpVerifyResult verifyIpGuardRecovery(TargetSpec target, String expectedIso,
                                         com.walter.claudewilson.model.IpGuardPolicy.Config cfg,
                                         com.walter.claudewilson.model.Tables tables,
                                         boolean requireProxy) {
        if (!RootShell.shellReady()) {
            return new IpVerifyResult(true, true, "", "", "");
        }
        String selfPkg = context.getPackageName();
        String targetId = target != null ? target.id() : "";
        String out = RootShell.run(
                com.walter.claudewilson.model.IpGuardPolicy.shellQuickCheckCommand(selfPkg, targetId),
                512, 8000L);
        boolean vpnUp = out != null && (out.contains("vpn=1") || out.contains("tproxy=1"));
        String liveIp = "";
        String liveIso = "";
        if (out != null) {
            java.util.regex.Matcher mi = java.util.regex.Pattern
                    .compile("\\bip=([0-9a-fA-F.:]+)\\b").matcher(out);
            if (mi.find()) {
                liveIp = mi.group(1);
            }
            java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("\\bcc=([A-Za-z]{2})\\b").matcher(out);
            if (m.find()) {
                liveIso = m.group(1).toUpperCase(java.util.Locale.ROOT);
            }
        }
        java.util.Set<String> restricted = new java.util.LinkedHashSet<String>();
        if (tables != null && target != null) {
            for (String iso : tables.restrictedRegions().keySet()) {
                if (com.walter.claudewilson.model.SimPolicy.isRestrictedIso(tables, iso, target.id())) {
                    restricted.add(iso.toUpperCase(java.util.Locale.ROOT));
                }
            }
        }
        com.walter.claudewilson.model.IpGuardPolicy.Verdict v =
                com.walter.claudewilson.model.IpGuardPolicy.evaluate(
                        com.walter.claudewilson.model.BodyguardPolicy.MODE_BLOCK_KILL,
                        cfg, expectedIso, liveIso, requireProxy, vpnUp, "", restricted);
        return new IpVerifyResult(!v.isKill(), vpnUp, liveIp, liveIso, v.kind);
    }

    /**
     * Immediately reconciles a fresh NetworkPanel probe against Bodyguard IP Guard so tapping
     * Scan (or returning to the app) pre-arm locks on violation or auto-unlocks on recovery
     * without waiting for the 60s daemon poll.
     */
    boolean reconcileNetworkProbe(TargetSpec target, String userId, String expectedIso,
                                  NetworkAssessment.Result net,
                                  com.walter.claudewilson.model.Tables tables) {
        if (target == null || net == null || !RootShell.rootReady()
                || !ShellQuote.packageName(target.packageName())) {
            return false;
        }
        String mode = BodyguardStore.mode(context, userId);
        com.walter.claudewilson.model.IpGuardPolicy.Config cfg =
                BodyguardStore.ipGuardConfig(context, userId);
        String exp = com.walter.claudewilson.model.IpGuardPolicy.normalizeIso(expectedIso);
        if (com.walter.claudewilson.model.BodyguardPolicy.MODE_OFF.equals(mode)
                || !cfg.anyEnabled() || exp.isEmpty()) {
            return false;
        }
        java.io.File lockFile = new java.io.File(
                com.walter.claudewilson.model.IpGuardPolicy.LOCK_DIR, target.id() + ".lock");
        java.io.File reasonFile = new java.io.File(
                com.walter.claudewilson.model.IpGuardPolicy.lockReasonPath(target.id()));
        boolean isLocked = lockFile.isFile() || BodyguardStore.isLocked(context, target.id());
        String diskReason = readTinyText(reasonFile);
        if (diskReason.isEmpty()) {
            diskReason = BodyguardStore.lockReason(context, target.id());
        }
        boolean isIpLocked = isLocked && (diskReason.isEmpty()
                || com.walter.claudewilson.model.IpGuardPolicy.isIpFlipSignal(diskReason));
        String[] pinned = readLastTargetIp(target);
        boolean expectProxy = readExpectProxyFromConf();
        boolean proxyUp = (net.vpn != null && !net.vpn.isEmpty())
                || net.tproxyDetected
                || net.routeState == 1;
        java.util.Set<String> restricted = new java.util.LinkedHashSet<String>();
        if (tables != null) {
            for (String iso : tables.restrictedRegions().keySet()) {
                if (com.walter.claudewilson.model.SimPolicy.isRestrictedIso(tables, iso, target.id())) {
                    restricted.add(iso.toUpperCase(java.util.Locale.ROOT));
                }
            }
        }
        com.walter.claudewilson.model.IpGuardPolicy.ProbeSync sync =
                com.walter.claudewilson.model.IpGuardPolicy.reconcileProbe(
                        mode, cfg, exp, pinned[0], pinned[1],
                        isLocked, isIpLocked, net.egIp, net.egCc,
                        expectProxy, proxyUp, restricted);
        if (sync.action == com.walter.claudewilson.model.IpGuardPolicy.SYNC_NONE) {
            return false;
        }
        if (sync.action == com.walter.claudewilson.model.IpGuardPolicy.SYNC_ROLL_BASELINE) {
            updateLastTargetIp(target, net.egIp, net.egCc);
            return false;
        }
        if (sync.action == com.walter.claudewilson.model.IpGuardPolicy.SYNC_UNLOCK) {
            if (sync.rollBaseline) {
                updateLastTargetIp(target, net.egIp, net.egCc);
            }
            syncBodyguardLock(target, false);
            BodyguardStore.setLocked(context, target.id(), false);
            return true;
        }
        String actionTok = sync.action == com.walter.claudewilson.model.IpGuardPolicy.SYNC_LOCK
                ? "KILLED" : "OBSERVED";
        long nowMs = System.currentTimeMillis();
        String evPath = com.walter.claudewilson.model.IpGuardPolicy.netEventPath(target.id());
        String sig = sync.signalKey == null ? "" : sync.signalKey.replace('\n', ' ').replace('\r', ' ');
        String line = nowMs + "\tCWBG1|" + actionTok + "|"
                + com.walter.claudewilson.model.BodyguardPolicy.GATE_IP_FLIP
                + "|" + sig + "|net_probe|0";
        String dir = com.walter.claudewilson.model.IpGuardPolicy.LOCK_DIR;
        StringBuilder cmd = new StringBuilder();
        cmd.append("mkdir -p ").append(dir).append(" && chmod 755 ").append(dir)
                .append(" && printf '%s\\n' ").append(ShellQuote.quote(line))
                .append(" >> ").append(ShellQuote.quote(evPath))
                .append(" && chmod 644 ").append(ShellQuote.quote(evPath));
        if (sync.action == com.walter.claudewilson.model.IpGuardPolicy.SYNC_LOCK) {
            String reasonPath = com.walter.claudewilson.model.IpGuardPolicy.lockReasonPath(target.id());
            cmd.append(" && printf '%s' ").append(ShellQuote.quote(sig))
                    .append(" > ").append(ShellQuote.quote(reasonPath))
                    .append(" && chmod 644 ").append(ShellQuote.quote(reasonPath));
        }
        RootShell.run(cmd.toString(), 64);
        if (sync.action == com.walter.claudewilson.model.IpGuardPolicy.SYNC_LOCK) {
            syncBodyguardLock(target, true);
            BodyguardStore.setLocked(context, target.id(), true);
            BodyguardStore.setLockReason(context, target.id(), sig);
        } else if (sync.rollBaseline) {
            updateLastTargetIp(target, net.egIp, net.egCc);
        }
        return true;
    }

    private static boolean readExpectProxyFromConf() {
        String txt = readTinyText(new java.io.File(
                com.walter.claudewilson.model.IpGuardPolicy.CONF_PATH));
        return txt.contains("EXPECT_PROXY=1");
    }

    private static String readTinyText(java.io.File f) {
        if (f == null || !f.isFile() || !f.canRead()) {
            return "";
        }
        try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
            byte[] buf = new byte[1024];
            int n = in.read(buf);
            return n > 0 ? new String(buf, 0, n, java.nio.charset.StandardCharsets.UTF_8).trim() : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    /**
     * Persists the standalone Bodyguard mode sentinel ({@code /data/local/tmp/claudewilson/guard.mode})
     * decoupled from per-target persona payloads so {@code BLOCK_KILL} fails closed even when no
     * region persona is active or a payload was cleared/corrupted.
     */
    void syncBodyguardGuardMode(String mode) {
        if (!RootShell.shellReady()) {
            return;
        }
        String norm = com.walter.claudewilson.model.BodyguardPolicy.normalizeMode(mode);
        String guardFile = CONFIG_DIR + "/guard.mode";
        String script = RootScript.atomicWriteToken(CONFIG_DIR, guardFile, norm,
                RootShell.rootReady());
        RootShell.run(script, 64);
    }

    /**
     * Enforces device-wide kernel IPv6 suppression (all non-loopback interfaces + persistent
     * netlink watchdog across network/airplane transitions) when {@code spoofEnabled} is false,
     * or stops the watchdog and restores kernel IPv6 when explicitly turned on.
     */
    void syncIpv6Enforcement(boolean spoofEnabled) {
        if (!RootShell.rootReady()) {
            return;
        }
        synchronized (IPV6_SYNC_LOCK) {
            String script = com.walter.claudewilson.model.Ipv6Policy.shellSyncCommand(spoofEnabled);
            RootShell.run(script, 256, 8000L);
        }
    }

    /** True when the target process is alive; read-only status, never a launch. */
    boolean targetRunning(TargetSpec target) {
        if (target == null || !ShellQuote.packageName(target.packageName())) {
            return false;
        }
        String pid = RootShell.run("pidof " + target.packageName(), 64).trim();
        return pid.matches("\\d+(\\s+\\d+)*");
    }

    /**
     * Version read through the root shell. Used when the app's package-visibility view omits a
     * package that is demonstrably installed; never used to infer presence without a path check.
     */
    String installedVersion(TargetSpec target) {
        if (target == null || !ShellQuote.packageName(target.packageName())) {
            return "";
        }
        String out = RootShell.run(
                "dumpsys package " + target.packageName()
                        + " 2>/dev/null | grep -m1 'versionName='"
                        + " | tr -d ' ' | cut -d= -f2",
                64).trim();
        return out.matches("[A-Za-z0-9._+-]+") ? out : "";
    }

    /** Version code read through the privileged shell when package visibility omits the target. */
    long installedVersionCode(TargetSpec target) {
        if (target == null || !ShellQuote.packageName(target.packageName())) {
            return 0L;
        }
        String out = RootShell.run(
                "dumpsys package " + target.packageName()
                        + " 2>/dev/null | grep -m1 'versionCode='"
                        + " | sed -n 's/.*versionCode=\\([0-9][0-9]*\\).*/\\1/p'",
                32).trim();
        try {
            return out.matches("\\d+") ? Long.parseLong(out) : 0L;
        } catch (NumberFormatException ignored) {
            return 0L;
        }
    }
}
