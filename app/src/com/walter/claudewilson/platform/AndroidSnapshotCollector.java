package com.walter.claudewilson.platform;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.ProxyInfo;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;

import com.walter.claudewilson.model.Account;
import com.walter.claudewilson.model.AttestationFacts;
import com.walter.claudewilson.model.BuildValues;
import com.walter.claudewilson.model.NetworkFacts;
import com.walter.claudewilson.model.NetworkRules;
import com.walter.claudewilson.model.PlatformFacts;
import com.walter.claudewilson.model.ShellQuote;
import com.walter.claudewilson.model.TlsFacts;
import com.walter.claudewilson.model.Mount;
import com.walter.claudewilson.model.SimValues;
import com.walter.claudewilson.model.Snapshot;
import com.walter.claudewilson.model.Tables;
import com.walter.claudewilson.model.TargetEvidence;
import com.walter.claudewilson.model.Text;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

/**
 * Collects one {@link Snapshot}. The only class in this package that reads device state, and the
 * only place where an Android API appears at all above {@link Shell} and {@link Diag}.
 */
public final class AndroidSnapshotCollector {

    /**
     * Last full snapshot. Fast reconciles reuse the expensive, region-independent facts
     * (attestation, TLS issuers, package census) and re-collect only the cheap ones.
     */
    private static volatile Snapshot cached;
    private static volatile AttestationFacts cachedAttestation;
    private static volatile long cachedAttestationElapsedMs;
    private static final long ATTEST_COOLDOWN_MS = 15_000L;

    private static final String[] OPTIONAL_ROOT_PROP_KEYS = {
            "sys.kernel.dmesg_restrict",
            "sys.kernel.kptr_restrict",
            "tricky.keybox_xml",
            "tricky.keybox_has_bom",
            "tricky.target_txt",
            "tricky.security_patch_txt",
            "pif.prop_txt",
            "ksu.feature.kernel_umount",
            "ksu.feature.selinux_hide",
            "proc.vending.maps",
            "proc.target.maps",
            "proc.target.mountinfo",
    };

    private static final String[] PROPS = {
            "ro.product.manufacturer",
            "ro.product.brand",
            "ro.product.model",
            "ro.product.device",
            "ro.product.name",
            "ro.product.locale",
            "ro.csc.sales_code",
            "persist.sys.locale",
            "gsm.sim.operator.numeric",
            "gsm.sim.operator.iso-country",
            "gsm.operator.iso-country",
            "gsm.sim.operator.alpha",
            "ro.build.fingerprint",
            "ro.build.tags",
            "ro.build.type",
            "ro.build.id",
            "ro.build.version.incremental",
            "ro.build.version.release",
            "ro.build.version.release_or_codename",
            "ro.build.version.codename",
            "ro.build.version.sdk",
            "ro.build.version.sdk_full",
            "ro.build.version.security_patch",
            "ro.vendor.build.security_patch",
            "ro.build.display.id",
            "ro.product.first_api_level",
            "ro.system.build.fingerprint",
            "ro.system_ext.build.fingerprint",
            "ro.product.build.fingerprint",
            "ro.vendor.build.fingerprint",
            "ro.odm.build.fingerprint",
            "ro.bootimage.build.fingerprint",
            "ro.system_dlkm.build.fingerprint",
            "ro.vendor_dlkm.build.fingerprint",
            "ro.odm_dlkm.build.fingerprint",
            "ro.boot.flash.locked",
            "ro.boot.verifiedbootstate",
            "ro.boot.vbmeta.device_state",
            "ro.boot.veritymode",
            "ro.boot.warranty_bit",
            "sys.oem_unlock_allowed",
            "ro.debuggable",
            "ro.secure",
            "service.adb.root",
            "ro.build.version.nemux",
            "nemu_debug",
            "nemud.device.id",
            "ro.build.hv.platform",
            "ro.enable.keymouse",
            "ro.build.version.overseas",
            "qemu.hw.mainkeys",
            "ro.kernel.qemu",
            "ro.hardware",
            "gsm.version.ril-impl",
            "net.dns1",
            "net.dns2",
    };

    public Snapshot collect(Context context, String targetPackage,
                            List<Account> accounts, boolean accountsReadable) {
        return collect(context, targetPackage, accounts, accountsReadable, false, false);
    }

    public Snapshot collect(Context context, String targetPackage,
                            List<Account> accounts, boolean accountsReadable, boolean fast) {
        return collect(context, targetPackage, accounts, accountsReadable, fast, false);
    }

    /**
     * @param fast when true, reuses the last full snapshot's attestation, TLS and package census.
     *             Those facts do not change when the region does, and they are the expensive half
     *             of a scan (a fresh Keystore key for every attestation). A fast scan with no
     *             cached snapshot falls back to a full one.
     * @param mirrorVpn when true, the network facts are filtered the same way the target's
     *                  injected payload filters them (tun/ppp/wg/tap/utun interfaces, VPN
     *                  transport, VPN-declared proxy). This replaces the old frida self-injection
     *                  that made the root channel visibly slower. The filter is a read-side view,
     *                  not a claim that the traffic itself bypasses the tunnel.
     */
    public Snapshot collect(Context context, String targetPackage,
                            List<Account> accounts, boolean accountsReadable, boolean fast,
                            boolean mirrorVpn) {
        return collect(context, targetPackage, accounts, accountsReadable, fast, mirrorVpn,
                TargetEvidence.EMPTY);
    }

    public Snapshot collect(Context context, String targetPackage,
                            List<Account> accounts, boolean accountsReadable, boolean fast,
                            boolean mirrorVpn, TargetEvidence targetEvidence) {
        return collect(context, targetPackage, accounts, accountsReadable, fast, mirrorVpn,
                targetEvidence, com.walter.claudewilson.model.PermissionFacts.EMPTY,
                com.walter.claudewilson.model.LocationFacts.EMPTY);
    }

    public Snapshot collect(Context context, String targetPackage,
                            List<Account> accounts, boolean accountsReadable, boolean fast,
                            boolean mirrorVpn, TargetEvidence targetEvidence,
                            com.walter.claudewilson.model.PermissionFacts permissions,
                            com.walter.claudewilson.model.LocationFacts location) {
        Context app = context.getApplicationContext();
        Tables tables = TablesLoader.load(app);
        Snapshot base = fast ? cached : null;
        boolean reuse = base != null;

        Map<String, Text> props = collectProps();
        Snapshot.Builder builder = Snapshot.builder()
                .capturedAt(System.currentTimeMillis())
                .tables(tables)
                .buildValues(collectBuild(props))
                .sim(simValues(app))
                .selinuxEnforce(selinuxEnforce())
                .androidId(androidId(app))
                .platform(reuse ? base.platform() : collectPlatform(app))
                .tls(reuse ? base.tls() : collectTls())
                .network(collectNetwork(app, mirrorVpn))
                .targetEvidence(targetEvidence)
                .permissions(permissions)
                .location(location);
        for (Map.Entry<String, Text> entry : props.entrySet()) {
            builder.prop(entry.getKey(), entry.getValue());
        }
        collectLinkDns(app, mirrorVpn, builder);
        if (reuse) {
            for (String key : OPTIONAL_ROOT_PROP_KEYS) {
                builder.prop(key, base.prop(key));
            }
        } else {
            collectOptionalRootSignals(builder, targetPackage);
        }
        collectMounts(builder);
        if (reuse) {
            builder.packages(base.packages(), base.packageLabels(), base.packagesReadable());
            builder.installedPackages(
                    new ArrayList<String>(base.installedPackages()),
                    base.installedReadable());
        } else {
            collectPackages(app, builder);
        }
        if (targetEvidence != null && targetEvidence.collected()) {
            builder.targetInstall(
                    targetEvidence.installer().isEmpty()
                            ? Text.unreadable() : Text.of(targetEvidence.installer()),
                    targetEvidence.version().isEmpty()
                            ? Text.unreadable() : Text.of(targetEvidence.version()),
                    targetEvidence.installed());
        } else {
            collectTarget(app, targetPackage, builder);
        }
        builder.hiddenApiPolicy(hiddenApiPolicy(app));
        builder.accounts(accounts, accountsReadable);
        Snapshot snapshot = builder.build();
        if (!fast || !reuse) {
            cached = snapshot;
        }
        return snapshot;
    }

    /**
     * Reads the properties we need with one process instead of one per key: {@code getprop} with
     * no arguments prints the whole property area. Falls back to per-key calls if the dump is
     * unreadable, so a restricted dump degrades to the old behaviour rather than to unknowns.
     */
    private static Map<String, Text> collectProps() {
        Map<String, Text> props = new LinkedHashMap<String, Text>();
        Text dump = Shell.all("getprop");
        Map<String, String> parsed = dump.isReadable() ? parsePropDump(dump.value()) : null;
        for (String key : PROPS) {
            props.put(key, parsed == null
                    ? Shell.firstLine("getprop", key)
                    : Text.of(parsed.get(key)));
        }
        collectKernelExposureProps(props);
        return props;
    }

    private static void collectKernelExposureProps(Map<String, Text> props) {
        Text dmesg = readFirstLineIfReadable("/proc/sys/kernel/dmesg_restrict");
        if (dmesg.isReadable() && !dmesg.isEmpty()) {
            props.put("sys.kernel.dmesg_restrict", dmesg);
        }
        Text kptr = readFirstLineIfReadable("/proc/sys/kernel/kptr_restrict");
        if (kptr.isReadable() && !kptr.isEmpty()) {
            props.put("sys.kernel.kptr_restrict", kptr);
        }
        props.put("sys.kernel.config_gz_readable", probeConfigGzReadable());
    }

    private static Text readFirstLineIfReadable(String path) {
        BufferedReader reader = null;
        try {
            File f = new File(path);
            if (!f.exists() || !f.canRead()) {
                return Text.unreadable();
            }
            reader = new BufferedReader(new FileReader(f));
            return Text.of(reader.readLine());
        } catch (Throwable ignored) {
            return Text.unreadable();
        } finally {
            close(reader);
        }
    }

    private static Text probeConfigGzReadable() {
        FileInputStream in = null;
        try {
            File f = new File("/proc/config.gz");
            if (!f.exists()) {
                return Text.of("0");
            }
            in = new FileInputStream(f);
            int b = in.read();
            return Text.of(b >= 0 ? "1" : "0");
        } catch (Throwable ignored) {
            return Text.of("0");
        } finally {
            close(in);
        }
    }

    private static void collectLinkDns(Context app, boolean mirrorVpn, Snapshot.Builder builder) {
        if (mirrorVpn) {
            return;
        }
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) app.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return;
            }
            Network active = cm.getActiveNetwork();
            if (active == null) {
                return;
            }
            LinkProperties lp = cm.getLinkProperties(active);
            if (lp == null || lp.getDnsServers() == null || lp.getDnsServers().isEmpty()) {
                return;
            }
            StringBuilder sb = new StringBuilder();
            for (InetAddress dns : lp.getDnsServers()) {
                if (dns == null) {
                    continue;
                }
                String host = dns.getHostAddress();
                if (host != null && !host.isEmpty()) {
                    if (sb.length() > 0) {
                        sb.append(',');
                    }
                    sb.append(host);
                }
            }
            if (sb.length() > 0) {
                builder.prop("net.dns", Text.of(sb.toString()));
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Read-only, non-blocking privileged collection of TrickyStore/PIF configs, KSU features, and
     * target/Play Store memory/mount summaries. Never throws; leaves props unreadable when non-root.
     */
    private static void collectOptionalRootSignals(Snapshot.Builder builder, String targetPackage) {
        try {
            if (com.walter.claudewilson.RootShell.identity() != com.walter.claudewilson.RootShell.ID_ROOT) {
                return;
            }
            String safeTarget = ShellQuote.packageName(targetPackage) ? targetPackage : "";
            String script = "echo '@@CW_KEXP@@'; "
                    + "cat /proc/sys/kernel/dmesg_restrict 2>/dev/null || echo ''; "
                    + "echo '@@CW_KPTR@@'; "
                    + "cat /proc/sys/kernel/kptr_restrict 2>/dev/null || echo ''; "
                    + "echo '@@CW_TS_BOM@@'; "
                    + "if [ -f /data/adb/tricky_store/keybox.xml ]; then "
                    + "  H=$(dd if=/data/adb/tricky_store/keybox.xml bs=1 count=3 2>/dev/null | od -An -tx1 | tr -d ' \\r\\n'); "
                    + "  [ \"$H\" = \"efbbbf\" ] && echo 1 || echo 0; "
                    + "  echo '@@CW_TS_XML@@'; "
                    + "  sed '/<PrivateKey/,/<\\/PrivateKey>/d' /data/adb/tricky_store/keybox.xml 2>/dev/null | head -n 400; "
                    + "else echo ''; echo '@@CW_TS_XML@@'; fi; "
                    + "echo '@@CW_TS_TARGET@@'; "
                    + "[ -f /data/adb/tricky_store/target.txt ] && head -n 120 /data/adb/tricky_store/target.txt 2>/dev/null; "
                    + "echo '@@CW_TS_PATCH@@'; "
                    + "[ -f /data/adb/tricky_store/security_patch.txt ] && head -n 40 /data/adb/tricky_store/security_patch.txt 2>/dev/null; "
                    + "echo '@@CW_PIF@@'; "
                    + "if [ -f /data/adb/pif.prop ]; then head -n 60 /data/adb/pif.prop 2>/dev/null; "
                    + "elif [ -f /data/adb/pif.json ]; then head -n 60 /data/adb/pif.json 2>/dev/null; "
                    + "elif [ -f /data/adb/modules/playintegrityfix/pif.prop ]; then head -n 60 /data/adb/modules/playintegrityfix/pif.prop 2>/dev/null; fi; "
                    + "echo '@@CW_KSU@@'; "
                    + "[ -x /data/adb/ksud ] && /data/adb/ksud feature list 2>/dev/null | head -n 20; "
                    + "echo '@@CW_VMAPS@@'; "
                    + "VP=$(pidof com.android.vending 2>/dev/null | awk '{print $1}'); "
                    + "[ -n \"$VP\" ] && [ -r \"/proc/$VP/maps\" ] && { echo '__READ__'; "
                    + "  grep -iE ' rwxp |/libhoudini\\.so|rezygisk|zygisk|lsposed|lspd|lsplant|frida|gum-js|tricky_store|playintegrityfix|cwpersona|claudewilson|hma_oss|shamiko' \"/proc/$VP/maps\" 2>/dev/null | head -n 120; }; "
                    + "echo '@@CW_TMAPS@@'; "
                    + (safeTarget.isEmpty() ? "" :
                    "TP=$(pidof " + safeTarget + " 2>/dev/null | awk '{print $1}'); "
                    + "if [ -n \"$TP\" ] && [ -r \"/proc/$TP/maps\" ]; then echo '__READ__'; "
                    + "  grep -iE ' rwxp |/libhoudini\\.so|rezygisk|zygisk|lsposed|lspd|lsplant|frida|gum-js|tricky_store|playintegrityfix|cwpersona|claudewilson|hma_oss|shamiko' \"/proc/$TP/maps\" 2>/dev/null | head -n 120; "
                    + "  echo '@@CW_TMNT@@'; echo '__READ__'; "
                    + "  grep -iE '/data/adb|ksu|apatch|magisk| /system| /vendor| /product| /system_ext| /odm| /apex' \"/proc/$TP/mountinfo\" 2>/dev/null | head -n 120; "
                    + "else echo '@@CW_TMNT@@'; fi; ")
                    + (safeTarget.isEmpty() ? "echo '@@CW_TMNT@@'; " : "")
                    + "echo '@@CW_END@@'";
            String out = com.walter.claudewilson.RootShell.run(script, 32768);
            if (out == null || !out.contains("@@CW_TS_BOM@@")) {
                return;
            }
            String kexpSec = sectionBetween(out, "@@CW_KEXP@@", "@@CW_KPTR@@").trim();
            String kptrSec = sectionBetween(out, "@@CW_KPTR@@", "@@CW_TS_BOM@@").trim();
            String bomSec = sectionBetween(out, "@@CW_TS_BOM@@", "@@CW_TS_XML@@").trim();
            String xmlSec = sectionBetween(out, "@@CW_TS_XML@@", "@@CW_TS_TARGET@@").trim();
            String tgtSec = sectionBetween(out, "@@CW_TS_TARGET@@", "@@CW_TS_PATCH@@").trim();
            String patSec = sectionBetween(out, "@@CW_TS_PATCH@@", "@@CW_PIF@@").trim();
            String pifSec = sectionBetween(out, "@@CW_PIF@@", "@@CW_KSU@@").trim();
            String ksuSec = sectionBetween(out, "@@CW_KSU@@", "@@CW_VMAPS@@").trim();
            String vmapsSec = sectionBetween(out, "@@CW_VMAPS@@", "@@CW_TMAPS@@").trim();
            String tmapsSec = sectionBetween(out, "@@CW_TMAPS@@", "@@CW_TMNT@@").trim();
            String tmntSec = sectionBetween(out, "@@CW_TMNT@@", "@@CW_END@@").trim();

            if (!kexpSec.isEmpty()) {
                builder.prop("sys.kernel.dmesg_restrict", Text.of(kexpSec));
            }
            if (!kptrSec.isEmpty()) {
                builder.prop("sys.kernel.kptr_restrict", Text.of(kptrSec));
            }
            builder.prop("tricky.keybox_has_bom", Text.of(bomSec));
            builder.prop("tricky.keybox_xml", Text.of(xmlSec));
            builder.prop("tricky.target_txt", Text.of(tgtSec));
            builder.prop("tricky.security_patch_txt", Text.of(patSec));
            builder.prop("pif.prop_txt", Text.of(pifSec));

            if (!ksuSec.isEmpty()) {
                parseKsuFeatures(ksuSec, builder);
            }
            if (vmapsSec.startsWith("__READ__")) {
                builder.prop("proc.vending.maps",
                        Text.of(vmapsSec.substring("__READ__".length()).trim()));
            }
            if (tmapsSec.startsWith("__READ__")) {
                builder.prop("proc.target.maps",
                        Text.of(tmapsSec.substring("__READ__".length()).trim()));
            }
            if (tmntSec.startsWith("__READ__")) {
                builder.prop("proc.target.mountinfo",
                        Text.of(tmntSec.substring("__READ__".length()).trim()));
            }
        } catch (Throwable e) {
            Diag.warn("optional-root", "optional root snapshot signals skipped", e);
        }
    }

    private static String sectionBetween(String text, String startTag, String endTag) {
        int s = text.indexOf(startTag);
        if (s < 0) {
            return "";
        }
        s += startTag.length();
        int e = text.indexOf(endTag, s);
        return e < 0 ? text.substring(s) : text.substring(s, e);
    }

    private static void parseKsuFeatures(String ksuOut, Snapshot.Builder builder) {
        for (String rawLine : ksuOut.split("\\r?\\n")) {
            String lower = rawLine.trim().toLowerCase(Locale.ROOT);
            if (lower.contains("kernel_umount")) {
                builder.prop("ksu.feature.kernel_umount",
                        Text.of(extractKsuFeatureStatus(rawLine)));
            } else if (lower.contains("selinux_hide") || lower.contains("sulog")) {
                if (lower.contains("selinux_hide")) {
                    builder.prop("ksu.feature.selinux_hide",
                            Text.of(extractKsuFeatureStatus(rawLine)));
                }
            }
        }
    }

    private static String extractKsuFeatureStatus(String line) {
        String upper = line.toUpperCase(Locale.ROOT);
        if (upper.contains("DISABLED")) {
            return "DISABLED";
        }
        if (upper.contains("UNSUPPORTED")) {
            return "UNSUPPORTED";
        }
        if (upper.contains("ENABLED")) {
            return "ENABLED";
        }
        return line.trim();
    }

    /** Parses the {@code [key]: [value]} lines printed by {@code getprop}. */
    private static Map<String, String> parsePropDump(String dump) {
        Map<String, String> values = new LinkedHashMap<String, String>();
        for (String line : dump.split("\n")) {
            int separator = line.indexOf("]: [");
            if (!line.startsWith("[") || separator < 0) {
                continue;
            }
            int end = line.endsWith("]") ? line.length() - 1 : line.length();
            if (separator + 4 > end) {
                continue;
            }
            values.put(line.substring(1, separator), line.substring(separator + 4, end));
        }
        return values;
    }

    private static volatile Text cachedSelinux;

    /** selinuxfs first, then the binary; cached per process to avoid repeated EACCES/fork stalls. */
    private static Text selinuxEnforce() {
        Text cached = cachedSelinux;
        if (cached != null) {
            return cached;
        }
        Text fromFile = readFirstLine("/sys/fs/selinux/enforce");
        Text result = (fromFile.isReadable() && !fromFile.isEmpty())
                ? fromFile : Shell.firstLine("getenforce");
        cachedSelinux = result;
        return result;
    }

    private static Text readFirstLine(String path) {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader(path));
            return Text.of(reader.readLine());
        } catch (Exception e) {
            Diag.warn("files", path + " unreadable", e);
            return Text.unreadable();
        } finally {
            close(reader);
        }
    }

    private static Text androidId(Context app) {
        try {
            return Text.of(Settings.Secure.getString(app.getContentResolver(),
                    Settings.Secure.ANDROID_ID));
        } catch (Exception e) {
            Diag.warn("android_id", "read failed", e);
            return Text.unreadable();
        }
    }

    private static BuildValues collectBuild(Map<String, Text> props) {
        return BuildValues.builder()
                .manufacturer(Build.MANUFACTURER)
                .brand(Build.BRAND)
                .model(Build.MODEL)
                .device(Build.DEVICE)
                .product(Build.PRODUCT)
                .type(Build.TYPE)
                .buildId(Build.ID)
                .incremental(Build.VERSION.INCREMENTAL)
                .display(Build.DISPLAY)
                .fingerprint(Build.FINGERPRINT)
                .tags(Build.TAGS)
                .firstApiLevel(props.get("ro.product.first_api_level").value())
                .release(Build.VERSION.RELEASE)
                .sdkInt(Build.VERSION.SDK_INT)
                .sdkIntFull(readSdkIntFull())
                .time(Build.TIME)
                .build();
    }

    private static int readSdkIntFull() {
        try {
            return Build.VERSION.class.getField("SDK_INT_FULL").getInt(null);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static SimValues simValues(Context app) {
        TelephonyManager telephony =
                (TelephonyManager) app.getSystemService(Context.TELEPHONY_SERVICE);
        Text operator = Text.unreadable();
        Text simCountry = Text.unreadable();
        Text networkCountry = Text.unreadable();
        Text carrier = Text.unreadable();
        if (telephony != null) {
            try {
                operator = Text.of(telephony.getSimOperator());
            } catch (Exception e) {
                Diag.warn("sim", "getSimOperator", e);
            }
            try {
                simCountry = Text.of(telephony.getSimCountryIso());
            } catch (Exception e) {
                Diag.warn("sim", "getSimCountryIso", e);
            }
            try {
                networkCountry = Text.of(telephony.getNetworkCountryIso());
            } catch (Exception e) {
                Diag.warn("sim", "getNetworkCountryIso", e);
            }
            try {
                carrier = Text.of(telephony.getNetworkOperatorName());
            } catch (Exception e) {
                Diag.warn("sim", "getNetworkOperatorName", e);
            }
        }
        // The property area is what the persona writes, and it is also what the target app reads
        // through getSimOperator(). TelephonyManager can answer empty on a device whose only
        // subscription is an eSIM, which used to make this layer report "no sim" while the rest of
        // the panel showed a coherent persona trio.
        operator = preferProp(operator, "gsm.sim.operator.numeric");
        simCountry = preferProp(simCountry, "gsm.sim.operator.iso-country");
        carrier = preferProp(carrier, "gsm.sim.operator.alpha");
        networkCountry = preferProp(networkCountry, "gsm.operator.iso-country");
        int subscriptions = 0;
        try {
            SubscriptionManager manager = app.getSystemService(SubscriptionManager.class);
            if (manager != null) {
                List<SubscriptionInfo> active = manager.getActiveSubscriptionInfoList();
                subscriptions = active == null ? 0 : active.size();
                // The identity belongs to the subscription that carries data, not to the first row:
                // this device lists a disabled pSIM before the live eSIM.
                if (active != null && !active.isEmpty()) {
                    int wanted = SubscriptionManager.getDefaultDataSubscriptionId();
                    SubscriptionInfo chosen = active.get(0);
                    for (SubscriptionInfo candidate : active) {
                        if (candidate.getSubscriptionId() == wanted) {
                            chosen = candidate;
                            break;
                        }
                    }
                    if (operator.isEmpty()) {
                        String mcc = chosen.getMccString();
                        String mnc = chosen.getMncString();
                        if (mcc != null && mnc != null) {
                            operator = Text.of(mcc + mnc);
                        }
                    }
                    if (simCountry.isEmpty()) {
                        String iso = chosen.getCountryIso();
                        if (iso != null) {
                            simCountry = Text.of(iso);
                        }
                    }
                    if (carrier.isEmpty() && chosen.getCarrierName() != null) {
                        carrier = Text.of(chosen.getCarrierName().toString());
                    }
                }
            }
        } catch (Exception e) {
            Diag.warn("sim", "subscriptions", e);
        }
        return new SimValues(operator, simCountry, networkCountry, carrier,
                Locale.getDefault().getCountry().toLowerCase(Locale.ROOT),
                TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 3600000,
                subscriptions);
    }

    /**
     * Keeps what TelephonyManager answered unless it is empty, then reads the property area.
     *
     * <p>Both sources carry the persona: {@code getSimOperator()} itself is backed by
     * {@code gsm.sim.operator.numeric}, so the fallback cannot invent a value the platform would
     * not report.
     */
    private static Text preferProp(Text value, String key) {
        if (value != null && value.isReadable() && !value.isEmpty()) {
            return value;
        }
        Text prop = Shell.firstLine("getprop", key);
        return prop != null && prop.isReadable() && !prop.isEmpty() ? prop : value;
    }

    private static void collectMounts(Snapshot.Builder builder) {
        List<Mount> mounts = new ArrayList<Mount>();
        boolean readable = false;
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader("/proc/mounts"));
            String line;
            while ((line = reader.readLine()) != null) {
                String[] fields = line.split(" ");
                if (fields.length < 4) {
                    continue;
                }
                mounts.add(new Mount(fields[0], unescape(fields[1]), fields[2], fields[3]));
            }
            readable = true;
        } catch (Exception e) {
            Diag.warn("mounts", "/proc/mounts unreadable", e);
        } finally {
            close(reader);
        }
        builder.mounts(mounts, readable);
    }

    private static void collectPackages(Context app, Snapshot.Builder builder) {
        PackageManager packageManager = app.getPackageManager();
        List<String> names = new ArrayList<String>();
        Map<String, String> labels = new LinkedHashMap<String, String>();
        List<String> all = new ArrayList<String>();
        boolean readable = false;
        try {
            for (ApplicationInfo info : packageManager.getInstalledApplications(0)) {
                all.add(info.packageName);
                if ((info.flags & ApplicationInfo.FLAG_SYSTEM) != 0) {
                    continue;
                }
                names.add(info.packageName);
                labels.put(info.packageName, label(packageManager, info));
            }
            readable = true;
        } catch (Exception e) {
            Diag.warn("packages", "enumeration failed", e);
        }
        // names/labels are the user-visible packages the census scans; `all` also carries system
        // packages, because a root tool can be installed as one.
        builder.packages(names, labels, readable);
        builder.installedPackages(all, readable);
    }

    private static PlatformFacts collectPlatform(Context app) {
        PackageManager packageManager = app.getPackageManager();
        boolean strongbox =
                packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
        int biometric = -1;
        try {
            BiometricManager manager = app.getSystemService(BiometricManager.class);
            if (manager != null) {
                biometric = manager.canAuthenticate(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG);
            }
        } catch (Exception e) {
            Diag.warn("platform", "biometric", e);
        }
        boolean deviceSecure = false;
        try {
            KeyguardManager keyguard =
                    (KeyguardManager) app.getSystemService(Context.KEYGUARD_SERVICE);
            deviceSecure = keyguard != null && keyguard.isDeviceSecure();
        } catch (Exception e) {
            Diag.warn("platform", "keyguard", e);
        }
        boolean packagesChecked = false;
        boolean storePresent = false;
        Text storeVersion = Text.unreadable();
        Text gmsVersion = Text.unreadable();
        boolean revanced = false;
        try {
            PackageInfo store = packageManager.getPackageInfo("com.android.vending", 0);
            storePresent = true;
            storeVersion = Text.of(store.versionName);
            packagesChecked = true;
        } catch (PackageManager.NameNotFoundException e) {
            packagesChecked = true;     // observed: the store is not installed
        } catch (Exception e) {
            Diag.warn("platform", "store query", e);
        }
        if (packagesChecked) {
            try {
                gmsVersion = Text.of(packageManager
                        .getPackageInfo("com.google.android.gms", 0).versionName);
            } catch (PackageManager.NameNotFoundException e) {
                // observed: GMS is not installed
            } catch (Exception e) {
                Diag.warn("platform", "gms query", e);
            }
            try {
                packageManager.getPackageInfo("app.revanced.android.gms", 0);
                revanced = true;
            } catch (PackageManager.NameNotFoundException e) {
                // observed: not present
            } catch (Exception e) {
                Diag.warn("platform", "revanced query", e);
            }
        }
        AttestationFacts attestation;
        long nowElapsed = SystemClock.elapsedRealtime();
        AttestationFacts prevAttest = cachedAttestation;
        if (prevAttest != null && prevAttest.available()
                && (nowElapsed - cachedAttestationElapsedMs) >= 0L
                && (nowElapsed - cachedAttestationElapsedMs) < ATTEST_COOLDOWN_MS) {
            attestation = prevAttest;
        } else {
            try {
                Attest attest = Attest.generate(app);
                attestation = new AttestationFacts(true, true, attest.securityLevelName(),
                        attest.verifiedBoot, attest.rootOfTrustPresent, attest.deviceLocked,
                        attest.osVersion, attest.osPatchLevel, tags(attest.teeTags),
                        props(attest), attest.challengeHex(), "",
                        attest.chainExpired, attest.chainNotYetValid,
                        attest.aospSoftwareRoot, attest.chainLength);
                cachedAttestation = attestation;
                cachedAttestationElapsedMs = nowElapsed;
            } catch (Exception e) {
                Diag.warn("platform", "attestation", e);
                attestation = AttestationFacts.failed(
                        e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }
        return new PlatformFacts(true, attestation, strongbox, biometric, deviceSecure,
                packagesChecked, storePresent, storeVersion, gmsVersion, revanced);
    }

    // "[opt-in] brand=Google model=husky": no suffix = TEE-claimed (hardware truth);
    // "(sw)" = software-enforced only, the subset an injection layer can override.
    // "[unsupported]" = the Keymaster cannot attest device properties at all.
    private static String props(Attest attest) {
        StringBuilder out = new StringBuilder("[").append(attest.propsMode).append("]");
        for (java.util.Map.Entry<String, String> e : attest.deviceProps.entrySet()) {
            out.append(' ').append(e.getKey()).append('=').append(e.getValue());
            out.append(attest.teeClaimed.contains(e.getKey()) ? "" : "(sw)");
        }
        return out.toString();
    }

    private static String tags(List<Integer> values) {
        if (values.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                out.append(", ");
            }
            out.append(values.get(i));
        }
        return out.append(']').toString();
    }

    private static TlsFacts collectTls() {
        List<String> issuers = new ArrayList<String>();
        boolean issuersReadable = false;
        try {
            TrustManagerFactory factory = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            factory.init((KeyStore) null);
            for (TrustManager manager : factory.getTrustManagers()) {
                if (!(manager instanceof X509TrustManager)) {
                    continue;
                }
                for (X509Certificate certificate
                        : ((X509TrustManager) manager).getAcceptedIssuers()) {
                    issuers.add(certificate.getSubjectX500Principal()
                            .getName(X500Principal.RFC2253).replaceAll(",\\s*", ","));
                }
            }
            issuersReadable = true;
        } catch (Exception e) {
            Diag.warn("tls", "trust store enumeration failed", e);
        }
        List<String> userCaFiles = new ArrayList<String>();
        File directory = new File("/data/misc/user/0/cacerts-added");
        File[] files = directory.listFiles();
        boolean userCaReadable;
        if (files != null) {
            userCaReadable = true;
            for (File file : files) {
                userCaFiles.add(file.getName());
            }
        } else {
            // listFiles() answers null both for "absent" and for "denied", and absent is the
            // normal answer here. Only a directory that exists yet cannot be listed is unknown.
            userCaReadable = !directory.exists();
        }
        return new TlsFacts(issuersReadable, issuers, userCaReadable, userCaFiles);
    }

    private static NetworkFacts collectNetwork(Context app, boolean mirrorVpn) {
        boolean interfacesReadable = false;
        boolean proxyReadable = false;
        String error = "";
        boolean vpnTransport = false;
        List<String> names = new ArrayList<String>();
        List<String> addresses = new ArrayList<String>();
        try {
            // Returns null rather than throwing when the caller may not see the interface list.
            Enumeration<NetworkInterface> enumeration = NetworkInterface.getNetworkInterfaces();
            if (enumeration == null) {
                error = "interfaces: getNetworkInterfaces() returned null";
            } else {
                for (; enumeration.hasMoreElements();) {
                    NetworkInterface networkInterface = enumeration.nextElement();
                    if (!networkInterface.isUp() || networkInterface.isLoopback()) {
                        continue;
                    }
                    String name = networkInterface.getName();
                    if (mirrorVpn && tunnelName(name)) {
                        // The target's payload removes these interfaces before telemetry sees
                        // them; mirroring that view here avoids a contradictory report.
                        continue;
                    }
                    names.add(name);
                    for (InetAddress address
                            : Collections.list(networkInterface.getInetAddresses())) {
                        // Always drop real global-scope IPv6 addresses from the
                        // control app's view.  The hook layer replaces these with
                        // spoofed addresses inside the target process; showing the
                        // real ones here would confuse users into thinking they leak.
                        // ULA (fc/fd) and link-local (fe80) are kept.
                        if (address instanceof Inet6Address
                                && !address.isLinkLocalAddress()
                                && !address.isLoopbackAddress()
                                && !address.isSiteLocalAddress()) {
                            String h = address.getHostAddress();
                            if (h != null && h.length() > 4
                                    && (h.charAt(0) == '2' || h.charAt(0) == '3')) {
                                // 2000::/3 global unicast — hide it.
                                continue;
                            }
                        }
                        String host = address.getHostAddress();
                        if (host != null && host.indexOf('%') > 0) {
                            host = host.substring(0, host.indexOf('%'));
                        }
                        if (host != null && !host.startsWith("fe80")) {
                            addresses.add(name + "  " + host);
                        }
                    }
                }
                interfacesReadable = true;
            }
        } catch (Exception e) {
            error = "interfaces: " + e.getClass().getSimpleName() + ": " + e.getMessage();
            Diag.warn("network", "interface enumeration failed", e);
        }
        if (mirrorVpn && !interfacesReadable) {
            // The app has no INTERNET permission, so its NetworkInterface table can be null even
            // when the root channel can read it. Use the shell table and apply the same tunnel
            // filter as the target payload; otherwise network.vpn stays WARN because the source
            // is unreadable even though the target view is clean.
            String links = com.walter.claudewilson.RootShell.run(
                    "ip -o link show up 2>/dev/null", 4096);
            boolean sawLink = false;
            for (String line : links.split("\\n")) {
                String[] parts = line.split(":", 3);
                if (parts.length < 2) continue;
                String name = parts[1].trim();
                if (name.isEmpty() || "lo".equals(name)) continue;
                sawLink = true;
                if (tunnelName(name)) continue;
                names.add(name);
            }
            if (sawLink) {
                // The target hook filters every tunnel and still returns an enumeration; an
                // empty *filtered* list is the target's clean view, not an unreadable source.
                interfacesReadable = true;
                error = "";
            }
        }
        Text proxyHost = Text.unreadable();
        int proxyPort = -1;
        boolean proxyViaVpn = false;
        try {
            ConnectivityManager manager =
                    (ConnectivityManager) app.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (manager == null) {
                error = append(error, "connectivity: service unavailable");
            } else {
                Network active = manager.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities capabilities = manager.getNetworkCapabilities(active);
                    proxyViaVpn = capabilities != null
                            && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                }
                ProxyInfo proxy = manager.getDefaultProxy();
                proxyHost = Text.of(proxy == null ? "" : proxy.getHost());
                proxyPort = proxy == null ? -1 : proxy.getPort();
                for (Network network : manager.getAllNetworks()) {
                    NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
                    if (capabilities != null
                            && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        vpnTransport = true;
                    }
                }
                proxyReadable = true;
            }
        } catch (Exception e) {
            error = append(error, "connectivity: " + e.getClass().getSimpleName()
                    + ": " + e.getMessage());
            Diag.warn("network", "connectivity query failed", e);
        }
        if (mirrorVpn) {
            // Same three facts the target payload hides: VPN transport, tunnel interfaces and
            // the proxy the VPN client installed. Keep the source's readability flags as-is so a
            // denied enumeration still reports unknown instead of "clean".
            vpnTransport = false;
            proxyViaVpn = false;
            proxyHost = Text.of("");
            proxyPort = -1;
        }
        return new NetworkFacts(interfacesReadable, proxyReadable, error, vpnTransport, names,
                addresses, proxyHost, proxyPort, proxyViaVpn);
    }

    /** The same tunnel prefixes the target payload and NetworkFacts filter. */
    private static boolean tunnelName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        return !NetworkRules.isCellularInterfaceName(name)
                && NetworkRules.isKnownTunnelPrefix(name);
    }

    private static String append(String current, String addition) {
        return current.isEmpty() ? addition : current + " | " + addition;
    }

    private static void collectTarget(Context app, String targetPackage, Snapshot.Builder builder) {
        if (targetPackage == null || targetPackage.isEmpty()) {
            return;
        }
        PackageManager packageManager = app.getPackageManager();
        try {
            PackageInfo info = packageManager.getPackageInfo(targetPackage, 0);
            Text installer = Text.unreadable();
            try {
                installer = Text.of(packageManager.getInstallSourceInfo(targetPackage)
                        .getInstallingPackageName());
            } catch (Exception e) {
                Diag.warn("target", "install source", e);
            }
            builder.targetInstall(installer, Text.of(info.versionName), true);
        } catch (PackageManager.NameNotFoundException e) {
            builder.targetInstall(Text.unreadable(), Text.unreadable(), false);
        } catch (Exception e) {
            Diag.warn("target", "package info", e);
        }
    }

    private static Text hiddenApiPolicy(Context app) {
        try {
            return Text.of(Settings.Global.getString(app.getContentResolver(),
                    "hidden_api_policy"));
        } catch (Exception e) {
            Diag.warn("target", "hidden_api_policy", e);
            return Text.unreadable();
        }
    }


    private static String label(PackageManager packageManager, ApplicationInfo info) {        try {
            return String.valueOf(packageManager.getApplicationLabel(info));
        } catch (Exception e) {
            return "";
        }
    }

    /** /proc escapes spaces in path names as \040. */
    private static String unescape(String path) {
        return path.replace("\\040", " ");
    }

    private static void close(Closeable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // nothing useful to do while closing a read-only stream
            }
        }
    }
}
