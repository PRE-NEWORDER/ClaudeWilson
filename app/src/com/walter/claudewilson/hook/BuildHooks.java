package com.walter.claudewilson.hook;

import com.walter.claudewilson.model.PersonaSynth;

import java.lang.reflect.Constructor;
import java.util.ArrayList;
import java.util.List;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/** Build fields are frozen at zygote start; the module rewrites them before app code runs. */
final class BuildHooks {
    private BuildHooks() {}

    static void install(ClassLoader loader, HookConfig config) {
        try {
            Class<?> build = XposedHelpers.findClass("android.os.Build", loader);
            Class<?> version = XposedHelpers.findClass("android.os.Build$VERSION", loader);
            boolean sdkMismatch = false;
            if (config.build.containsKey("VERSION.SDK_INT")) {
                String rawSdk = config.build.get("VERSION.SDK_INT");
                int payloadSdk = parseSdk(rawSdk);
                if (payloadSdk != HookContext.HOST_SDK_INT) {
                    sdkMismatch = true;
                    if (HookEntry.debugLog) {
                        XposedBridge.log("ClaudeWilsonHook build.SDK_INT anchored to host="
                                + HookContext.HOST_SDK_INT + " (ignored payload=" + rawSdk + ")");
                    }
                }
            }
            for (MapEntry entry : entries(config)) {
                try {
                    if (entry.version) XposedHelpers.setStaticObjectField(version, entry.key, entry.value);
                    else setOptionalStaticString(build, entry.key, entry.value);
                } catch (Throwable t) {
                    if (HookEntry.debugLog) {
                        XposedBridge.log("ClaudeWilsonHook build." + entry.key + ": " + t);
                    }
                }
            }
            if (config.build.containsKey("VERSION.RELEASE") || sdkMismatch) {
                try {
                    XposedHelpers.setStaticObjectField(version, "RELEASE", HookContext.HOST_RELEASE);
                } catch (Throwable t) {
                    XposedBridge.log("ClaudeWilsonHook build.RELEASE: " + t);
                }
                setOptionalStaticString(version, "RELEASE_OR_CODENAME",
                        HookContext.HOST_RELEASE_OR_CODENAME);
                setOptionalStaticString(version, "RELEASE_OR_PREVIEW_DISPLAY",
                        HookContext.HOST_RELEASE_OR_CODENAME);
            }
            installFingerprintedPartitionsHook(build, loader, config);
            installSpoofedFirmwareHooks(build, config);
        } catch (Throwable t) {
            XposedBridge.log("ClaudeWilsonHook build hooks: " + t);
        }
    }

    /**
     * When device model spoofing is active ({@code !config.build.isEmpty()}), aligns
     * {@code Build.BOOTLOADER}, {@code Build.ODM_SKU}, and {@code Build.getRadioVersion()} with
     * the spoofed persona so firmware/baseband probes cannot expose the host OEM. Left untouched
     * when keeping the native host model.
     */
    private static void installSpoofedFirmwareHooks(Class<?> build, HookConfig config) {
        if (!HookContext.isModelSpoofed(config)) {
            return;
        }
        String brand = config.build.get("BRAND");
        String device = config.build.get("DEVICE");
        String model = config.build.get("MODEL");
        String id = config.build.get("ID");
        String inc = config.build.get("VERSION.INCREMENTAL");
        String bootloader = config.build.get("BOOTLOADER");
        if (bootloader == null || bootloader.isEmpty()) {
            bootloader = PersonaSynth.syntheticBootloader(brand, device, model, id, inc);
        }
        setOptionalStaticString(build, "BOOTLOADER", bootloader);

        String odmSku = config.build.get("ODM_SKU");
        if (odmSku == null || odmSku.isEmpty()) {
            odmSku = config.build.get("SKU");
        }
        if (odmSku == null || odmSku.isEmpty()) {
            odmSku = device;
        }
        if (odmSku != null && !odmSku.isEmpty()) {
            setOptionalStaticString(build, "ODM_SKU", odmSku);
        }

        String radioVal = config.build.get("RADIO");
        if (radioVal == null || radioVal.isEmpty()) {
            radioVal = PersonaSynth.syntheticRadioVersion(brand, device, model, id, inc);
        }
        final String finalRadio = radioVal;
        try {
            XposedBridge.hookAllMethods(build, "getRadioVersion",
                    new XC_MethodHook(XC_MethodHook.PRIORITY_HIGHEST) {
                @Override protected void afterHookedMethod(MethodHookParam param) {
                    param.setResult(finalRadio);
                }
            });
        } catch (Throwable t) {
            if (HookEntry.debugLog) {
                XposedBridge.log("ClaudeWilsonHook build.getRadioVersion: " + t);
            }
        }
    }

    /**
     * Aligns {@code Build.getFingerprintedPartitions()} (API 29+) to the active spoofed
     * {@code user/release-keys} fingerprint so partition-level probes ({@code system},
     * {@code vendor}, {@code product}, {@code odm}, {@code odm_dlkm}, {@code bootimage}, etc.)
     * never expose {@code userdebug}/{@code test-keys} or contradict {@code Build.FINGERPRINT}.
     */
    private static void installFingerprintedPartitionsHook(Class<?> build, ClassLoader loader,
                                                           HookConfig config) {
        try {
            final String rawSpoofFp = config.build.get("FINGERPRINT");
            final String targetFp = (rawSpoofFp != null && !rawSpoofFp.isEmpty())
                    ? rewriteFingerprintRelease(rawSpoofFp, HookContext.HOST_RELEASE) : "";
            final Class<?> partClass = XposedHelpers.findClassIfExists(
                    "android.os.Build$Partition", loader);
            Constructor<?> ctorTmp = null;
            if (partClass != null) {
                try {
                    ctorTmp = partClass.getDeclaredConstructor(
                            String.class, String.class, long.class);
                    ctorTmp.setAccessible(true);
                } catch (Throwable ignored) {
                }
            }
            final Constructor<?> partCtor = ctorTmp;
            XposedBridge.hookAllMethods(build, "getFingerprintedPartitions",
                    new XC_MethodHook(XC_MethodHook.PRIORITY_HIGHEST) {
                @Override protected void afterHookedMethod(MethodHookParam param) {
                    Object res = param.getResult();
                    if (!(res instanceof List)) {
                        return;
                    }
                    List<?> orig = (List<?>) res;
                    if (orig.isEmpty()) {
                        return;
                    }
                    List<Object> out = new ArrayList<Object>(orig.size());
                    boolean changed = false;
                    for (Object part : orig) {
                        if (part == null) {
                            continue;
                        }
                        try {
                            String name = (String) XposedHelpers.callMethod(part, "getName");
                            String fp = (String) XposedHelpers.callMethod(part, "getFingerprint");
                            String aligned = PersonaSynth.alignPartitionFingerprint(fp, targetFp);
                            if (aligned != null && !aligned.equals(fp)) {
                                Object replaced = null;
                                if (partCtor != null && name != null) {
                                    long timeMs = 0L;
                                    try {
                                        Object tm = XposedHelpers.callMethod(part, "getBuildTimeMillis");
                                        if (tm instanceof Number) {
                                            timeMs = ((Number) tm).longValue();
                                        }
                                    } catch (Throwable ignored) {
                                    }
                                    replaced = partCtor.newInstance(name, aligned, Long.valueOf(timeMs));
                                } else {
                                    XposedHelpers.setObjectField(part, "mFingerprint", aligned);
                                    replaced = part;
                                }
                                out.add(replaced);
                                changed = true;
                                continue;
                            }
                        } catch (Throwable ignored) {
                        }
                        out.add(part);
                    }
                    if (changed) {
                        param.setResult(out);
                    }
                }
            });
        } catch (Throwable t) {
            if (HookEntry.debugLog) {
                XposedBridge.log("ClaudeWilsonHook build partitions: " + t);
            }
        }
    }

    /**
     * Rewrites the {@code :release/} segment of a canonical build fingerprint to match
     * {@code release}. Malformed strings are returned unchanged.
     */
    static String rewriteFingerprintRelease(String fingerprint, String release) {
        if (fingerprint == null || release == null || release.isEmpty()) {
            return fingerprint;
        }
        int colon = fingerprint.indexOf(':');
        if (colon <= 0) {
            return fingerprint;
        }
        int slash = fingerprint.indexOf('/', colon + 1);
        if (slash <= colon + 1) {
            return fingerprint;
        }
        String current = fingerprint.substring(colon + 1, slash);
        if (release.equals(current)) {
            return fingerprint;
        }
        return fingerprint.substring(0, colon + 1) + release + fingerprint.substring(slash);
    }

    private static int parseSdk(String raw) {
        if (raw == null) {
            return -1;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    private static void setOptionalStaticString(Class<?> clazz, String fieldName, String value) {
        try {
            if (XposedHelpers.findFieldIfExists(clazz, fieldName) != null) {
                XposedHelpers.setStaticObjectField(clazz, fieldName, value);
            }
        } catch (Throwable ignored) {
        }
    }

    private static java.util.List<MapEntry> entries(HookConfig config) {
        java.util.List<MapEntry> out = new java.util.ArrayList<>();
        String[] buildFields = {"MANUFACTURER", "BRAND", "MODEL", "DEVICE", "PRODUCT",
                "HARDWARE", "BOARD", "SOC_MANUFACTURER", "SOC_MODEL", "SKU",
                "FINGERPRINT", "ID", "TAGS", "TYPE", "DISPLAY"};
        for (String key : buildFields) {
            if (config.build.containsKey(key)) {
                String value = config.build.get(key);
                if ("FINGERPRINT".equals(key)) {
                    value = rewriteFingerprintRelease(value, HookContext.HOST_RELEASE);
                }
                out.add(new MapEntry(key, value, false));
            }
        }
        String[] versionFields = {"RELEASE", "SECURITY_PATCH", "INCREMENTAL"};
        for (String key : versionFields) {
            String value = config.build.get("VERSION." + key);
            if (value != null) {
                if ("RELEASE".equals(key)) {
                    value = HookContext.HOST_RELEASE;
                }
                out.add(new MapEntry(key, value, true));
            }
        }
        return out;
    }

    private static final class MapEntry {
        final String key;
        final String value;
        final boolean version;

        MapEntry(String key, String value, boolean version) {
            this.key = key;
            this.value = value;
            this.version = version;
        }
    }
}
