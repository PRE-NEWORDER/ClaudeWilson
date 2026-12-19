package com.walter.claudewilson.hook;

import android.content.pm.PackageInstaller;

import com.walter.claudewilson.model.TargetRegistry;
import com.walter.claudewilson.model.TargetSpec;
import com.walter.claudewilson.model.TargetVersionPolicy;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * System-framework ({@code system_server}) version-lock and controlled rollback guard.
 *
 * <p>Scoped strictly to registered {@link TargetRegistry} packages — every other app on the
 * device passes through untouched in O(1). Provides two capabilities:
 * <ol>
 *   <li><b>Update Lock</b>: when {@code /data/local/tmp/claudewilson/lock/<target>.updatelock}
 *       is present, rejects Play Store / Aurora / sideload / {@code pm install} sessions targeting
 *       that package unless a short-lived {@code .rollback} bypass token is active.</li>
 *   <li><b>Controlled In-Place Downgrade</b>: when a valid, unexpired {@code .rollback} bypass
 *       token is present for a registered target, suppresses
 *       {@code PackageManagerServiceUtils.checkDowngrade} for that target only so
 *       {@code pm install -r -d} can roll back in-place while preserving app data and UID.</li>
 * </ol>
 */
final class SystemUpdateLockHooks {
    private static final int INSTALL_FAILED_USER_RESTRICTED = -111;
    private static volatile boolean installed;

    private SystemUpdateLockHooks() {
    }

    static void install(ClassLoader loader) {
        if (installed) {
            return;
        }
        installed = true;
        // Pre-warm pure policy classes at system_server boot so in-place APK upgrades cannot
        // break lazy class resolution before reboot.
        TargetVersionPolicy.parseLock("");
        TargetVersionPolicy.isRollbackBypassActive("", "", 0L);
        TargetVersionPolicy.shouldBlockInstall(null, "", false);
        TargetRegistry.all();

        boolean anyInstalled = false;
        anyInstalled |= hookCreateSession(loader);
        anyInstalled |= hookSessionSealAndCommit(loader);
        anyInstalled |= hookCheckDowngrade(loader);
        if (anyInstalled) {
            writeReadyMarker();
        }
    }

    private static boolean hookCreateSession(ClassLoader loader) {
        try {
            Class<?> pis = XposedHelpers.findClassIfExists(
                    "com.android.server.pm.PackageInstallerService", loader);
            if (pis == null) {
                return false;
            }
            XC_MethodHook hook = new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        String pkg = extractSessionParamsPkg(param.args);
                        if (pkg == null || pkg.isEmpty()) {
                            return;
                        }
                        TargetSpec spec = TargetRegistry.byPackage(pkg);
                        if (spec == null) {
                            return;
                        }
                        if (shouldBlock(spec)) {
                            param.setThrowable(new SecurityException(
                                    "ClaudeWilson: target update locked (" + pkg + ")"));
                        }
                    } catch (Throwable ignored) {
                    }
                }
            };
            int hooked = 0;
            for (String m : new String[]{"createSession", "createSessionInternal"}) {
                try {
                    hooked += XposedBridge.hookAllMethods(pis, m, hook).size();
                } catch (Throwable ignored) {
                }
            }
            return hooked > 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hookSessionSealAndCommit(final ClassLoader loader) {
        try {
            Class<?> sessionCls = XposedHelpers.findClassIfExists(
                    "com.android.server.pm.PackageInstallerSession", loader);
            if (sessionCls == null) {
                return false;
            }
            final Class<?> pmeCls = XposedHelpers.findClassIfExists(
                    "com.android.server.pm.PackageManagerException", loader);
            Constructor<?> pmeCtorTmp = null;
            if (pmeCls != null) {
                try {
                    pmeCtorTmp = pmeCls.getDeclaredConstructor(int.class, String.class);
                    pmeCtorTmp.setAccessible(true);
                } catch (Throwable ignored) {
                }
            }
            final Constructor<?> pmeCtor = pmeCtorTmp;

            // Binder entry: commit() rejects locked targets whose packageName is already known.
            int hooked = 0;
            try {
                hooked += XposedBridge.hookAllMethods(sessionCls, "commit", new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam param) {
                        try {
                            String pkg = extractSessionPkg(param.thisObject);
                            if (pkg == null || pkg.isEmpty()) {
                                return;
                            }
                            TargetSpec spec = TargetRegistry.byPackage(pkg);
                            if (spec != null && shouldBlock(spec)) {
                                param.setThrowable(new SecurityException(
                                        "ClaudeWilson: target update locked (" + pkg + ")"));
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }).size();
            } catch (Throwable ignored) {
            }

            // Post-parse gate: catches sideload / pm install sessions that omitted appPackageName
            // in SessionParams (mPackageName is populated once sealLocked parses base.apk).
            if (pmeCtor != null) {
                XC_MethodHook sealHook = new XC_MethodHook() {
                    @Override protected void afterHookedMethod(MethodHookParam param) {
                        if (param.getThrowable() != null) {
                            return;
                        }
                        try {
                            String pkg = extractSessionPkg(param.thisObject);
                            if (pkg == null || pkg.isEmpty()) {
                                return;
                            }
                            TargetSpec spec = TargetRegistry.byPackage(pkg);
                            if (spec != null && shouldBlock(spec)) {
                                Throwable pme = (Throwable) pmeCtor.newInstance(
                                        Integer.valueOf(INSTALL_FAILED_USER_RESTRICTED),
                                        "ClaudeWilson: target update locked (" + pkg + ")");
                                param.setThrowable(pme);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                };
                for (String m : new String[]{"sealLocked", "validateInstallLocked"}) {
                    try {
                        hooked += XposedBridge.hookAllMethods(sessionCls, m, sealHook).size();
                    } catch (Throwable ignored) {
                    }
                }
            }
            return hooked > 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hookCheckDowngrade(ClassLoader loader) {
        try {
            Class<?> utils = XposedHelpers.findClassIfExists(
                    "com.android.server.pm.PackageManagerServiceUtils", loader);
            if (utils == null) {
                return false;
            }
            return !XposedBridge.hookAllMethods(utils, "checkDowngrade", new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        String pkg = extractDowngradePkg(param.args);
                        if (pkg == null || pkg.isEmpty()) {
                            return;
                        }
                        TargetSpec spec = TargetRegistry.byPackage(pkg);
                        if (spec == null) {
                            return;
                        }
                        if (isRollbackBypassActive(spec)) {
                            param.setResult(null);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }).isEmpty();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean shouldBlock(TargetSpec spec) {
        String rawLock = readSmallFile(TargetVersionPolicy.lockFilePath(spec.id()));
        TargetVersionPolicy.LockState state = TargetVersionPolicy.parseLock(rawLock);
        if (!state.locked) {
            return false;
        }
        boolean bypass = isRollbackBypassActive(spec);
        return TargetVersionPolicy.shouldBlockInstall(state, spec.packageName(), bypass);
    }

    private static boolean isRollbackBypassActive(TargetSpec spec) {
        String raw = readSmallFile(TargetVersionPolicy.rollbackFilePath(spec.id()));
        return TargetVersionPolicy.isRollbackBypassActive(
                raw, spec.packageName(), System.currentTimeMillis());
    }

    private static String extractSessionParamsPkg(Object[] args) {
        if (args == null) {
            return null;
        }
        for (Object arg : args) {
            if (arg instanceof PackageInstaller.SessionParams) {
                try {
                    Object pkg = XposedHelpers.getObjectField(arg, "appPackageName");
                    if (pkg instanceof String && !((String) pkg).isEmpty()) {
                        return (String) pkg;
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        return null;
    }

    private static String extractSessionPkg(Object session) {
        if (session == null) {
            return null;
        }
        try {
            Object v = XposedHelpers.getObjectField(session, "mPackageName");
            if (v instanceof String && !((String) v).isEmpty()) {
                return (String) v;
            }
        } catch (Throwable ignored) {
        }
        try {
            Object p = XposedHelpers.getObjectField(session, "params");
            if (p instanceof PackageInstaller.SessionParams) {
                Object pkg = XposedHelpers.getObjectField(p, "appPackageName");
                if (pkg instanceof String && !((String) pkg).isEmpty()) {
                    return (String) pkg;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String extractDowngradePkg(Object[] args) {
        if (args == null) {
            return null;
        }
        for (Object arg : args) {
            if (arg == null) continue;
            try {
                Method m = arg.getClass().getMethod("getPackageName");
                Object res = m.invoke(arg);
                if (res instanceof String && !((String) res).isEmpty()) {
                    return (String) res;
                }
            } catch (Throwable ignored) {
            }
            try {
                Object f = XposedHelpers.getObjectField(arg, "packageName");
                if (f instanceof String && !((String) f).isEmpty()) {
                    return (String) f;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static String readSmallFile(String path) {
        File f = new File(path);
        if (!f.isFile()) {
            return "";
        }
        long len = f.length();
        if (len <= 0L || len > 4096L) {
            return "";
        }
        FileInputStream in = null;
        try {
            in = new FileInputStream(f);
            byte[] buf = new byte[(int) len];
            int n = in.read(buf);
            return n > 0 ? new String(buf, 0, n, StandardCharsets.UTF_8) : "";
        } catch (Throwable ignored) {
            return "";
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void writeReadyMarker() {
        FileOutputStream out = null;
        try {
            File dir = new File(TargetVersionPolicy.LOCK_DIR);
            if (!dir.isDirectory()) {
                dir.mkdirs();
            }
            File marker = new File(TargetVersionPolicy.HOOK_READY_MARKER);
            out = new FileOutputStream(marker);
            out.write("1\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            marker.setReadable(true, false);
        } catch (Throwable ignored) {
        } finally {
            if (out != null) {
                try { out.close(); } catch (Throwable ignored) {}
            }
        }
    }
}
