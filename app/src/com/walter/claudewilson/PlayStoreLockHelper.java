package com.walter.claudewilson;

import android.content.ContentValues;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

import com.walter.claudewilson.model.ShellQuote;
import com.walter.claudewilson.model.TargetVersionPolicy;

import java.io.File;

/**
 * Root {@code app_process} helper that immediately blocks BOTH background Play Store auto-updates
 * AND manual Play Store UI updates ({@code localappstate.db} + {@code auto_update.db}) using
 * Android's built-in {@link SQLiteDatabase} with zero external {@code sqlite3} binary and zero
 * reboot.
 *
 * <p>Deliberately never modifies {@code library.db} so Play subscriptions and licensing remain
 * 100% intact.
 */
public final class PlayStoreLockHelper {
    private static final String PLAY_DB_DIR = resolvePlayDbDir();
    private static final String LOCAL_APPSTATE_DB = PLAY_DB_DIR + "/localappstate.db";
    private static final String AUTO_UPDATE_DB = PLAY_DB_DIR + "/auto_update.db";
    private static final String INSTALL_QUEUE_DB = PLAY_DB_DIR + "/install_queue.db";
    private static final String INSTALLER_V2_DB = PLAY_DB_DIR + "/installer_data_v2.db";

    private static String resolvePlayDbDir() {
        File initNs = new File("/proc/1/root/data/data/com.android.vending/databases");
        if (initNs.isDirectory()) {
            return initNs.getPath();
        }
        return "/data/data/com.android.vending/databases";
    }

    private PlayStoreLockHelper() {
    }

    public static void main(String[] args) {
        if (args == null || args.length < 2) {
            System.out.println("CW_PLAYLOCK_ERR|usage");
            return;
        }
        String action = args[0];
        String pkg = args[1];
        long lockedVersionCode = 0L;
        if (args.length >= 3) {
            try {
                lockedVersionCode = Long.parseLong(args[2].trim());
            } catch (Throwable ignored) {
            }
        }
        if (!ShellQuote.packageName(pkg)) {
            System.out.println("CW_PLAYLOCK_ERR|invalid_pkg");
            return;
        }
        String prefix = TargetVersionPolicy.playTriggerPrefix(pkg);
        try {
            if ("lock".equals(action)) {
                int appStateChanged = lockLocalAppState(pkg, prefix, lockedVersionCode);
                int autoUpdChanged = lockAutoUpdateQueue(pkg, prefix);
                int queueChanged = lockInstallQueue(pkg, prefix);
                int instV2Changed = lockInstallerV2(pkg, prefix);
                System.out.println("CW_PLAYLOCK|locked|appstate=" + appStateChanged
                        + "|autoupdate=" + autoUpdChanged
                        + "|queue=" + queueChanged
                        + "|instv2=" + instV2Changed
                        + "|vc=" + lockedVersionCode);
            } else if ("unlock".equals(action)) {
                int appStateChanged = unlockLocalAppState(pkg, prefix);
                unlockAutoUpdateQueue(prefix);
                unlockInstallQueue(prefix);
                unlockInstallerV2(prefix);
                System.out.println("CW_PLAYLOCK|unlocked|appstate=" + appStateChanged);
            } else if ("status".equals(action)) {
                printStatus(pkg, prefix);
            } else {
                System.out.println("CW_PLAYLOCK_ERR|unknown_action");
            }
        } catch (Throwable t) {
            System.out.println("CW_PLAYLOCK_ERR|" + t.getClass().getSimpleName()
                    + ":" + (t.getMessage() == null ? "" : t.getMessage()));
        }
    }

    private static int lockLocalAppState(String pkg, String prefix, long lockedVc) {
        File dbFile = new File(LOCAL_APPSTATE_DB);
        if (!dbFile.isFile()) {
            return -1;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(
                    LOCAL_APPSTATE_DB, null, SQLiteDatabase.OPEN_READWRITE);
            if (!tableExists(db, "appstate")) {
                return -1;
            }
            dropAppStateTriggers(db, prefix);

            ContentValues cv = new ContentValues();
            cv.put("auto_update", Integer.valueOf(2));
            cv.put("desired_version", Integer.valueOf(-1));
            cv.put("installer_state", Integer.valueOf(0));
            int updated = db.update("appstate", cv, "package_name = ?", new String[]{pkg});
            if (updated == 0) {
                cv.put("package_name", pkg);
                db.insertWithOnConflict("appstate", null, cv, SQLiteDatabase.CONFLICT_REPLACE);
                updated = 1;
            }

            // 1. Hard-abort manual OR automatic Play Store UI update attempts that try to set a
            //    higher desired_version or start an installer_state transaction for this package.
            String vcCond = lockedVc > 0L
                    ? "(NEW.desired_version IS NOT NULL AND NEW.desired_version > " + lockedVc + ")"
                    : "(NEW.desired_version IS NOT NULL AND NEW.desired_version > 0)";
            String stateCond = "(NEW.installer_state IS NOT NULL AND NEW.installer_state > 0)";

            db.execSQL("CREATE TRIGGER " + prefix + "_blk_upd "
                    + "BEFORE UPDATE ON appstate "
                    + "WHEN NEW.package_name = '" + pkg + "' "
                    + "AND (" + vcCond + " OR " + stateCond + ") "
                    + "BEGIN "
                    + "SELECT RAISE(ABORT, 'ClaudeWilson: target update locked'); "
                    + "END;");
            db.execSQL("CREATE TRIGGER " + prefix + "_blk_ins "
                    + "BEFORE INSERT ON appstate "
                    + "WHEN NEW.package_name = '" + pkg + "' "
                    + "AND (" + vcCond + " OR " + stateCond + ") "
                    + "BEGIN "
                    + "SELECT RAISE(ABORT, 'ClaudeWilson: target update locked'); "
                    + "END;");

            // 2. Keep auto_update permanently pinned to 2 (NEVER_AUTO_UPDATE) across Play syncs.
            db.execSQL("CREATE TRIGGER " + prefix + "_upd "
                    + "AFTER UPDATE ON appstate "
                    + "WHEN NEW.package_name = '" + pkg + "' "
                    + "AND (NEW.auto_update IS NULL OR NEW.auto_update != 2) "
                    + "BEGIN "
                    + "UPDATE appstate SET auto_update = 2, desired_version = -1, installer_state = 0 "
                    + "WHERE package_name = '" + pkg + "'; "
                    + "END;");
            db.execSQL("CREATE TRIGGER " + prefix + "_ins "
                    + "AFTER INSERT ON appstate "
                    + "WHEN NEW.package_name = '" + pkg + "' "
                    + "AND (NEW.auto_update IS NULL OR NEW.auto_update != 2) "
                    + "BEGIN "
                    + "UPDATE appstate SET auto_update = 2, desired_version = -1, installer_state = 0 "
                    + "WHERE package_name = '" + pkg + "'; "
                    + "END;");
            return updated;
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static int unlockLocalAppState(String pkg, String prefix) {
        File dbFile = new File(LOCAL_APPSTATE_DB);
        if (!dbFile.isFile()) {
            return -1;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(
                    LOCAL_APPSTATE_DB, null, SQLiteDatabase.OPEN_READWRITE);
            if (!tableExists(db, "appstate")) {
                return -1;
            }
            dropAppStateTriggers(db, prefix);
            ContentValues cv = new ContentValues();
            cv.put("auto_update", Integer.valueOf(0));
            return db.update("appstate", cv, "package_name = ?", new String[]{pkg});
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void dropAppStateTriggers(SQLiteDatabase db, String prefix) {
        db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_blk_upd");
        db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_blk_ins");
        db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_upd");
        db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_ins");
    }

    private static int lockAutoUpdateQueue(String pkg, String prefix) {
        File dbFile = new File(AUTO_UPDATE_DB);
        if (!dbFile.isFile()) {
            return -1;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(
                    AUTO_UPDATE_DB, null, SQLiteDatabase.OPEN_READWRITE);
            if (!tableExists(db, "auto_update")) {
                return -1;
            }
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_au_ins");
            int removed = db.delete("auto_update", "pk LIKE ?", new String[]{"%" + pkg + "%"});
            db.execSQL("CREATE TRIGGER " + prefix + "_au_ins "
                    + "AFTER INSERT ON auto_update "
                    + "WHEN NEW.pk LIKE '%" + pkg + "%' "
                    + "BEGIN "
                    + "DELETE FROM auto_update WHERE pk = NEW.pk; "
                    + "END;");
            return removed;
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void unlockAutoUpdateQueue(String prefix) {
        File dbFile = new File(AUTO_UPDATE_DB);
        if (!dbFile.isFile()) {
            return;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(
                    AUTO_UPDATE_DB, null, SQLiteDatabase.OPEN_READWRITE);
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_au_ins");
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static int lockInstallQueue(String pkg, String prefix) {
        File dbFile = new File(INSTALL_QUEUE_DB);
        if (!dbFile.isFile()) {
            return -1;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(
                    INSTALL_QUEUE_DB, null, SQLiteDatabase.OPEN_READWRITE);
            if (!tableExists(db, "install_requests")) {
                return -1;
            }
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_iq_ins");
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_iq_upd");
            int removed = db.delete("install_requests", "pk LIKE ?", new String[]{"%" + pkg + "%"});
            db.execSQL("CREATE TRIGGER " + prefix + "_iq_ins "
                    + "BEFORE INSERT ON install_requests "
                    + "WHEN NEW.pk LIKE '%" + pkg + "%' "
                    + "BEGIN "
                    + "SELECT RAISE(ABORT, 'ClaudeWilson: target update locked'); "
                    + "END;");
            db.execSQL("CREATE TRIGGER " + prefix + "_iq_upd "
                    + "BEFORE UPDATE ON install_requests "
                    + "WHEN NEW.pk LIKE '%" + pkg + "%' "
                    + "BEGIN "
                    + "SELECT RAISE(ABORT, 'ClaudeWilson: target update locked'); "
                    + "END;");
            return removed;
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void unlockInstallQueue(String prefix) {
        File dbFile = new File(INSTALL_QUEUE_DB);
        if (!dbFile.isFile()) {
            return;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(
                    INSTALL_QUEUE_DB, null, SQLiteDatabase.OPEN_READWRITE);
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_iq_ins");
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_iq_upd");
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static int lockInstallerV2(String pkg, String prefix) {
        File dbFile = new File(INSTALLER_V2_DB);
        if (!dbFile.isFile()) {
            return -1;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(
                    INSTALLER_V2_DB, null, SQLiteDatabase.OPEN_READWRITE);
            if (!tableExists(db, "installer_data_v2")) {
                return -1;
            }
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_iv2_ins");
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_iv2_upd");
            int removed = db.delete("installer_data_v2", "package_name = ?", new String[]{pkg});
            db.execSQL("CREATE TRIGGER " + prefix + "_iv2_ins "
                    + "BEFORE INSERT ON installer_data_v2 "
                    + "WHEN NEW.package_name = '" + pkg + "' "
                    + "BEGIN "
                    + "SELECT RAISE(ABORT, 'ClaudeWilson: target update locked'); "
                    + "END;");
            db.execSQL("CREATE TRIGGER " + prefix + "_iv2_upd "
                    + "BEFORE UPDATE ON installer_data_v2 "
                    + "WHEN NEW.package_name = '" + pkg + "' "
                    + "BEGIN "
                    + "SELECT RAISE(ABORT, 'ClaudeWilson: target update locked'); "
                    + "END;");
            return removed;
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void unlockInstallerV2(String prefix) {
        File dbFile = new File(INSTALLER_V2_DB);
        if (!dbFile.isFile()) {
            return;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(
                    INSTALLER_V2_DB, null, SQLiteDatabase.OPEN_READWRITE);
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_iv2_ins");
            db.execSQL("DROP TRIGGER IF EXISTS " + prefix + "_iv2_upd");
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void printStatus(String pkg, String prefix) {
        int autoUpd = -1;
        int triggers = 0;
        String[] dbs = {LOCAL_APPSTATE_DB, AUTO_UPDATE_DB, INSTALL_QUEUE_DB, INSTALLER_V2_DB};
        for (String dbPath : dbs) {
            if (!new File(dbPath).isFile()) continue;
            SQLiteDatabase db = null;
            try {
                db = SQLiteDatabase.openDatabase(dbPath, null, SQLiteDatabase.OPEN_READONLY);
                if (LOCAL_APPSTATE_DB.equals(dbPath)) {
                    Cursor c = db.rawQuery(
                            "SELECT auto_update FROM appstate WHERE package_name = ?",
                            new String[]{pkg});
                    if (c != null) {
                        if (c.moveToFirst()) autoUpd = c.getInt(0);
                        c.close();
                    }
                }
                Cursor t = db.rawQuery(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE ?",
                        new String[]{prefix + "%"});
                if (t != null) {
                    if (t.moveToFirst()) triggers += t.getInt(0);
                    t.close();
                }
            } finally {
                if (db != null) try { db.close(); } catch (Throwable ignored) {}
            }
        }
        System.out.println("CW_PLAYLOCK_STATUS|auto_update=" + autoUpd + "|triggers=" + triggers);
    }

    private static boolean tableExists(SQLiteDatabase db, String name) {
        Cursor c = db.rawQuery(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
                new String[]{name});
        if (c == null) return false;
        try {
            return c.moveToFirst();
        } finally {
            c.close();
        }
    }
}
