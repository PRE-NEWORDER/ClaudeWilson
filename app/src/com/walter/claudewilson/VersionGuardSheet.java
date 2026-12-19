package com.walter.claudewilson;

import android.app.Dialog;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.walter.claudewilson.model.AuditedBaselines;
import com.walter.claudewilson.model.TargetSpec;
import com.walter.claudewilson.model.TargetVersionPolicy;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Dark-slate BottomSheet for zero-reboot target update blocking ("禁止更新目标") and
 * Swift-Backup-grade full backup / one-click restore ("本地版本备份", including split APKs,
 * login cookies, chat databases, DataStores, external files, and runtime permissions).
 */
final class VersionGuardSheet {

    private static final int BG = UiSection.BG;
    private static final int CARD = UiSection.CARD;
    private static final int CARD2 = UiSection.CARD2;
    private static final int STROKE = UiSection.STROKE;
    private static final int STROKE2 = 0xFF2B454B;
    private static final int FG = UiSection.FG;
    private static final int DIM = UiSection.DIM;
    private static final int MUTE = UiSection.MUTE;
    private static final int GREEN = UiSection.GREEN;
    private static final int AMBER = UiSection.AMBER;
    private static final int CYAN = UiSection.CYAN;

    interface Callback {
        void onChanged(boolean cleanReinstall);
    }

    private VersionGuardSheet() {
    }

    static void show(final Context ctx, final TargetSpec target,
                     final Targets.State targetState, final Callback callback) {
        if (ctx == null || target == null) {
            return;
        }
        final Handler main = new Handler(Looper.getMainLooper());
        final Dialog dialog = new Dialog(ctx);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        final LinearLayout sheet = new LinearLayout(ctx);
        sheet.setOrientation(LinearLayout.VERTICAL);
        sheet.setPadding(dp(ctx, 16), dp(ctx, 10), dp(ctx, 16), dp(ctx, 20));

        // Drag handle
        View handle = new View(ctx);
        GradientDrawable hbg = new GradientDrawable();
        hbg.setColor(STROKE2);
        hbg.setCornerRadius(dp(ctx, 2));
        handle.setBackground(hbg);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(dp(ctx, 36), dp(ctx, 4));
        hlp.gravity = Gravity.CENTER_HORIZONTAL;
        hlp.bottomMargin = dp(ctx, 12);
        handle.setLayoutParams(hlp);
        sheet.addView(handle);

        // Header: Title only (no duplicate top-right version pill)
        LinearLayout head = new LinearLayout(ctx);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams headLp = new LinearLayout.LayoutParams(-1, -2);
        headLp.bottomMargin = dp(ctx, 12);
        head.setLayoutParams(headLp);

        TextView title = txt(ctx,
                target.displayName() + " · " + Lang.t("版本备份与锁定", "Backup & Version Lock", "バックアップ・固定"),
                15, FG, true);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        head.addView(title);
        sheet.addView(head);

        final LinearLayout body = new LinearLayout(ctx);
        body.setOrientation(LinearLayout.VERTICAL);
        sheet.addView(body);

        final boolean[] busy = new boolean[]{false};
        final String[] busyHint = new String[]{""};
        final Runnable[] renderBody = new Runnable[1];

        renderBody[0] = () -> {
            body.removeAllViews();

            final boolean rootReady = RootShell.rootReady();
            final TargetVersionPolicy.LockState lock = TargetVersionStore.readLockState(target);
            final TargetVersionStore.VersionInfo cur =
                    TargetVersionStore.queryInstalledVersion(ctx, target.packageName());
            final long curCode = cur != null ? cur.versionCode : 0L;
            final AuditedBaselines.Baseline base = targetState != null ? targetState.baseline : null;
            final List<TargetVersionPolicy.SnapshotMeta> snaps =
                    TargetVersionStore.listSnapshots(target);

            // Card 1: Zero-Reboot Update Lock Switch + Audited Baseline
            LinearLayout card1 = groupCard(ctx, 11);

            LinearLayout swRow = new LinearLayout(ctx);
            swRow.setOrientation(LinearLayout.HORIZONTAL);
            swRow.setGravity(Gravity.CENTER_VERTICAL);
            swRow.setPadding(dp(ctx, 12), dp(ctx, 11), dp(ctx, 12), dp(ctx, 11));

            swRow.addView(dotView(ctx, lock.locked ? GREEN : MUTE));
            TextView swLbl = txt(ctx,
                    Lang.t("禁止更新目标", "Block Updates", "更新をブロック"),
                    12, FG, true);
            swLbl.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
            swRow.addView(swLbl);

            View sw = pillSwitch(ctx, lock.locked);
            sw.setAlpha((busy[0] || !rootReady) ? 0.5f : 1f);
            swRow.addView(sw);

            bindPress(swRow);
            swRow.setOnClickListener(v -> {
                if (busy[0]) return;
                if (!rootReady) {
                    Toast.makeText(ctx, Lang.t("需要 Root 权限", "Root required"),
                            Toast.LENGTH_SHORT).show();
                    return;
                }
                final boolean next = !lock.locked;
                busy[0] = true;
                busyHint[0] = next
                        ? Lang.t("锁定中…", "Locking…")
                        : Lang.t("解锁中…", "Unlocking…");
                renderBody[0].run();
                new Thread(() -> {
                    final TargetVersionStore.OpResult res =
                            TargetVersionStore.setUpdateLock(ctx, target, next);
                    main.post(() -> {
                        busy[0] = false;
                        busyHint[0] = "";
                        if (res.ok) {
                            String msg = next
                                    ? Lang.t("已禁止更新", "Updates blocked")
                                    : Lang.t("已解除锁定", "Unlocked");
                            Toast.makeText(ctx, msg, Toast.LENGTH_SHORT).show();
                            if (callback != null) callback.onChanged(false);
                        } else {
                            Toast.makeText(ctx,
                                    Lang.t("失败: ", "Failed: ") + res.detail,
                                    Toast.LENGTH_SHORT).show();
                        }
                        renderBody[0].run();
                    });
                }, "verguard-lock").start();
            });
            card1.addView(swRow);

            if (lock.locked) {
                boolean drifted = curCode > 0L && lock.versionCode > 0L
                        && curCode != lock.versionCode;
                card1.addView(hairline(ctx));
                LinearLayout lockRow = new LinearLayout(ctx);
                lockRow.setOrientation(LinearLayout.HORIZONTAL);
                lockRow.setGravity(Gravity.CENTER_VERTICAL);
                lockRow.setPadding(dp(ctx, 12), dp(ctx, 9), dp(ctx, 12), dp(ctx, 9));
                TextView ll = txt(ctx,
                        drifted
                                ? Lang.t("已锁版本（偏移）", "Locked (drifted)", "固定版（ズレ）")
                                : Lang.t("已锁版本", "Locked version", "固定版"),
                        10.5f, drifted ? AMBER : DIM, drifted);
                ll.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
                lockRow.addView(ll);
                String lvText = (lock.versionName.isEmpty() ? "" : "v" + lock.versionName + " ")
                        + "(" + lock.versionCode + ")";
                TextView lv = txt(ctx, lvText, 10.5f, drifted ? AMBER : GREEN, true);
                lv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
                lockRow.addView(lv);
                if (drifted && rootReady && !busy[0]) {
                    TextView relock = txt(ctx, Lang.t("改锁当前版", "Lock current", "現行版固定"),
                            10f, BG, true);
                    relock.setPadding(dp(ctx, 8), dp(ctx, 4), dp(ctx, 8), dp(ctx, 4));
                    relock.setBackground(box(ctx, AMBER, AMBER, 8));
                    LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(-2, -2);
                    rlp.leftMargin = dp(ctx, 8);
                    relock.setLayoutParams(rlp);
                    bindPress(relock);
                    relock.setOnClickListener(v -> {
                        if (busy[0]) return;
                        busy[0] = true;
                        busyHint[0] = Lang.t("更新锁定中…", "Updating lock…");
                        renderBody[0].run();
                        new Thread(() -> {
                            final TargetVersionStore.OpResult res =
                                    TargetVersionStore.setUpdateLock(ctx, target, true);
                            main.post(() -> {
                                busy[0] = false;
                                busyHint[0] = "";
                                Toast.makeText(ctx, res.ok
                                                ? Lang.t("已改锁当前版本", "Lock updated to current version")
                                                : Lang.t("失败: ", "Failed: ") + res.detail,
                                        Toast.LENGTH_SHORT).show();
                                if (res.ok && callback != null) callback.onChanged(false);
                                renderBody[0].run();
                            });
                        }, "verguard-relock").start();
                    });
                    lockRow.addView(relock);
                }
                card1.addView(lockRow);
            }

            if (base != null) {
                card1.addView(hairline(ctx));
                LinearLayout baseRow = new LinearLayout(ctx);
                baseRow.setOrientation(LinearLayout.HORIZONTAL);
                baseRow.setGravity(Gravity.CENTER_VERTICAL);
                baseRow.setPadding(dp(ctx, 12), dp(ctx, 9), dp(ctx, 12), dp(ctx, 9));
                TextView bl = txt(ctx, Lang.t("已审计版本", "Audited version", "監査済"),
                        10.5f, DIM, false);
                bl.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
                baseRow.addView(bl);
                TextView bv = txt(ctx, "v" + base.versionName() + " (" + base.versionCode() + ")",
                        10.5f, curCode == base.versionCode() ? GREEN : AMBER, true);
                bv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
                baseRow.addView(bv);
                card1.addView(baseRow);
            }
            body.addView(card1);

            // Busy progress banner
            if (busy[0] && !busyHint[0].isEmpty()) {
                TextView bh = txt(ctx, busyHint[0], 10.5f, CYAN, true);
                bh.setPadding(dp(ctx, 12), dp(ctx, 9), dp(ctx, 12), dp(ctx, 9));
                bh.setBackground(box(ctx, 0x1A2EC4B6, 0x592EC4B6, 10));
                LinearLayout.LayoutParams bhlp = new LinearLayout.LayoutParams(-1, -2);
                bhlp.bottomMargin = dp(ctx, 10);
                bh.setLayoutParams(bhlp);
                body.addView(bh);
            }

            // Card 2: Standalone Execution Action — Full Backup (APKs + Login + All Data + Chats)
            LinearLayout card2 = groupCard(ctx, 12);

            LinearLayout execWrap = new LinearLayout(ctx);
            execWrap.setOrientation(LinearLayout.VERTICAL);
            execWrap.setPadding(dp(ctx, 12), dp(ctx, 11), dp(ctx, 12), dp(ctx, 11));

            LinearLayout snapHead = new LinearLayout(ctx);
            snapHead.setOrientation(LinearLayout.HORIZONTAL);
            snapHead.setGravity(Gravity.CENTER_VERTICAL);
            TextView shLbl = txt(ctx,
                    Lang.t("本地版本备份", "Local Backup", "ローカルバックアップ")
                            + " (" + snaps.size() + "/" + TargetVersionPolicy.MAX_SNAPSHOTS_PER_TARGET + ")",
                    12, FG, true);
            shLbl.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
            snapHead.addView(shLbl);
            execWrap.addView(snapHead);

            boolean bgBacking = TargetVersionStore.isBackupInFlight(target);
            boolean canBackup = !busy[0] && !bgBacking && rootReady && curCode > 0L;
            TextView backupExecBtn = txt(ctx,
                    bgBacking
                            ? Lang.t("后台自动备份中…", "Auto-backing up…", "自動バックアップ中…")
                            : Lang.t("备份当前版本", "Backup Current", "現行版をバックアップ"),
                    11.5f, canBackup ? BG : MUTE, true);
            backupExecBtn.setGravity(Gravity.CENTER);
            backupExecBtn.setPadding(dp(ctx, 10), dp(ctx, 10), dp(ctx, 10), dp(ctx, 10));
            backupExecBtn.setBackground(box(ctx, canBackup ? GREEN : CARD, canBackup ? GREEN : STROKE, 10));
            LinearLayout.LayoutParams belp = new LinearLayout.LayoutParams(-1, -2);
            belp.topMargin = dp(ctx, 9);
            backupExecBtn.setLayoutParams(belp);
            bindPress(backupExecBtn);
            backupExecBtn.setOnClickListener(v -> {
                if (!canBackup) return;
                busy[0] = true;
                busyHint[0] = Lang.t("备份中…", "Backing up…");
                renderBody[0].run();
                new Thread(() -> {
                    final TargetVersionStore.OpResult res =
                            TargetVersionStore.backupCurrentVersion(ctx, target);
                    main.post(() -> {
                        busy[0] = false;
                        busyHint[0] = "";
                        if (res.ok && res.snapshot != null) {
                            Toast.makeText(ctx,
                                    Lang.t("已备份 v", "Backed up v")
                                            + res.snapshot.versionName,
                                    Toast.LENGTH_SHORT).show();
                            if (callback != null) callback.onChanged(false);
                        } else {
                            Toast.makeText(ctx,
                                    Lang.t("备份失败: ", "Backup failed: ") + res.detail,
                                    Toast.LENGTH_SHORT).show();
                        }
                        renderBody[0].run();
                    });
                }, "verguard-backup").start();
            });
            execWrap.addView(backupExecBtn);
            card2.addView(execWrap);

            if (snaps.isEmpty()) {
                card2.addView(hairline(ctx));
                TextView empty = txt(ctx,
                        Lang.t("暂无备份", "No backups", "バックアップなし"),
                        10, MUTE, false);
                empty.setPadding(dp(ctx, 12), dp(ctx, 11), dp(ctx, 12), dp(ctx, 12));
                card2.addView(empty);
            } else {
                ScrollView scroller = new ScrollView(ctx);
                LinearLayout list = new LinearLayout(ctx);
                list.setOrientation(LinearLayout.VERTICAL);
                for (int i = 0; i < snaps.size(); i++) {
                    final TargetVersionPolicy.SnapshotMeta snap = snaps.get(i);
                    list.addView(hairline(ctx));
                    list.addView(snapshotRow(ctx, snap, curCode,
                            base != null ? base.versionCode() : 0L,
                            lock.locked ? lock.versionCode : 0L,
                            !busy[0] && rootReady,
                            () -> confirmRestore(ctx, target, snap, main, busy, busyHint,
                                    callback, renderBody[0]),
                            () -> {
                                if (busy[0] || !rootReady) return;
                                busy[0] = true;
                                busyHint[0] = Lang.t("正在删除备份…", "Deleting backup…");
                                renderBody[0].run();
                                new Thread(() -> {
                                    TargetVersionStore.deleteSnapshot(target, snap.snapshotId);
                                    main.post(() -> {
                                        busy[0] = false;
                                        busyHint[0] = "";
                                        if (callback != null) callback.onChanged(false);
                                        renderBody[0].run();
                                    });
                                }, "verguard-del").start();
                            }));
                }
                scroller.addView(list);
                LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                        -1, snaps.size() > 3 ? dp(ctx, 220) : -2);
                scroller.setLayoutParams(slp);
                card2.addView(scroller);
            }
            body.addView(card2);

            // Footer close button
            TextView done = txt(ctx, Lang.t("完成", "Done", "完了"), 12, FG, true);
            done.setGravity(Gravity.CENTER);
            done.setPadding(0, dp(ctx, 11), 0, dp(ctx, 11));
            done.setBackground(box(ctx, CARD2, STROKE2, 12));
            bindPress(done);
            done.setOnClickListener(v -> dialog.dismiss());
            body.addView(done);
        };

        renderBody[0].run();

        dialog.setContentView(sheet);
        Window w = dialog.getWindow();
        if (w != null) {
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(0xFF0F1A1D);
            float r = dp(ctx, 22);
            bg.setCornerRadii(new float[]{r, r, r, r, 0, 0, 0, 0});
            bg.setStroke(dp(ctx, 1), STROKE2);
            w.setBackgroundDrawable(bg);
            w.setDimAmount(0.72f);
            w.setGravity(Gravity.BOTTOM);
            w.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        dialog.show();
    }

    private static View snapshotRow(Context ctx, TargetVersionPolicy.SnapshotMeta snap,
                                    long curCode, long auditedCode, long lockedCode,
                                    boolean enabled, Runnable onRestore, Runnable onDelete) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(ctx, 12), dp(ctx, 10), dp(ctx, 12), dp(ctx, 10));

        LinearLayout info = new LinearLayout(ctx);
        info.setOrientation(LinearLayout.VERTICAL);
        info.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

        LinearLayout top = new LinearLayout(ctx);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        TextView ver = txt(ctx, "v" + snap.versionName, 11.5f, FG, true);
        ver.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        ver.setSingleLine(true);
        ver.setEllipsize(TextUtils.TruncateAt.END);
        top.addView(ver);

        if (snap.hasData) {
            TextView tag = pill(ctx, Lang.t("含数据", "Full", "全データ"), 8.5f, GREEN, 0x1634D399, 0x5934D399);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            lp.leftMargin = dp(ctx, 6);
            tag.setLayoutParams(lp);
            top.addView(tag);
        }
        if (snap.versionCode == curCode) {
            TextView tag = pill(ctx, Lang.t("当前", "Now", "現行"), 8.5f, CYAN, 0x162EC4B6, 0x592EC4B6);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            lp.leftMargin = dp(ctx, 5);
            tag.setLayoutParams(lp);
            top.addView(tag);
        } else if (auditedCode > 0L && snap.versionCode == auditedCode) {
            TextView tag = pill(ctx, Lang.t("已审计", "Audited", "監査済"), 8.5f, AMBER, 0x1AE5A93B, 0x66E5A93B);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            lp.leftMargin = dp(ctx, 5);
            tag.setLayoutParams(lp);
            top.addView(tag);
        }
        info.addView(top);

        String metaLine = TargetVersionPolicy.formatSizeMb(snap.totalBytes())
                + " · " + snap.apkCount + " APK"
                + (snap.hasData ? " + " + TargetVersionPolicy.formatSizeMb(snap.dataBytes) + Lang.t(" 数据", " data", " データ") : "")
                + " · " + formatDate(snap.capturedAtMs);
        TextView meta = txt(ctx, metaLine, 9, MUTE, false);
        meta.setPadding(0, dp(ctx, 2), dp(ctx, 6), 0);
        info.addView(meta);
        row.addView(info);

        TextView rb = pill(ctx,
                Lang.t("一键恢复", "Restore", "復元"),
                9.5f, enabled ? BG : MUTE,
                enabled ? GREEN : CARD, enabled ? GREEN : STROKE);
        bindPress(rb);
        rb.setOnClickListener(v -> {
            if (enabled) onRestore.run();
        });
        row.addView(rb);

        TextView del = pill(ctx, Lang.t("删", "Del", "削除"),
                9.5f, enabled ? 0xFFFCA5A5 : MUTE, CARD, enabled ? 0x66E55353 : STROKE);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(-2, -2);
        dlp.leftMargin = dp(ctx, 6);
        del.setLayoutParams(dlp);
        bindPress(del);
        del.setOnClickListener(v -> {
            if (enabled) onDelete.run();
        });
        row.addView(del);

        return row;
    }

    private static void confirmRestore(final Context ctx, final TargetSpec target,
                                       final TargetVersionPolicy.SnapshotMeta snap,
                                       final Handler main, final boolean[] busy,
                                       final String[] busyHint, final Callback callback,
                                       final Runnable rerender) {
        final Dialog dlg = new Dialog(ctx);
        dlg.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout box = new LinearLayout(ctx);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(ctx, 20), dp(ctx, 18), dp(ctx, 20), dp(ctx, 16));

        TextView title = txt(ctx,
                Lang.t("恢复 v", "Restore v", "v") + snap.versionName,
                15, FG, true);
        title.setPadding(0, 0, 0, dp(ctx, 14));
        box.addView(title);

        if (snap.hasData) {
            TextView fullBtn = txt(ctx,
                    Lang.t("恢复（含数据）", "Restore (Full)", "完全復元"),
                    11.5f, BG, true);
            fullBtn.setGravity(Gravity.CENTER);
            fullBtn.setPadding(0, dp(ctx, 10), 0, dp(ctx, 10));
            fullBtn.setBackground(box(ctx, GREEN, GREEN, 11));
            bindPress(fullBtn);
            fullBtn.setOnClickListener(v -> {
                dlg.dismiss();
                executeRestore(ctx, target, snap, true, main, busy, busyHint, callback, rerender);
            });
            box.addView(fullBtn);
        }

        TextView cleanBtn = txt(ctx,
                Lang.t("仅恢复程序（清数据）", "App Only (Clean)", "アプリのみ復元"),
                11, AMBER, true);
        cleanBtn.setGravity(Gravity.CENTER);
        cleanBtn.setPadding(0, dp(ctx, 10), 0, dp(ctx, 10));
        cleanBtn.setBackground(box(ctx, 0x1AE5A93B, 0x66E5A93B, 11));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(-1, -2);
        clp.topMargin = snap.hasData ? dp(ctx, 8) : 0;
        cleanBtn.setLayoutParams(clp);
        bindPress(cleanBtn);
        cleanBtn.setOnClickListener(v -> {
            dlg.dismiss();
            executeRestore(ctx, target, snap, false, main, busy, busyHint, callback, rerender);
        });
        box.addView(cleanBtn);

        TextView cancel = txt(ctx, Lang.t("取消", "Cancel", "キャンセル"), 11, DIM, false);
        cancel.setGravity(Gravity.CENTER);
        cancel.setPadding(0, dp(ctx, 10), 0, dp(ctx, 4));
        LinearLayout.LayoutParams xlp = new LinearLayout.LayoutParams(-1, -2);
        xlp.topMargin = dp(ctx, 6);
        cancel.setLayoutParams(xlp);
        cancel.setOnClickListener(v -> dlg.dismiss());
        box.addView(cancel);

        dlg.setContentView(box);
        Window w = dlg.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(box(ctx, CARD, STROKE2, 18));
            w.setDimAmount(0.72f);
            w.setLayout((int) (ctx.getResources().getDisplayMetrics().widthPixels * 0.90f),
                    ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        dlg.show();
    }

    private static void executeRestore(final Context ctx, final TargetSpec target,
                                       final TargetVersionPolicy.SnapshotMeta snap,
                                       final boolean restoreData,
                                       final Handler main, final boolean[] busy,
                                       final String[] busyHint, final Callback callback,
                                       final Runnable rerender) {
        busy[0] = true;
        busyHint[0] = Lang.t("恢复中…", "Restoring…");
        rerender.run();
        new Thread(() -> {
            final TargetVersionStore.OpResult res =
                    TargetVersionStore.restoreSnapshot(ctx, target, snap, restoreData);
            main.post(() -> {
                busy[0] = false;
                busyHint[0] = "";
                if (res.ok) {
                    Toast.makeText(ctx,
                            Lang.t("已恢复 v", "Restored v") + snap.versionName,
                            Toast.LENGTH_SHORT).show();
                    if (callback != null) callback.onChanged(!restoreData);
                } else {
                    Toast.makeText(ctx,
                            Lang.t("恢复失败: ", "Restore failed: ") + res.detail,
                            Toast.LENGTH_LONG).show();
                }
                rerender.run();
            });
        }, "verguard-restore").start();
    }

    private static String formatDate(long ms) {
        if (ms <= 0L) return "";
        return new SimpleDateFormat("MM-dd HH:mm", Locale.US).format(new Date(ms));
    }

    private static LinearLayout groupCard(Context ctx, int bottomMarginDp) {
        LinearLayout card = new LinearLayout(ctx);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(box(ctx, CARD2, STROKE, 13));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(ctx, bottomMarginDp);
        card.setLayoutParams(lp);
        return card;
    }

    private static View pillSwitch(Context ctx, boolean on) {
        LinearLayout track = new LinearLayout(ctx);
        track.setGravity(on ? (Gravity.END | Gravity.CENTER_VERTICAL)
                : (Gravity.START | Gravity.CENTER_VERTICAL));
        track.setPadding(dp(ctx, 2.5f), dp(ctx, 2.5f), dp(ctx, 2.5f), dp(ctx, 2.5f));
        track.setBackground(box(ctx, on ? 0x3D34D399 : BG, on ? GREEN : STROKE2, 12));
        track.setLayoutParams(new LinearLayout.LayoutParams(dp(ctx, 40), dp(ctx, 23)));

        View thumb = new View(ctx);
        GradientDrawable tb = new GradientDrawable();
        tb.setShape(GradientDrawable.OVAL);
        tb.setColor(on ? GREEN : DIM);
        thumb.setBackground(tb);
        thumb.setLayoutParams(new LinearLayout.LayoutParams(dp(ctx, 17), dp(ctx, 17)));
        track.addView(thumb);
        return track;
    }

    private static View dotView(Context ctx, int color) {
        View d = new View(ctx);
        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.OVAL);
        bg.setColor(color);
        d.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(ctx, 6), dp(ctx, 6));
        lp.rightMargin = dp(ctx, 8);
        d.setLayoutParams(lp);
        return d;
    }

    private static View hairline(Context ctx) {
        View v = new View(ctx);
        v.setBackgroundColor(0xA61E3136);
        v.setLayoutParams(new LinearLayout.LayoutParams(-1, 1));
        return v;
    }

    private static TextView pill(Context ctx, String text, float sp,
                                 int textColor, int fill, int stroke) {
        TextView tv = txt(ctx, text, sp, textColor, true);
        tv.setPadding(dp(ctx, 8), dp(ctx, 3), dp(ctx, 8), dp(ctx, 3));
        tv.setBackground(box(ctx, fill, stroke, 999));
        return tv;
    }

    private static TextView txt(Context ctx, String s, float sp, int color, boolean bold) {
        TextView t = new TextView(ctx);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private static GradientDrawable box(Context ctx, int fill, int stroke, float radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(ctx, radiusDp));
        if (stroke != Color.TRANSPARENT) {
            g.setStroke(dp(ctx, 1), stroke);
        }
        return g;
    }

    private static void bindPress(View v) {
        v.setOnTouchListener((view, ev) -> {
            if (ev.getAction() == MotionEvent.ACTION_DOWN) {
                view.setAlpha(0.75f);
            } else if (ev.getAction() == MotionEvent.ACTION_UP
                    || ev.getAction() == MotionEvent.ACTION_CANCEL) {
                view.setAlpha(1f);
            }
            return false;
        });
    }

    private static int dp(Context ctx, float v) {
        return UiSection.dp(ctx, v);
    }
}
