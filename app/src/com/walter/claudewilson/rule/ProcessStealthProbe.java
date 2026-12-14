package com.walter.claudewilson.rule;

import com.walter.claudewilson.model.Finding;
import com.walter.claudewilson.model.Layer;
import com.walter.claudewilson.model.Probe;
import com.walter.claudewilson.model.ProcessStealthInspector;
import com.walter.claudewilson.model.Reason;
import com.walter.claudewilson.model.Snapshot;
import com.walter.claudewilson.model.Status;
import com.walter.claudewilson.model.Text;

import java.util.ArrayList;
import java.util.List;

/**
 * Inspects target and Play Store ({@code com.android.vending}) process memory maps and mountinfo
 * for unhidden {@code rwxp} trampolines (with Houdini 4KB header exemption), injection library
 * names, and un-umounted root overlays.
 */
public final class ProcessStealthProbe implements Probe {

    public static final String PROP_VENDING_MAPS = "proc.vending.maps";
    public static final String PROP_TARGET_MAPS = "proc.target.maps";
    public static final String PROP_TARGET_MOUNTINFO = "proc.target.mountinfo";

    @Override
    public String id() {
        return "env.process-stealth";
    }

    @Override
    public Layer layer() {
        return Layer.ENV_EVIDENCE;
    }

    @Override
    public String field() {
        return "proc_maps_mountinfo";
    }

    @Override
    public Finding run(Snapshot snapshot) {
        Text vendingMaps = snapshot.prop(PROP_VENDING_MAPS);
        Text targetMaps = snapshot.prop(PROP_TARGET_MAPS);
        Text targetMountInfo = snapshot.prop(PROP_TARGET_MOUNTINFO);

        if (!vendingMaps.isReadable() && !targetMaps.isReadable()
                && !targetMountInfo.isReadable()) {
            return Finding.of(id(), layer(), field(), Status.UNKNOWN, Reason.UNREADABLE,
                    "proc maps/mountinfo not collected");
        }

        List<String> leaks = new ArrayList<String>();
        int totalRwxp = 0;

        if (vendingMaps.isReadable() && !vendingMaps.isEmpty()) {
            int rwxp = ProcessStealthInspector.countSuspiciousRwxp(vendingMaps.value());
            totalRwxp += rwxp;
            if (rwxp > 0) {
                leaks.add("vending.rwxp=" + rwxp);
            }
            List<String> tokens = ProcessStealthInspector.findMapsLeakTokens(vendingMaps.value());
            if (!tokens.isEmpty()) {
                leaks.add("vending.maps=" + String.join(",", tokens));
            }
        }

        if (targetMaps.isReadable() && !targetMaps.isEmpty()) {
            int rwxp = ProcessStealthInspector.countSuspiciousRwxp(targetMaps.value());
            totalRwxp += rwxp;
            if (rwxp > 0) {
                leaks.add("target.rwxp=" + rwxp);
            }
            List<String> tokens = ProcessStealthInspector.findMapsLeakTokens(targetMaps.value());
            if (!tokens.isEmpty()) {
                leaks.add("target.maps=" + String.join(",", tokens));
            }
        }

        if (targetMountInfo.isReadable() && !targetMountInfo.isEmpty()) {
            List<String> mountLeaks =
                    ProcessStealthInspector.findMountInfoLeaks(targetMountInfo.value());
            if (!mountLeaks.isEmpty()) {
                leaks.add("target.mountinfo=" + String.join(",", mountLeaks));
            }
        }

        if (!leaks.isEmpty()) {
            return Finding.of(id(), layer(), field(), Status.FAIL, Reason.PRESENT,
                    String.join("; ", leaks))
                    .with("rwxp", String.valueOf(totalRwxp));
        }

        return Finding.of(id(), layer(), field(), Status.PASS, Reason.OK,
                "0 suspicious rwxp or mount leaks")
                .with("rwxp", "0");
    }
}
