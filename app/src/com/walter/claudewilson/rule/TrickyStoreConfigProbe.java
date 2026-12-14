package com.walter.claudewilson.rule;

import com.walter.claudewilson.model.Finding;
import com.walter.claudewilson.model.KeyboxInspector;
import com.walter.claudewilson.model.Layer;
import com.walter.claudewilson.model.Probe;
import com.walter.claudewilson.model.Reason;
import com.walter.claudewilson.model.Snapshot;
import com.walter.claudewilson.model.Status;
import com.walter.claudewilson.model.Text;

import java.util.ArrayList;
import java.util.List;

/**
 * Audits TrickyStore ({@code keybox.xml}, {@code target.txt}, {@code security_patch.txt}) and
 * PlayIntegrityFix ({@code pif.prop}) configuration integrity when collected.
 */
public final class TrickyStoreConfigProbe implements Probe {

    public static final String PROP_KEYBOX_XML = "tricky.keybox_xml";
    public static final String PROP_KEYBOX_HAS_BOM = "tricky.keybox_has_bom";
    public static final String PROP_TARGET_TXT = "tricky.target_txt";
    public static final String PROP_SECURITY_PATCH_TXT = "tricky.security_patch_txt";
    public static final String PROP_PIF_TXT = "pif.prop_txt";

    @Override
    public String id() {
        return "platform.trickystore-config";
    }

    @Override
    public Layer layer() {
        return Layer.PLATFORM;
    }

    @Override
    public String field() {
        return "tricky_store_config";
    }

    @Override
    public Finding run(Snapshot snapshot) {
        Text keyboxXml = snapshot.prop(PROP_KEYBOX_XML);
        Text keyboxBom = snapshot.prop(PROP_KEYBOX_HAS_BOM);
        Text targetTxt = snapshot.prop(PROP_TARGET_TXT);
        Text patchTxt = snapshot.prop(PROP_SECURITY_PATCH_TXT);
        Text pifTxt = snapshot.prop(PROP_PIF_TXT);

        if (!keyboxXml.isReadable() && !keyboxBom.isReadable() && !targetTxt.isReadable()
                && !patchTxt.isReadable() && !pifTxt.isReadable()) {
            return Finding.of(id(), layer(), field(), Status.UNKNOWN, Reason.UNREADABLE,
                    "tricky_store/pif not collected");
        }

        boolean extBom = keyboxBom.isReadable()
                && ("1".equals(keyboxBom.value()) || "true".equalsIgnoreCase(keyboxBom.value()));
        boolean anyPresent = extBom
                || (keyboxXml.isReadable() && !keyboxXml.isEmpty())
                || (targetTxt.isReadable() && !targetTxt.isEmpty())
                || (patchTxt.isReadable() && !patchTxt.isEmpty())
                || (pifTxt.isReadable() && !pifTxt.isEmpty());

        if (!anyPresent) {
            return Finding.of(id(), layer(), field(), Status.INFO, Reason.ABSENT,
                    "tricky_store/pif absent");
        }

        long nowMs = snapshot.capturedAt() > 0L
                ? snapshot.capturedAt() : System.currentTimeMillis();
        Text buildPatch = snapshot.prop("ro.build.version.security_patch");
        String expectedPatch = buildPatch.isReadable() ? buildPatch.value() : "";

        List<String> unparseable = new ArrayList<String>();
        List<String> failures = new ArrayList<String>();
        List<String> suspiciousWarns = new ArrayList<String>();
        List<String> driftWarns = new ArrayList<String>();

        if (extBom || (keyboxXml.isReadable() && !keyboxXml.isEmpty())) {
            KeyboxInspector.KeyboxReport report = KeyboxInspector.inspectXml(
                    keyboxXml.isReadable() ? keyboxXml.value() : "", extBom, nowMs);
            if (report.hasBom) {
                unparseable.add("utf8-bom in keybox.xml");
            }
            if (report.hasDoctype) {
                unparseable.add("xml-doctype-forbidden in keybox.xml");
            }
            if (keyboxXml.isReadable() && !keyboxXml.isEmpty()) {
                if (!report.parseError.isEmpty() && !report.hasDoctype) {
                    unparseable.add("keybox.xml: " + report.parseError);
                }
                if (report.anyExpired) {
                    failures.add("keybox certificate expired");
                }
                if (report.anyNotYetValid) {
                    failures.add("keybox certificate not-yet-valid");
                }
                if (report.aospSoftwareChain) {
                    suspiciousWarns.add("aosp-software-attestation-chain");
                }
            }
        }

        if (targetTxt.isReadable() && !targetTxt.isEmpty()) {
            failures.addAll(KeyboxInspector.validateTargets(targetTxt.value()));
        } else if (targetTxt.isReadable() && keyboxXml.isReadable() && !keyboxXml.isEmpty()) {
            failures.add("target.txt empty while keybox.xml present");
        }

        if (patchTxt.isReadable() && !patchTxt.isEmpty()) {
            driftWarns.addAll(KeyboxInspector.validateSecurityPatch(patchTxt.value(), expectedPatch));
        }

        if (pifTxt.isReadable() && !pifTxt.isEmpty()) {
            List<String> badPif = KeyboxInspector.findDangerousPifFlags(pifTxt.value());
            failures.addAll(badPif);
            List<String> allPif = KeyboxInspector.validatePifProp(pifTxt.value(), "", expectedPatch);
            for (String item : allPif) {
                if (!badPif.contains(item)) {
                    driftWarns.add(item);
                }
            }
        }

        if (!unparseable.isEmpty()) {
            List<String> allBad = new ArrayList<String>(unparseable);
            allBad.addAll(failures);
            return Finding.of(id(), layer(), field(), Status.FAIL, Reason.UNPARSEABLE,
                    String.join("; ", allBad));
        }
        if (!failures.isEmpty()) {
            return Finding.of(id(), layer(), field(), Status.FAIL, Reason.INCONSISTENT,
                    String.join("; ", failures));
        }
        if (!suspiciousWarns.isEmpty()) {
            List<String> allWarns = new ArrayList<String>(suspiciousWarns);
            allWarns.addAll(driftWarns);
            return Finding.of(id(), layer(), field(), Status.WARN, Reason.SUSPICIOUS,
                    String.join("; ", allWarns));
        }
        if (!driftWarns.isEmpty()) {
            return Finding.of(id(), layer(), field(), Status.WARN, Reason.INCONSISTENT,
                    String.join("; ", driftWarns));
        }
        return Finding.of(id(), layer(), field(), Status.PASS, Reason.OK,
                "tricky_store/pif configuration clean");
    }
}
