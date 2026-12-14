package com.walter.claudewilson.rule;

import com.walter.claudewilson.model.Finding;
import com.walter.claudewilson.model.Layer;
import com.walter.claudewilson.model.Probe;
import com.walter.claudewilson.model.Reason;
import com.walter.claudewilson.model.Snapshot;
import com.walter.claudewilson.model.Status;
import com.walter.claudewilson.model.Text;

import java.util.ArrayList;
import java.util.List;

/**
 * Whether the debug properties are readable at all.
 *
 * <p>The question is readability, not the value: on a locked build an untrusted app reads these
 * properties as empty, so a plain value means the property access control was loosened
 * (permissive SELinux, modified sepolicy). Empty is the expected answer.
 *
 * <p>A property that was never collected is different from a property observed to be empty, and
 * only the second one is a result; when nothing was collected the finding is unknown.
 */
public final class RestrictedPropsProbe implements Probe {

    private static final String[] KEYS = {"ro.debuggable", "ro.secure"};
    private static final String KEY_ADB_ROOT = "service.adb.root";
    private static final String KEY_CONFIG_GZ = "sys.kernel.config_gz_readable";
    private static final String KEY_KSU_UMOUNT = "ksu.feature.kernel_umount";
    private static final String KEY_DMESG_RESTRICT = "sys.kernel.dmesg_restrict";
    private static final String KEY_KPTR_RESTRICT = "sys.kernel.kptr_restrict";
    private static final String KEY_KSU_SELINUX_HIDE = "ksu.feature.selinux_hide";

    @Override
    public String id() {
        return "env.restricted-props";
    }

    @Override
    public Layer layer() {
        return Layer.ENV_EVIDENCE;
    }

    @Override
    public String field() {
        return "evidence_properties";
    }

    @Override
    public Finding run(Snapshot snapshot) {
        boolean collected = false;
        List<String> visible = new ArrayList<String>();
        List<String> badPresent = new ArrayList<String>();
        List<String> badInconsistent = new ArrayList<String>();
        List<String> extraWarns = new ArrayList<String>();
        for (String key : KEYS) {
            Text value = snapshot.prop(key);
            if (!value.isReadable()) {
                continue;
            }
            collected = true;
            if (value.isEmpty()) {
                continue;
            }
            visible.add(key + "=" + value.value());
            if (("ro.debuggable".equals(key) && "1".equals(value.value()))
                    || ("ro.secure".equals(key) && "0".equals(value.value()))) {
                badPresent.add(key + "=" + value.value());
            }
        }
        Text adbRoot = snapshot.prop(KEY_ADB_ROOT);
        if (adbRoot.isReadable()) {
            collected = true;
            if ("1".equals(adbRoot.value())) {
                badPresent.add(KEY_ADB_ROOT + "=1");
            }
        }
        Text configGz = snapshot.prop(KEY_CONFIG_GZ);
        if (configGz.isReadable()) {
            collected = true;
            if ("1".equals(configGz.value())) {
                badPresent.add(KEY_CONFIG_GZ + "=1");
            }
        }
        Text ksuUmount = snapshot.prop(KEY_KSU_UMOUNT);
        if (ksuUmount.isReadable()) {
            collected = true;
            if (!ksuUmount.isEmpty() && !"ENABLED".equalsIgnoreCase(ksuUmount.value())) {
                badInconsistent.add(KEY_KSU_UMOUNT + "=" + ksuUmount.value());
            }
        }
        Text dmesgRestrict = snapshot.prop(KEY_DMESG_RESTRICT);
        if (dmesgRestrict.isReadable()) {
            collected = true;
            if ("0".equals(dmesgRestrict.value())) {
                extraWarns.add(KEY_DMESG_RESTRICT + "=0");
            }
        }
        Text kptrRestrict = snapshot.prop(KEY_KPTR_RESTRICT);
        if (kptrRestrict.isReadable()) {
            collected = true;
            if ("0".equals(kptrRestrict.value())) {
                extraWarns.add(KEY_KPTR_RESTRICT + "=0");
            }
        }
        Text ksuSelinuxHide = snapshot.prop(KEY_KSU_SELINUX_HIDE);
        if (ksuSelinuxHide.isReadable()) {
            collected = true;
            if (!ksuSelinuxHide.isEmpty()
                    && !"ENABLED".equalsIgnoreCase(ksuSelinuxHide.value())) {
                extraWarns.add(KEY_KSU_SELINUX_HIDE + "=" + ksuSelinuxHide.value());
            }
        }
        if (!collected) {
            return Finding.of(id(), layer(), field(), Status.UNKNOWN, Reason.UNREADABLE,
                    "ro.debuggable, ro.secure not collected");
        }
        if (!badPresent.isEmpty()) {
            List<String> allBad = new ArrayList<String>(badPresent);
            allBad.addAll(badInconsistent);
            return Finding.of(id(), layer(), field(), Status.FAIL, Reason.PRESENT,
                    String.join(", ", allBad));
        }
        if (!badInconsistent.isEmpty()) {
            return Finding.of(id(), layer(), field(), Status.FAIL, Reason.INCONSISTENT,
                    String.join(", ", badInconsistent));
        }
        if (visible.isEmpty() && extraWarns.isEmpty()) {
            return Finding.of(id(), layer(), field(), Status.PASS, Reason.ABSENT,
                    "0/" + KEYS.length + " readable (expected on a locked build)");
        }
        List<String> allWarns = new ArrayList<String>(visible);
        allWarns.addAll(extraWarns);
        return Finding.of(id(), layer(), field(), Status.WARN, Reason.SUSPICIOUS,
                String.join(", ", allWarns))
                .with("hint", !visible.isEmpty()
                        ? "values look normal, but a locked build should not expose them"
                        : "kernel log/symbol restriction or KSU hide feature weakened");
    }
}
