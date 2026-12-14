package com.walter.claudewilson.rule;

import com.walter.claudewilson.model.AttestationFacts;
import com.walter.claudewilson.model.Finding;
import com.walter.claudewilson.model.Layer;
import com.walter.claudewilson.model.Probe;
import com.walter.claudewilson.model.Reason;
import com.walter.claudewilson.model.Snapshot;
import com.walter.claudewilson.model.Status;
import com.walter.claudewilson.model.Text;

/**
 * Hardware key attestation.
 *
 * <p>Generating the key is itself the test: if it cannot be generated, the target's trusted-device
 * flow cannot register either, so that is reported as a warning rather than as unknown. When a
 * root-of-trust block is missing the TEE did not assert a locked state, which is weaker evidence
 * than a negative one, so it stays a warning. A parsed state that is unlocked or unverified is a
 * failure.
 */
public final class AttestationProbe implements Probe {

    @Override
    public String id() {
        return "platform.attestation";
    }

    @Override
    public Layer layer() {
        return Layer.PLATFORM;
    }

    @Override
    public String field() {
        return "attestation_blob";
    }

    @Override
    public Finding run(Snapshot snapshot) {
        AttestationFacts facts = snapshot.platform().attestation();
        if (!facts.collected()) {
            return Finding.of(id(), layer(), field(), Status.UNKNOWN, Reason.UNREADABLE,
                    "attestation not attempted");
        }
        if (!facts.available()) {
            return Finding.of(id(), layer(), field(), Status.WARN, Reason.NOT_AVAILABLE,
                    "key generation failed: " + facts.error())
                    .with("error", facts.error());
        }
        String observed = "level=" + facts.securityLevel()
                + " boot=" + bootName(facts.verifiedBoot())
                + " locked=" + (facts.rootOfTrust() ? String.valueOf(facts.deviceLocked())
                        : "not provided")
                + " os=" + facts.osVersion() + " patch=" + facts.osPatchLevel()
                + " tee_tags=" + facts.teeTags()
                + (facts.chainLength() > 0 ? " chain=" + facts.chainLength() : "")
                + (facts.chainExpired() ? " chain_expired=true" : "")
                + (facts.chainNotYetValid() ? " chain_not_yet_valid=true" : "")
                + (facts.aospSoftwareRoot() ? " aosp_sw_root=true" : "")
                + (facts.deviceProps().isEmpty() ? "" : " declared=" + facts.deviceProps());
        if (facts.chainExpired() || facts.chainNotYetValid()) {
            return Finding.of(id(), layer(), field(), Status.FAIL, Reason.INCONSISTENT, observed)
                    .with("challenge", facts.challenge())
                    .with("hint", facts.chainExpired()
                            ? "attestation certificate chain expired"
                            : "attestation certificate chain not yet valid");
        }
        if (!facts.rootOfTrust()) {
            return Finding.of(id(), layer(), field(), Status.WARN, Reason.INCOMPLETE, observed)
                    .with("challenge", facts.challenge());
        }
        if (facts.verifiedBoot() == 0 && facts.deviceLocked()) {
            if (facts.softwareLevel() || facts.aospSoftwareRoot()) {
                String hint = facts.aospSoftwareRoot()
                        ? "attestation chain rooted in AOSP software key"
                        : "attestation is software level";
                return Finding.of(id(), layer(), field(), Status.WARN, Reason.SUSPICIOUS, observed)
                        .with("challenge", facts.challenge())
                        .with("hint", hint);
            }
            long propYm = parseBuildPatchYm(snapshot.prop("ro.build.version.security_patch"));
            long attestYm = normalizeAttestPatchYm(facts.osPatchLevel());
            if (propYm > 0L && attestYm > 0L && propYm != attestYm) {
                return Finding.of(id(), layer(), field(), Status.WARN, Reason.INCONSISTENT,
                        observed + " build_patch_ym=" + propYm)
                        .with("challenge", facts.challenge())
                        .with("hint", "attestation osPatchLevel disagrees with security_patch");
            }
            return Finding.of(id(), layer(), field(), Status.PASS, Reason.OK, observed)
                    .with("challenge", facts.challenge())
                    .with("hint", "");
        }
        return Finding.of(id(), layer(), field(), Status.FAIL, Reason.INCONSISTENT, observed)
                .with("challenge", facts.challenge());
    }

    private static long parseBuildPatchYm(Text patchProp) {
        if (patchProp == null || !patchProp.isReadable() || patchProp.isEmpty()) {
            return -1L;
        }
        String raw = patchProp.value().trim();
        if (raw.matches("\\d{4}-\\d{2}-\\d{2}") || raw.matches("\\d{4}-\\d{2}")) {
            try {
                return Long.parseLong(raw.substring(0, 4) + raw.substring(5, 7));
            } catch (NumberFormatException ignored) {
                return -1L;
            }
        }
        if (raw.matches("\\d{6,8}")) {
            try {
                return Long.parseLong(raw.substring(0, 6));
            } catch (NumberFormatException ignored) {
                return -1L;
            }
        }
        return -1L;
    }

    private static long normalizeAttestPatchYm(long osPatchLevel) {
        if (osPatchLevel <= 0L) {
            return -1L;
        }
        if (osPatchLevel >= 10000000L) {
            return osPatchLevel / 100L;
        }
        if (osPatchLevel >= 100000L && osPatchLevel <= 999999L) {
            return osPatchLevel;
        }
        return -1L;
    }

    private static String bootName(int verifiedBoot) {
        switch (verifiedBoot) {
            case 0:
                return "verified";
            case 1:
                return "selfsigned";
            case 2:
                return "unverified";
            case 3:
                return "failed";
            default:
                return "unknown";
        }
    }
}
