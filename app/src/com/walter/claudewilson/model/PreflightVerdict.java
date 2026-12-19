package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure pre-flight launch readiness evaluator (GO / CAUTION / BLOCKED).
 *
 * <p>Aggregates live persona, network, store, process, and residue facts into a single
 * prioritized verdict and one-tap primary remediation action. Zero Android imports, zero CJK.
 */
public final class PreflightVerdict {

    public enum Level {
        READY,
        CAUTION,
        BLOCKED
    }

    public enum Severity {
        BLOCKER,
        WARNING
    }

    public enum Code {
        NO_PERSONA_BLOCKED,
        NATIVE_RESTRICTED_SIM,
        NATIVE_RESTRICTED_ENV,
        TARGET_RUNNING,
        EGRESS_RESTRICTED,
        PERSONA_DRIFT,
        EGRESS_MISMATCH,
        NETWORK_LEAK,
        DATACENTER_IP,
        STORE_MISMATCH,
        DOMESTIC_HOST_DEVICE,
        EGRESS_UNPROBED
    }

    public enum PrimaryAction {
        NONE,
        STOP_TARGET,
        ALIGN_PERSONA,
        PICK_REGION,
        ALIGN_EGRESS,
        PROBE_NETWORK,
        SPOOF_DEVICE
    }

    public static final class Issue {
        public final Severity severity;
        public final Code code;
        public final String detail;

        public Issue(Severity severity, Code code, String detail) {
            this.severity = severity;
            this.code = code;
            this.detail = detail == null ? "" : detail;
        }
    }

    public static final class Input {
        public final boolean hasPersona;
        public final String regionIso;
        public final int personaMismatches;
        public final boolean restrictedNativeSim;
        public final boolean targetRunning;
        public final boolean egressProbed;
        public final String egressIso;
        public final boolean egressRestricted;
        public final boolean egressDatacenter;
        public final boolean networkLeak;
        public final String playCountry;
        public final boolean bodyguardBlocksNoPersona;
        public final String nativeSimIso;
        public final String nativeRestrictedEnv;
        public final boolean domesticHostUnspoofed;
        public final String hostModel;

        public Input(boolean hasPersona, String regionIso, int personaMismatches,
                     boolean restrictedNativeSim, boolean targetRunning,
                     boolean egressProbed, String egressIso,
                     boolean egressRestricted, boolean egressDatacenter,
                     boolean networkLeak, String playCountry) {
            this(hasPersona, regionIso, personaMismatches, restrictedNativeSim, targetRunning,
                    egressProbed, egressIso, egressRestricted, egressDatacenter, networkLeak,
                    playCountry, false, "", "", false, "");
        }

        public Input(boolean hasPersona, String regionIso, int personaMismatches,
                     boolean restrictedNativeSim, boolean targetRunning,
                     boolean egressProbed, String egressIso,
                     boolean egressRestricted, boolean egressDatacenter,
                     boolean networkLeak, String playCountry,
                     boolean bodyguardBlocksNoPersona,
                     String nativeSimIso, String nativeRestrictedEnv) {
            this(hasPersona, regionIso, personaMismatches, restrictedNativeSim, targetRunning,
                    egressProbed, egressIso, egressRestricted, egressDatacenter, networkLeak,
                    playCountry, bodyguardBlocksNoPersona, nativeSimIso, nativeRestrictedEnv,
                    false, "");
        }

        public Input(boolean hasPersona, String regionIso, int personaMismatches,
                     boolean restrictedNativeSim, boolean targetRunning,
                     boolean egressProbed, String egressIso,
                     boolean egressRestricted, boolean egressDatacenter,
                     boolean networkLeak, String playCountry,
                     boolean bodyguardBlocksNoPersona,
                     String nativeSimIso, String nativeRestrictedEnv,
                     boolean domesticHostUnspoofed, String hostModel) {
            this.hasPersona = hasPersona;
            this.regionIso = regionIso == null ? "" : regionIso.trim().toUpperCase(Locale.ROOT);
            this.personaMismatches = Math.max(0, personaMismatches);
            this.restrictedNativeSim = restrictedNativeSim;
            this.targetRunning = targetRunning;
            this.egressProbed = egressProbed;
            this.egressIso = egressIso == null ? "" : egressIso.trim().toUpperCase(Locale.ROOT);
            this.egressRestricted = egressRestricted;
            this.egressDatacenter = egressDatacenter;
            this.networkLeak = networkLeak;
            this.playCountry = playCountry == null ? "" : playCountry.trim().toUpperCase(Locale.ROOT);
            this.bodyguardBlocksNoPersona = bodyguardBlocksNoPersona;
            this.nativeSimIso = nativeSimIso == null ? "" : nativeSimIso.trim().toUpperCase(Locale.ROOT);
            this.nativeRestrictedEnv = nativeRestrictedEnv == null ? "" : nativeRestrictedEnv.trim();
            this.domesticHostUnspoofed = domesticHostUnspoofed;
            this.hostModel = hostModel == null ? "" : hostModel.trim();
        }
    }

    public final Level level;
    public final List<Issue> issues;
    public final int blockerCount;
    public final int warningCount;
    public final PrimaryAction primaryAction;
    public final boolean targetRunning;

    private PreflightVerdict(Level level, List<Issue> issues, int blockerCount, int warningCount,
                             PrimaryAction primaryAction, boolean targetRunning) {
        this.level = level;
        this.issues = Collections.unmodifiableList(issues);
        this.blockerCount = blockerCount;
        this.warningCount = warningCount;
        this.primaryAction = primaryAction;
        this.targetRunning = targetRunning;
    }

    public static PreflightVerdict evaluate(Input in) {
        List<Issue> blockers = new ArrayList<Issue>();
        List<Issue> warnings = new ArrayList<Issue>();

        boolean noPersonaBlocked = !in.hasPersona && in.bodyguardBlocksNoPersona;
        boolean nativeRestricted = !in.hasPersona && in.restrictedNativeSim;
        boolean nativeEnvRestricted = !in.hasPersona && !in.nativeRestrictedEnv.isEmpty();
        boolean egressRestricted = in.egressProbed && in.egressRestricted;
        boolean personaDrift = in.hasPersona && in.personaMismatches > 0;
        boolean activeLeak = in.egressProbed && in.networkLeak;

        // A running target is normal once its persona is cleanly applied; only block and
        // require force-stop when it is actively running in a hazardous or drifted state.
        if (in.targetRunning && (noPersonaBlocked || nativeRestricted
                || nativeEnvRestricted || egressRestricted || personaDrift || activeLeak)) {
            blockers.add(new Issue(Severity.BLOCKER, Code.TARGET_RUNNING, ""));
        }
        if (noPersonaBlocked) {
            blockers.add(new Issue(Severity.BLOCKER, Code.NO_PERSONA_BLOCKED, ""));
        }
        if (nativeRestricted) {
            blockers.add(new Issue(Severity.BLOCKER, Code.NATIVE_RESTRICTED_SIM, ""));
        }
        if (nativeEnvRestricted) {
            blockers.add(new Issue(Severity.BLOCKER, Code.NATIVE_RESTRICTED_ENV, in.nativeRestrictedEnv));
        }
        if (egressRestricted) {
            blockers.add(new Issue(Severity.BLOCKER, Code.EGRESS_RESTRICTED, in.egressIso));
        }
        if (personaDrift) {
            blockers.add(new Issue(Severity.BLOCKER, Code.PERSONA_DRIFT,
                    String.valueOf(in.personaMismatches)));
        }

        if (in.egressProbed) {
            String compareIso = in.hasPersona ? in.regionIso : in.nativeSimIso;
            if (!in.egressIso.isEmpty() && !compareIso.isEmpty()
                    && !in.egressIso.equalsIgnoreCase(compareIso) && !in.egressRestricted) {
                warnings.add(new Issue(Severity.WARNING, Code.EGRESS_MISMATCH,
                        in.egressIso + "->" + compareIso));
            }
            if (in.networkLeak) {
                warnings.add(new Issue(Severity.WARNING, Code.NETWORK_LEAK, ""));
            }
            if (in.egressDatacenter) {
                warnings.add(new Issue(Severity.WARNING, Code.DATACENTER_IP, in.egressIso));
            }
        } else {
            warnings.add(new Issue(Severity.WARNING, Code.EGRESS_UNPROBED, ""));
        }

        if (in.hasPersona && in.playCountry.matches("[A-Z]{2}")
                && !in.regionIso.isEmpty() && !in.playCountry.equalsIgnoreCase(in.regionIso)) {
            warnings.add(new Issue(Severity.WARNING, Code.STORE_MISMATCH,
                    in.playCountry + "->" + in.regionIso));
        }

        if (in.hasPersona && in.domesticHostUnspoofed) {
            warnings.add(new Issue(Severity.WARNING, Code.DOMESTIC_HOST_DEVICE, in.hostModel));
        }

        List<Issue> all = new ArrayList<Issue>(blockers.size() + warnings.size());
        all.addAll(blockers);
        all.addAll(warnings);

        Level level = !blockers.isEmpty() ? Level.BLOCKED
                : !warnings.isEmpty() ? Level.CAUTION
                : Level.READY;

        PrimaryAction action = pickAction(in, blockers, warnings);
        return new PreflightVerdict(level, all, blockers.size(), warnings.size(), action, in.targetRunning);
    }

    private static PrimaryAction pickAction(Input in, List<Issue> blockers, List<Issue> warnings) {
        for (Issue i : blockers) {
            if (i.code == Code.TARGET_RUNNING) return PrimaryAction.STOP_TARGET;
        }
        for (Issue i : blockers) {
            if (i.code == Code.PERSONA_DRIFT) return PrimaryAction.ALIGN_PERSONA;
        }
        for (Issue i : blockers) {
            if (i.code == Code.NO_PERSONA_BLOCKED
                    || i.code == Code.NATIVE_RESTRICTED_SIM
                    || i.code == Code.NATIVE_RESTRICTED_ENV) {
                return PrimaryAction.PICK_REGION;
            }
        }
        for (Issue i : blockers) {
            if (i.code == Code.EGRESS_RESTRICTED) return PrimaryAction.PROBE_NETWORK;
        }
        for (Issue i : warnings) {
            if (i.code == Code.EGRESS_MISMATCH) return PrimaryAction.ALIGN_EGRESS;
        }
        for (Issue i : warnings) {
            if (i.code == Code.EGRESS_UNPROBED) return PrimaryAction.PROBE_NETWORK;
        }
        for (Issue i : warnings) {
            if (i.code == Code.DOMESTIC_HOST_DEVICE) return PrimaryAction.SPOOF_DEVICE;
        }
        return PrimaryAction.NONE;
    }
}
