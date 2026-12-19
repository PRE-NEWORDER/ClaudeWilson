package com.walter.claudewilson;

import com.walter.claudewilson.model.TargetSpec;

/** Shell-side egress, routing, and safe remediation operations. The app itself never opens a socket. */
final class NetworkActions {
    private NetworkActions() {}

    static String probe(String selfPackage, TargetSpec target) {
        return probe(selfPackage, target, Dashboard.activeUserId());
    }

    static String probe(String selfPackage, TargetSpec target, String userId) {
        boolean root = RootShell.rootReady();
        int u = 0;
        if (userId != null && com.walter.claudewilson.model.ShellQuote.numeric(userId)) {
            try {
                u = Integer.parseInt(userId);
            } catch (NumberFormatException ignored) {
                u = 0;
            }
        }
        String targetPkg = target == null ? "" : target.packageName();
        String uidLookup = targetPkg.isEmpty()
                ? "TUID=''; "
                : "TUID=$(pm list packages -U " + targetPkg
                        + " 2>/dev/null | sed -n 's/.*uid://p' | head -1); "
                        + (u > 0 ? "[ -n \"$TUID\" ] && TUID=$(( " + (u * 100000) + " + TUID )); " : "");
        String tproxyAudit = root
                ? "DR=$(iptables -t nat -S 2>/dev/null | grep -cE -- '--dport 53( |$)'); "
                        + "TP1=$(iptables -t nat -S 2>/dev/null | grep -cE -- '-j (REDIRECT|TPROXY)( |$)'); "
                        + "TP2=$(iptables -t mangle -S 2>/dev/null | grep -cE -- '-j TPROXY( |$)'); "
                        + "TPTCP=$((TP1+TP2)); "
                        + "UBYP=0; "
                        + "if [ -n \"$TUID\" ]; then "
                        + "U1=$(iptables -t nat -S 2>/dev/null | grep -cE -- \"--uid-owner $TUID( |$).* -j RETURN\"); "
                        + "U2=$(iptables -t mangle -S 2>/dev/null | grep -cE -- \"--uid-owner $TUID( |$).* -j RETURN\"); "
                        + "UBYP=$((U1+U2)); "
                        + "fi; "
                : "DR=0; TPTCP=0; UBYP=0; ";
        String uMin = String.valueOf(u * 100000);
        String uMax = String.valueOf(u * 100000 + 99999);
        String targetArg = (target != null && target.id().matches("[a-z0-9-]{1,24}"))
                ? " " + target.id() : "";
        String script =
                "APK=$(pm path " + selfPackage + " | cut -d: -f2); "
                + "CONN=$(dumpsys connectivity 2>/dev/null"
                + " | grep -E 'NetworkAgentInfo|HttpProxy:|VPN:|bypassable='); "
                // Pick ONLY the VPN NetworkAgentInfo owned by / scoping the active Android user
                // so a secondary profile's VPN (e.g. Secure Folder u150 tun1 HttpProxy) can never
                // hijack u0's egress probe or VPN metadata.
                + "VLINE=$(printf '%s\\n' \"$CONN\" | awk -v umin=" + uMin + " -v umax=" + uMax + " '"
                + "/NetworkAgentInfo/ && /Transports: [A-Z0-9_|]*VPN/ && !/NOT_VPN/ {"
                + "  if (match($0, /OwnerUid: [0-9]+/)) {"
                + "    ou = substr($0, RSTART+10, RLENGTH-10) + 0;"
                + "    if (ou >= umin && ou <= umax) { print; exit }"
                + "  } else if (match($0, \"(\\\\{|\\\\[|,| )\" umin \"-\")) {"
                + "    print; exit"
                + "  }"
                + "}'); "
                + "if [ -n \"$VLINE\" ]; then "
                + "  PX=$(printf '%s\\n' \"$VLINE\" | grep -o 'HttpProxy: \\[[^]]*\\] [0-9]*' | head -1); "
                + "else "
                + "  PX=$(printf '%s\\n' \"$CONN\" | grep 'NOT_VPN' | grep -o 'HttpProxy: \\[[^]]*\\] [0-9]*' | head -1); "
                + "fi; "
                + "PH=$(echo \"$PX\" | sed -n 's/.*\\[\\([^]]*\\)\\].*/\\1/p'); "
                + "PP=$(echo \"$PX\" | sed -n 's/.*\\] \\([0-9]*\\).*/\\1/p'); "
                + "PROXY=; [ -n \"$PH\" ] && [ -n \"$PP\" ] &&"
                + " PROXY=\"-Dhttps.proxyHost=$PH -Dhttps.proxyPort=$PP"
                + " -Dhttp.proxyHost=$PH -Dhttp.proxyPort=$PP\"; "
                + "app_process $PROXY -Djava.class.path=$APK /system/bin "
                + "com.walter.claudewilson.Bridge net" + targetArg + "; "
                + "D=$(printf '%s\\n' \"$VLINE\" | grep -o 'VPN:[A-Za-z0-9_.]*' | head -1 | cut -d: -f2); "
                + "B=$(printf '%s\\n' \"$VLINE\" | grep -o 'bypassable=[a-z]*' | head -1 | cut -d= -f2); "
                + "VR=$(printf '%s\\n' \"$VLINE\" | sed -n 's/.*UidRanges: \\(\\[[^]]*\\]\\).*/\\1/p'"
                + " | tr -d ' {}[]<>'); "
                + "if [ -z \"$VR\" ]; then "
                + "VR=$(printf '%s\\n' \"$VLINE\" | sed -n 's/.*Uids: <*\\({[^}]*}\\).*/\\1/p'"
                + " | tr -d ' {}[]<>'); "
                + "fi; "
                + uidLookup
                + tproxyAudit
                + "KTUN=''; "
                + "for d in /sys/class/net/*; do n=\"${d##*/}\"; "
                + "case \"$n\" in tun*|utun*|wg*|tailscale*|ppp*|warp*) "
                + "ip link show dev \"$n\" 2>/dev/null | grep -q 'UP' && KTUN=\"$n\" && break ;; esac; done; "
                + "echo LOCK app=$(settings get secure always_on_vpn_app)"
                + " down=$(settings get secure always_on_vpn_lockdown)"
                + " vpn=$D bypass=$B"
                + " pdns=$(settings get global private_dns_mode)"
                + " pdnsspec=$(settings get global private_dns_specifier)"
                + " gproxy=$(settings get global http_proxy)"
                + " dns53=$DR tptcp=$TPTCP; "
                + "echo \"ROUTE uid=$TUID uidbypass=$UBYP ktun=$KTUN uidranges=$VR\"";
        if (root) {
            return RootShell.runRoot(script, 4096, 30000L);
        }
        return RootShell.run(script, 4096, 30000L);
    }

    /** Clears leftover Settings.Global.http_proxy entries and ConnectivityService sticky proxy. */
    static String fixCommand(String pkg) {
        return "P=" + pkg + "; "
                + "settings put global http_proxy :0 >/dev/null 2>&1; "
                + "sleep 0.4; "
                + "settings delete global http_proxy >/dev/null 2>&1; "
                + "settings delete global global_http_proxy_host >/dev/null 2>&1; "
                + "settings delete global global_http_proxy_port >/dev/null 2>&1; "
                + "settings delete global global_http_proxy_exclusion_list >/dev/null 2>&1; "
                + "settings delete global global_http_proxy_pac >/dev/null 2>&1; "
                + "settings delete global socks_proxy >/dev/null 2>&1; "
                + "echo \"FIX proxy=$(settings get global http_proxy)\""
                + " \"ao=$(settings get secure always_on_vpn_app)\""
                + " \"vpnnets=$(dumpsys connectivity | grep -c 'VPN:')\"";
    }

    /** Disables custom Private DNS (DoT) that bypasses VPN / TProxy DNS interception. */
    static String disablePrivateDnsCommand() {
        return "settings put global private_dns_mode off >/dev/null 2>&1; "
                + "echo \"PDNS mode=$(settings get global private_dns_mode)\"";
    }
}
