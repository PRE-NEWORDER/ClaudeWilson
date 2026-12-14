package com.walter.claudewilson.rule;

import com.walter.claudewilson.model.Finding;
import com.walter.claudewilson.model.Layer;
import com.walter.claudewilson.model.NetworkFacts;
import com.walter.claudewilson.model.Probe;
import com.walter.claudewilson.model.Reason;
import com.walter.claudewilson.model.Snapshot;
import com.walter.claudewilson.model.Status;
import com.walter.claudewilson.model.Text;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The interface table as the target's telemetry would see it, with leak detection for emulator NAT
 * ({@code 10.0.2.15}), VirtualBox IPv6 ULA ({@code fd17:625c:f037}), proxy Fake-IP space
 * ({@code 198.18.0.0/15}), and domestic DNS injection.
 */
public final class InterfaceAddressProbe implements Probe {

    private static final String[] DNS_PROP_KEYS = {
            "net.dns1", "net.dns2", "net.dns3", "net.dns4", "net.dns"
    };

    private static final String[] DOMESTIC_PUBLIC_DNS = {
            "114.114.114.114", "114.114.115.115",
            "223.5.5.5", "223.6.6.6",
            "119.29.29.29", "180.76.76.76", "1.2.4.8"
    };

    @Override
    public String id() {
        return "network.interfaces";
    }

    @Override
    public Layer layer() {
        return Layer.NETWORK;
    }

    @Override
    public String field() {
        return "network_addresses";
    }

    @Override
    public Finding run(Snapshot snapshot) {
        NetworkFacts network = snapshot.network();
        if (!network.interfacesReadable()) {
            return Finding.of(id(), layer(), field(), Status.PASS, Reason.UNREADABLE,
                    network.error().isEmpty() ? "interface table" : network.error());
        }
        List<String> addresses = network.addressLines();
        List<String> failHits = new ArrayList<String>();
        List<String> warnHits = new ArrayList<String>();

        for (String line : addresses) {
            if (line == null || line.trim().isEmpty()) {
                continue;
            }
            classifyAddressTokens(line, false, failHits, warnHits);
        }
        for (String dnsKey : DNS_PROP_KEYS) {
            Text dns = snapshot.prop(dnsKey);
            if (dns.isReadable() && !dns.isEmpty()) {
                classifyAddressTokens(dns.value(), true, failHits, warnHits);
            }
        }

        if (!failHits.isEmpty()) {
            return Finding.of(id(), layer(), field(), Status.FAIL, Reason.SUSPICIOUS,
                    String.join("; ", failHits))
                    .with("count", String.valueOf(addresses.size()));
        }
        if (!warnHits.isEmpty()) {
            return Finding.of(id(), layer(), field(), Status.WARN, Reason.PRESENT,
                    String.join("; ", warnHits))
                    .with("count", String.valueOf(addresses.size()));
        }
        if (addresses.isEmpty()) {
            return Finding.of(id(), layer(), field(), Status.INFO, Reason.ABSENT,
                    "no active interface");
        }
        return Finding.of(id(), layer(), field(), Status.INFO, Reason.OK,
                String.join("; ", addresses))
                .with("count", String.valueOf(addresses.size()));
    }

    private static void classifyAddressTokens(String raw, boolean isDnsSource,
                                              List<String> failHits, List<String> warnHits) {
        for (String piece : raw.split("[,;\\s]+")) {
            String tok = stripPrefixLength(piece.trim()).toLowerCase(Locale.ROOT);
            if (tok.isEmpty()) {
                continue;
            }
            if ("10.0.2.15".equals(tok)) {
                addOnce(failHits, "qemu-nat:10.0.2.15");
            } else if (tok.startsWith("fd17:625c:f037")) {
                addOnce(failHits, "vbox-ula:" + tok);
            } else if (tok.startsWith("198.18.") || tok.startsWith("198.19.")
                    || tok.startsWith("fc00:")) {
                addOnce(warnHits, (isDnsSource ? "fake-ip-dns:" : "fake-ip:") + tok);
            } else if (isDomesticDns(tok)) {
                addOnce(warnHits, "domestic-dns:" + tok);
            }
        }
    }

    private static boolean isDomesticDns(String ip) {
        if (ip.startsWith("222.201.")) {
            return true;
        }
        for (String d : DOMESTIC_PUBLIC_DNS) {
            if (d.equals(ip)) {
                return true;
            }
        }
        return false;
    }

    private static String stripPrefixLength(String s) {
        int slash = s.indexOf('/');
        return slash > 0 ? s.substring(0, slash) : s;
    }

    private static void addOnce(List<String> list, String item) {
        if (!list.contains(item)) {
            list.add(item);
        }
    }
}
