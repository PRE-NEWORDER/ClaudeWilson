package com.walter.claudewilson;

import com.walter.claudewilson.model.NetworkRules;
import com.walter.claudewilson.model.TargetRegistry;
import com.walter.claudewilson.model.TargetSpec;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Concurrent network probes used exclusively by Bridge in the shell app_process.
 *
 * <p>Implements {@link Runnable} directly (no anonymous inner classes or lambdas) so all network
 * bytecode remains strictly owned by {@code ShellNetworkProbe} under {@code build.py}'s audit.
 */
final class ShellNetworkProbe implements Runnable {
    private static final int TASK_EGRESS = 1;
    private static final int TASK_DNS = 2;
    private static final int TASK_V6 = 3;
    private static final int TASK_UDP = 4;
    private static final int TASK_QUICK_IPINFO = 5;
    private static final int TASK_QUICK_CFTRACE = 6;
    private static final int TASK_QUICK_NETCOFFEE = 7;
    private static final int TASK_QUICK_TARGET_TRACE = 8;

    private final int task;
    private final String targetArg;
    private final boolean primarySlot;
    private final Object raceLock;
    private final String[] raceWinner;
    private final int[] raceDone;
    volatile String line = "";
    volatile String val1 = "";
    volatile String val2 = "";

    private ShellNetworkProbe(int task) {
        this(task, "", false, null, null, null);
    }

    private ShellNetworkProbe(int task, String targetArg) {
        this(task, targetArg, false, null, null, null);
    }

    private ShellNetworkProbe(int task, String targetArg, boolean primarySlot,
                              Object raceLock, String[] raceWinner, int[] raceDone) {
        this.task = task;
        this.targetArg = targetArg == null ? "" : targetArg;
        this.primarySlot = primarySlot;
        this.raceLock = raceLock;
        this.raceWinner = raceWinner;
        this.raceDone = raceDone;
    }

    private static final List<String> ALL_TARGET_HOSTS = collectAllTargetHosts();

    private static List<String> collectAllTargetHosts() {
        List<String> out = new ArrayList<String>();
        for (TargetSpec spec : TargetRegistry.all()) {
            out.addAll(spec.egressProbeDomains());
        }
        return Collections.unmodifiableList(out);
    }

    private static List<String> targetHostsFor(String targetId) {
        TargetSpec spec = TargetRegistry.findById(targetId);
        return spec != null ? spec.egressProbeDomains() : Collections.<String>emptyList();
    }

    static String httpGet(String url) throws Exception {
        return httpGet(url, 4000, 4500);
    }

    @SuppressWarnings("deprecation")
    static String httpGet(String url, int connectMs, int readMs) throws Exception {
        java.net.HttpURLConnection c = (java.net.HttpURLConnection)
                new java.net.URL(url).openConnection();
        c.setConnectTimeout(connectMs);
        c.setReadTimeout(readMs);
        c.setInstanceFollowRedirects(false);
        for (int hops = 0; hops < 4; hops++) {
            if (!"https".equalsIgnoreCase(c.getURL().getProtocol())) {
                throw new SecurityException("plaintext HTTP forbidden: " + c.getURL().getProtocol());
            }
            String host = c.getURL().getHost().toLowerCase(java.util.Locale.ROOT);
            NetworkRules.validateHttpsProbeTarget(c.getURL().getProtocol(), host, ALL_TARGET_HOSTS);
            int rc = c.getResponseCode();
            if (rc >= 300 && rc < 400 && c.getHeaderField("Location") != null) {
                c = (java.net.HttpURLConnection)
                        new java.net.URL(c.getHeaderField("Location")).openConnection();
                c.setConnectTimeout(connectMs);
                c.setReadTimeout(readMs);
                c.setInstanceFollowRedirects(false);
                continue;
            }
            java.io.InputStream in = rc < 400 ? c.getInputStream() : c.getErrorStream();
            if (in == null) return "";
            java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0 && b.size() < 16384) b.write(buf, 0, n);
            in.close();
            return b.toString("UTF-8");
        }
        return "";
    }

    static String jfield(String body, String key) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"")
                .matcher(body);
        return m.find() ? m.group(1) : "";
    }

    static boolean jbool(String body, String key) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + key + "\"\\s*:\\s*(true|false)")
                .matcher(body);
        return m.find() && "true".equals(m.group(1));
    }

    /** Parses Cloudflare {@code /cdn-cgi/trace} body into {@code [ip, cc]}. */
    static String[] parseCloudflareTrace(String body) {
        return NetworkRules.parseCloudflareTrace(body);
    }

    static String jnum(String body, String key) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + key + "\"\\s*:\\s*(\\d+)")
                .matcher(body);
        return m.find() ? m.group(1) : "";
    }

    static String traceField(String body, String key) {
        if (body == null || body.isEmpty()) return "";
        String prefix = key + "=";
        int start = 0;
        int len = body.length();
        while (start < len) {
            int end = body.indexOf('\n', start);
            if (end < 0) end = len;
            String ln = body.substring(start, end).trim();
            if (ln.startsWith(prefix)) {
                return ln.substring(prefix.length()).trim();
            }
            start = end + 1;
        }
        return "";
    }

    static String validIso(String raw) {
        if (raw == null) return "";
        String cc = raw.trim().toUpperCase(java.util.Locale.ROOT);
        if (cc.length() != 2) return "";
        char c0 = cc.charAt(0), c1 = cc.charAt(1);
        if (c0 < 'A' || c0 > 'Z' || c1 < 'A' || c1 > 'Z') return "";
        if ("XX".equals(cc) || "T1".equals(cc)) return "";
        return cc;
    }

    private static String netCoffeeGeo(String ip) {
        if (ip == null || ip.isEmpty()) return "";
        try {
            String j = httpGet("https://ip.net.coffee/api/geoip/" + ip, 2500, 3000);
            return validIso(jfield(j, "country_code"));
        } catch (Throwable ignored) {
            return "";
        }
    }

    /** First valid 2-letter ISO from HTTPS ip.net.coffee or ipinfo for an arbitrary IP. */
    static String geoOf(String ip) {
        String nc = netCoffeeGeo(ip);
        if (!nc.isEmpty()) return nc;
        try {
            String cc = validIso(jfield(httpGet("https://ipinfo.io/" + ip + "/json", 3000, 3500), "country"));
            if (!cc.isEmpty()) return cc;
        } catch (Throwable ignored) {
        }
        return "";
    }

    /** Raw UDP DNS TXT probe — o-o.myaddr.l.google.com @ns1.google.com. */
    static String udpWhoami() throws Exception {
        java.net.InetAddress srv = java.net.InetAddress.getByName("ns1.google.com");
        java.io.ByteArrayOutputStream q = new java.io.ByteArrayOutputStream();
        int id = (int) (System.nanoTime() & 0xffff);
        q.write(id >> 8); q.write(id & 0xff);
        q.write(new byte[]{1, 0, 0, 1, 0, 0, 0, 0, 0, 0});
        for (String L : "o-o.myaddr.l.google.com".split("\\.")) {
            q.write(L.length());
            q.write(L.getBytes("US-ASCII"));
        }
        q.write(new byte[]{0, 0, 16, 0, 1});
        byte[] pkt = q.toByteArray();
        try (java.net.DatagramSocket s = new java.net.DatagramSocket()) {
            s.setSoTimeout(3000);
            s.send(new java.net.DatagramPacket(pkt, pkt.length, srv, 53));
            byte[] rb = new byte[1024];
            java.net.DatagramPacket rp = new java.net.DatagramPacket(rb, rb.length);
            s.receive(rp);
            int len = rp.getLength();
            int an = ((rb[6] & 0xff) << 8) | (rb[7] & 0xff);
            int off = 12;
            while (off < len && rb[off] != 0) off += (rb[off] & 0xff) + 1;
            off += 5;
            String found = "";
            for (int i = 0; i < an && off + 10 < len; i++) {
                if ((rb[off] & 0xc0) == 0xc0) off += 2;
                else { while (off < len && rb[off] != 0) off += (rb[off] & 0xff) + 1; off++; }
                int type = ((rb[off] & 0xff) << 8) | (rb[off + 1] & 0xff);
                int rdlen = ((rb[off + 8] & 0xff) << 8) | (rb[off + 9] & 0xff);
                if (type == 16 && rdlen > 1) {
                    int p = off + 10, end = p + rdlen;
                    while (p < end) {
                        int tl = rb[p] & 0xff;
                        String cs = new String(rb, p + 1, Math.min(tl, end - p - 1), "UTF-8");
                        if (cs.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) return cs;
                        if (found.isEmpty()) found = cs;
                        p += 1 + tl;
                    }
                }
                off += 10 + rdlen;
            }
            return found.isEmpty() ? "no-txt" : found;
        }
    }

    /** RFC5389 STUN Binding Request -> XOR-MAPPED-ADDRESS (real WebRTC/ICE UDP egress). */
    static String stunProbe(String host, int port) throws Exception {
        java.net.InetAddress srv = java.net.InetAddress.getByName(host);
        byte[] tx = new byte[12];
        new java.util.Random().nextBytes(tx);
        java.io.ByteArrayOutputStream q = new java.io.ByteArrayOutputStream();
        q.write(new byte[]{0, 1, 0, 0, 0x21, 0x12, (byte) 0xa4, 0x42});
        q.write(tx);
        byte[] pkt = q.toByteArray();
        try (java.net.DatagramSocket s = new java.net.DatagramSocket()) {
            s.setSoTimeout(3000);
            s.send(new java.net.DatagramPacket(pkt, pkt.length, srv, port));
            byte[] rb = new byte[512];
            java.net.DatagramPacket rp = new java.net.DatagramPacket(rb, rb.length);
            s.receive(rp);
            int len = rp.getLength();
            if (len < 20 || (rb[0] & 0xff) != 1 || (rb[1] & 0xff) != 1) return "bad-resp";
            int off = 20;
            while (off + 4 <= len) {
                int at = ((rb[off] & 0xff) << 8) | (rb[off + 1] & 0xff);
                int al = ((rb[off + 2] & 0xff) << 8) | (rb[off + 3] & 0xff);
                if (at == 0x0020 && al >= 8 && rb[off + 5] == 0x01) {
                    int b0 = (rb[off + 8] & 0xff) ^ 0x21;
                    int b1 = (rb[off + 9] & 0xff) ^ 0x12;
                    int b2 = (rb[off + 10] & 0xff) ^ 0xa4;
                    int b3 = (rb[off + 11] & 0xff) ^ 0x42;
                    return b0 + "." + b1 + "." + b2 + "." + b3;
                }
                if (at == 0x0001 && al >= 8 && rb[off + 5] == 0x01) {
                    return (rb[off + 8] & 0xff) + "." + (rb[off + 9] & 0xff)
                            + "." + (rb[off + 10] & 0xff) + "." + (rb[off + 11] & 0xff);
                }
                off += 4 + ((al + 3) & ~3);
            }
            return "no-addr";
        }
    }

    private static String safeToken(String s) {
        if (s == null) return "";
        return s.trim().replace(' ', '_').replace('\n', '_').replace('\r', '_');
    }

    @Override
    public void run() {
        switch (task) {
            case TASK_EGRESS:
                runEgress();
                break;
            case TASK_DNS:
                runDns();
                break;
            case TASK_V6:
                runV6();
                break;
            case TASK_UDP:
                runUdp();
                break;
            case TASK_QUICK_IPINFO:
                runQuickIpinfo();
                break;
            case TASK_QUICK_CFTRACE:
                runQuickCloudflareTrace();
                break;
            case TASK_QUICK_NETCOFFEE:
                runQuickNetCoffee();
                break;
            case TASK_QUICK_TARGET_TRACE:
                runQuickTargetTrace();
                break;
            default:
                break;
        }
    }

    private void publishEgressLine(String egIp, String egCc, String egCity, String egTz,
                                   boolean hosting, boolean proxy, String egVia, String egOrg) {
        val1 = egIp;
        val2 = egCc;
        line = "EGRESS ip=" + safeToken(egIp)
                + " cc=" + safeToken(egCc)
                + " city=" + safeToken(egCity)
                + " tz=" + safeToken(egTz)
                + " hosting=" + (hosting ? "1" : "0")
                + " proxy=" + (proxy ? "1" : "0")
                + (egVia == null || egVia.isEmpty() ? "" : " via=" + safeToken(egVia))
                + " org=" + (egOrg == null ? "" : egOrg.trim());
    }

    private void runEgress() {
        String egIp = "", egCc = "", egCity = "", egTz = "", egOrg = "", egVia = "";
        boolean hosting = false, proxy = false;
        String traceCc = "", riskCc = "", geoCc = "";

        // 1. Concurrent target-domain split-routing trace FIRST (e.g. claude.ai + anthropic.com)
        // so a single slow host never burns the full probe budget and AI split rules take precedence.
        List<String> targetHosts = targetHostsFor(targetArg);
        if (!targetHosts.isEmpty()) {
            String[] quick = egressQuickRace(4200L, targetArg);
            if (NetworkRules.isValidIpLiteral(quick[0])) {
                egIp = quick[0].trim();
                traceCc = validIso(quick[1]);
                egCc = traceCc;
                egVia = quick.length > 2 ? quick[2] : "";
                publishEgressLine(egIp, egCc, egCity, egTz, hosting, proxy, egVia, egOrg);
            }
        }

        // 2. Fallback trace: ip.net.coffee when target domains are unavailable or unspecified.
        if (egIp.isEmpty()) {
            try {
                String tr = httpGet("https://ip.net.coffee/cdn-cgi/trace", 2200, 2500);
                String ip = traceField(tr, "ip");
                if (NetworkRules.isValidIpLiteral(ip)) {
                    egIp = ip.trim();
                    traceCc = validIso(traceField(tr, "loc"));
                    egCc = traceCc;
                    egVia = "ip.net.coffee";
                    publishEgressLine(egIp, egCc, egCity, egTz, hosting, proxy, egVia, egOrg);
                }
            } catch (Throwable ignored) {
            }
        }

        // 3. Enrich the discovered egress IP by explicit IP parameter (never self-IP) so split-route
        // IP metadata is never overwritten by the default-proxy IP.
        if (!egIp.isEmpty()) {
            boolean netCoffeeOk = false;
            try {
                String r = httpGet("https://ip.net.coffee/api/iprisk/" + egIp, 2000, 2200);
                netCoffeeOk = true;
                riskCc = validIso(jfield(r, "countryCode"));
                egCity = jfield(r, "city");
                egTz = jfield(r, "timezone");
                String asOrg = jfield(r, "asOrganization");
                if (asOrg.isEmpty()) asOrg = jfield(r, "company_name");
                String asn = jnum(r, "asn");
                if (!asn.isEmpty() && !asOrg.isEmpty()) egOrg = "AS" + asn + " " + asOrg;
                else if (!asOrg.isEmpty()) egOrg = asOrg;
                hosting = jbool(r, "is_datacenter");
                proxy = jbool(r, "is_proxy") || jbool(r, "is_vpn") || jbool(r, "is_tor");
            } catch (Throwable ignored) {
            }
            if (netCoffeeOk && (riskCc.isEmpty() || (!traceCc.isEmpty() && !traceCc.equals(riskCc)) || egOrg.isEmpty())) {
                try {
                    String g = httpGet("https://ip.net.coffee/api/geoip/" + egIp, 1800, 2000);
                    geoCc = validIso(jfield(g, "country_code"));
                    if (egCity.isEmpty()) egCity = jfield(g, "city");
                    if (egOrg.isEmpty()) egOrg = jfield(g, "isp");
                } catch (Throwable ignored) {
                }
            }
            if (!traceCc.isEmpty() && traceCc.equals(riskCc)) {
                egCc = traceCc;
            } else if (!geoCc.isEmpty() && (geoCc.equals(traceCc) || geoCc.equals(riskCc))) {
                egCc = geoCc;
            } else if (!traceCc.isEmpty()) {
                egCc = traceCc;
            } else if (!geoCc.isEmpty()) {
                egCc = geoCc;
            } else if (!riskCc.isEmpty()) {
                egCc = riskCc;
            }
            publishEgressLine(egIp, egCc, egCity, egTz, hosting, proxy, egVia, egOrg);
        }
        // 4. Fallback: ipinfo.io (scoped to egIp when already known from target trace)
        if (egIp.isEmpty() || egCc.isEmpty() || egOrg.isEmpty()) {
            try {
                boolean hadIp = !egIp.isEmpty();
                String j = httpGet(NetworkRules.ipinfoLookupUrl(egIp), 2200, 2500);
                if (!hadIp) {
                    String ip = jfield(j, "ip");
                    if (NetworkRules.isValidIpLiteral(ip)) {
                        egIp = ip.trim();
                        if (egVia.isEmpty()) egVia = "ipinfo.io";
                    }
                }
                if (egCc.isEmpty()) egCc = validIso(jfield(j, "country"));
                if (egCity.isEmpty()) egCity = jfield(j, "city");
                if (egTz.isEmpty()) egTz = jfield(j, "timezone");
                if (egOrg.isEmpty()) egOrg = jfield(j, "org");
                publishEgressLine(egIp, egCc, egCity, egTz, hosting, proxy, egVia, egOrg);
            } catch (Throwable ignored) {
            }
        }
        // 5. Fallback: HTTPS Cloudflare edge trace (never plaintext HTTP)
        if (egIp.isEmpty() || egCc.isEmpty()) {
            try {
                boolean hadIp = !egIp.isEmpty();
                String trace = httpGet("https://www.cloudflare.com/cdn-cgi/trace", 2200, 2500);
                String[] cf = parseCloudflareTrace(trace);
                if (!hadIp && NetworkRules.isValidIpLiteral(cf[0])) {
                    egIp = cf[0].trim();
                    if (egVia.isEmpty()) egVia = "cloudflare.com";
                }
                if (egCc.isEmpty() && (!hadIp || cf[0].equals(egIp))) {
                    egCc = validIso(cf[1]);
                }
                publishEgressLine(egIp, egCc, egCity, egTz, hosting, proxy, egVia, egOrg);
            } catch (Throwable ignored) {
            }
        }
        if (egIp.isEmpty()) {
            try {
                egIp = httpGet("https://api.ipify.org", 2200, 2500).trim();
                if (!egIp.isEmpty() && egVia.isEmpty()) egVia = "ipify.org";
            } catch (Throwable ignored) {
            }
        }
        publishEgressLine(egIp, egCc, egCity, egTz, hosting, proxy, egVia, egOrg);
    }

    private void runDns() {
        StringBuilder fb = new StringBuilder();
        for (String h : new String[]{"www.google.com", "www.youtube.com",
                "www.cloudflare.com"}) {
            try {
                StringBuilder sb = new StringBuilder();
                for (java.net.InetAddress a : java.net.InetAddress.getAllByName(h)) {
                    sb.append(a.getHostAddress()).append('+');
                }
                fb.append(h).append('=').append(sb).append(' ');
            } catch (Throwable t) {
                fb.append(h).append("=err ");
            }
        }
        line = "DNSFAKE " + fb.toString().trim();
    }

    private void runV6() {
        String v6 = "none";
        try {
            String raw = httpGet("https://api6.ipify.org", 3000, 3500).trim();
            if (raw.contains(":")) {
                v6 = raw;
            }
        } catch (Throwable ignored) {
        }
        String v6cc = (!"none".equals(v6) && v6.contains(":")) ? geoOf(v6) : "";
        StringBuilder loc = new StringBuilder();
        try {
            for (java.util.Enumeration<java.net.NetworkInterface> e =
                    java.net.NetworkInterface.getNetworkInterfaces();
                    e.hasMoreElements();) {
                java.net.NetworkInterface ni = e.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (java.net.InetAddress a : java.util.Collections.list(
                        ni.getInetAddresses())) {
                    if (!(a instanceof java.net.Inet6Address)) continue;
                    if (a.isLinkLocalAddress() || a.isLoopbackAddress()
                            || a.isSiteLocalAddress()) continue;
                    String s = a.getHostAddress();
                    int pct = s.indexOf('%');
                    if (pct > 0) s = s.substring(0, pct);
                    loc.append(ni.getName()).append('=').append(s).append(' ');
                }
            }
        } catch (Throwable ignored) {
        }
        line = "V6 ip=" + safeToken(v6)
                + " cc=" + safeToken(v6cc)
                + " local=" + loc.toString().trim();
    }

    private void runUdp() {
        String u = "", via = "";
        try { u = stunProbe("stun.l.google.com", 19302); via = "stun"; }
        catch (Throwable t) {
            try { u = stunProbe("stun.cloudflare.com", 3478); via = "stun"; }
            catch (Throwable t2) { /* fallback to dns53 */ }
        }
        if (u.isEmpty() || !u.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
            try { u = udpWhoami(); via = "dns53"; }
            catch (java.net.SocketTimeoutException t) { u = "timeout"; via = ""; }
            catch (Throwable t) { u = "err"; via = ""; }
        }
        val1 = u;
        val2 = via;
    }

    static void netProbe() {
        netProbe("");
    }

    static void netProbe(String targetId) {
        ShellNetworkProbe pEg = new ShellNetworkProbe(TASK_EGRESS, targetId);
        ShellNetworkProbe pDns = new ShellNetworkProbe(TASK_DNS);
        ShellNetworkProbe pV6 = new ShellNetworkProbe(TASK_V6);
        ShellNetworkProbe pUdp = new ShellNetworkProbe(TASK_UDP);

        Thread tEg = new Thread(pEg, "np-eg");
        Thread tDns = new Thread(pDns, "np-dns");
        Thread tV6 = new Thread(pV6, "np-v6");
        Thread tUdp = new Thread(pUdp, "np-udp");
        tEg.setDaemon(true);
        tDns.setDaemon(true);
        tV6.setDaemon(true);
        tUdp.setDaemon(true);
        tEg.start();
        tDns.start();
        tV6.start();
        tUdp.start();

        joinQuiet(tEg, 9500L);
        joinQuiet(tDns, 5000L);
        joinQuiet(tV6, 7000L);
        joinQuiet(tUdp, 8500L);

        System.out.println(pEg.line.isEmpty()
                ? "EGRESS ip= cc= city= tz= hosting=0 proxy=0 org=" : pEg.line);
        System.out.println(pDns.line.isEmpty() ? "DNSFAKE" : pDns.line);
        System.out.println(pV6.line.isEmpty() ? "V6 ip=none cc= local=" : pV6.line);

        String u = pUdp.val1.isEmpty() ? "timeout" : pUdp.val1;
        String via = pUdp.val2;
        String ucc = "";
        if (u.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
            ucc = u.equals(pEg.val1) && !pEg.val2.isEmpty() ? pEg.val2 : geoOf(u);
        }
        System.out.println("UDP ip=" + safeToken(u) + " cc=" + safeToken(ucc)
                + (via.isEmpty() ? "" : " via=" + via));
    }

    private void publishRaceResult(String ip, String cc, String via, boolean primary) {
        if (raceLock == null || raceWinner == null || raceDone == null) {
            return;
        }
        String cleanIp = ip == null ? "" : ip.trim();
        String cleanCc = validIso(cc);
        String cleanVia = via == null ? "" : via.trim();
        synchronized (raceLock) {
            if (primary) {
                raceDone[1]++;
                if (!cleanCc.isEmpty() && raceWinner[1].isEmpty()) {
                    raceWinner[0] = cleanIp;
                    raceWinner[1] = cleanCc;
                    raceWinner[2] = cleanVia;
                } else if (!cleanIp.isEmpty() && raceWinner[0].isEmpty()) {
                    raceWinner[0] = cleanIp;
                    raceWinner[2] = cleanVia;
                }
            } else {
                if (!cleanCc.isEmpty() && raceWinner[4].isEmpty()) {
                    raceWinner[3] = cleanIp;
                    raceWinner[4] = cleanCc;
                    raceWinner[5] = cleanVia;
                } else if (!cleanIp.isEmpty() && raceWinner[3].isEmpty()) {
                    raceWinner[3] = cleanIp;
                    raceWinner[5] = cleanVia;
                }
            }
            raceDone[0]++;
            raceLock.notifyAll();
        }
    }

    private void runQuickTargetTrace() {
        String ip = "";
        String cc = "";
        String url = NetworkRules.egressTraceUrl(targetArg);
        if (!url.isEmpty()) {
            try {
                String tr = httpGet(url, 2800, 2500);
                String rawIp = traceField(tr, "ip");
                if (NetworkRules.isValidIpLiteral(rawIp)) {
                    ip = rawIp.trim();
                    cc = validIso(traceField(tr, "loc"));
                    if (cc.isEmpty()) {
                        cc = netCoffeeGeo(ip);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        publishRaceResult(ip, cc, targetArg, primarySlot);
    }

    private void runQuickNetCoffee() {
        String ip = "";
        String cc = "";
        try {
            String tr = httpGet("https://ip.net.coffee/cdn-cgi/trace", 1800, 2000);
            String rawIp = traceField(tr, "ip");
            if (NetworkRules.isValidIpLiteral(rawIp)) {
                ip = rawIp.trim();
                cc = validIso(traceField(tr, "loc"));
                if (cc.isEmpty()) {
                    cc = netCoffeeGeo(ip);
                }
            }
        } catch (Throwable ignored) {
        }
        publishRaceResult(ip, cc, "ip.net.coffee", primarySlot);
    }

    private void runQuickIpinfo() {
        String ip = "";
        String cc = "";
        try {
            String j = httpGet("https://ipinfo.io/json", 2000, 2200);
            ip = jfield(j, "ip");
            cc = validIso(jfield(j, "country"));
        } catch (Throwable ignored) {
        }
        publishRaceResult(ip, cc, "ipinfo.io", false);
    }

    private void runQuickCloudflareTrace() {
        String ip = "";
        String cc = "";
        try {
            String trace = httpGet("https://www.cloudflare.com/cdn-cgi/trace", 2000, 2200);
            String[] parsed = parseCloudflareTrace(trace);
            ip = parsed[0];
            cc = validIso(parsed[1]);
        } catch (Throwable ignored) {
        }
        publishRaceResult(ip, cc, "cloudflare.com", false);
    }

    static String[] egressQuickRace(long maxWaitMs) {
        return egressQuickRace(maxWaitMs, "");
    }

    /**
     * Concurrent TLS egress race. When {@code targetId} resolves to target domains (e.g. claude.ai
     * + anthropic.com), races those target-domain traces as strict primaries so split-routing nodes
     * are never preempted by a faster default-proxy fallback.
     */
    static String[] egressQuickRace(long maxWaitMs, String targetId) {
        final Object lock = new Object();
        // [0..2] = primary (ip, cc, via); [3..5] = fallback (ip, cc, via)
        final String[] winner = new String[]{"", "", "", "", "", ""};
        // [0] = total finished threads; [1] = finished primary threads
        final int[] done = new int[]{0, 0};
        List<String> targetHosts = targetHostsFor(targetId);
        final boolean strictTargetPrimary = !targetHosts.isEmpty();
        final int primaryCount;
        final int totalThreads;
        if (strictTargetPrimary) {
            primaryCount = targetHosts.size();
            totalThreads = primaryCount + 1;
            for (int i = 0; i < targetHosts.size(); i++) {
                Thread t = new Thread(
                        new ShellNetworkProbe(TASK_QUICK_TARGET_TRACE, targetHosts.get(i),
                                true, lock, winner, done),
                        "np-qt" + i);
                t.setDaemon(true);
                t.start();
            }
            Thread fb = new Thread(
                    new ShellNetworkProbe(TASK_QUICK_NETCOFFEE, "", false, lock, winner, done),
                    "np-qfb");
            fb.setDaemon(true);
            fb.start();
        } else {
            primaryCount = 1;
            totalThreads = 3;
            Thread t0 = new Thread(
                    new ShellNetworkProbe(TASK_QUICK_NETCOFFEE, "", true, lock, winner, done),
                    "np-q0");
            Thread t1 = new Thread(
                    new ShellNetworkProbe(TASK_QUICK_IPINFO, "", false, lock, winner, done),
                    "np-q1");
            Thread t2 = new Thread(
                    new ShellNetworkProbe(TASK_QUICK_CFTRACE, "", false, lock, winner, done),
                    "np-q2");
            t0.setDaemon(true);
            t1.setDaemon(true);
            t2.setDaemon(true);
            t0.start();
            t1.start();
            t2.start();
        }
        long deadline = System.currentTimeMillis() + Math.max(500L, maxWaitMs);
        long fallbackDeadline = 0L;
        synchronized (lock) {
            while (winner[1].isEmpty() && done[0] < totalThreads) {
                long now = System.currentTimeMillis();
                if (!winner[4].isEmpty()) {
                    if (done[1] >= primaryCount) {
                        break;
                    }
                    if (!strictTargetPrimary) {
                        if (fallbackDeadline == 0L) {
                            fallbackDeadline = Math.min(deadline, now + 650L);
                        }
                        if (now >= fallbackDeadline) {
                            break;
                        }
                    }
                }
                long target = fallbackDeadline > 0L ? Math.min(deadline, fallbackDeadline) : deadline;
                long rem = target - now;
                if (rem <= 0L) {
                    break;
                }
                try {
                    lock.wait(rem);
                } catch (InterruptedException ignored) {
                    break;
                }
            }
            if (!winner[1].isEmpty()) {
                return new String[]{safeToken(winner[0]), safeToken(winner[1]), safeToken(winner[2])};
            }
            if (!winner[4].isEmpty()) {
                return new String[]{safeToken(winner[3]), safeToken(winner[4]), safeToken(winner[5])};
            }
            boolean hasPrimaryIp = !winner[0].isEmpty();
            String bestIp = hasPrimaryIp ? winner[0] : winner[3];
            String bestVia = hasPrimaryIp ? winner[2] : winner[5];
            return new String[]{safeToken(bestIp), "", safeToken(bestVia)};
        }
    }

    /** Fast single-shot public IP + country code check for CLI and Unlock verify. */
    static void egressQuick() {
        egressQuick("");
    }

    static void egressQuick(String targetId) {
        String[] res = egressQuickRace(4000L, targetId);
        System.out.println("EGRESS ip=" + res[0] + " cc=" + res[1]
                + (res.length > 2 && !res[2].isEmpty() ? " via=" + res[2] : ""));
    }

    private static void joinQuiet(Thread t, long timeoutMs) {
        try {
            t.join(timeoutMs);
        } catch (InterruptedException ignored) {
        }
    }
}
