package com.ares.response;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/**
 * Decides whether a source address taken from an event may become the target of an automated block or rate limit.
 * Source addresses are attacker-influenced (log text, spoofed packets), so only well-formed IP literals qualify,
 * and addresses that identify no remote party - loopback, unspecified, link-local, multicast, broadcast - never do:
 * blocking those would cut the host off from itself or its own network, not stop an attacker.
 *
 * <p>Never resolves names: anything that is not a literal is rejected, so no DNS lookup is triggered by event data.
 */
final class TargetAddress {

    private static final Pattern IPV4 = Pattern.compile("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})");
    private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F:.]{2,45}");

    private TargetAddress() {
    }

    /** @return the address in canonical text form if it is a blockable IP literal, otherwise null */
    static String blockable(String candidate) {
        return blockable(candidate, ProtectedAddresses.NONE);
    }

    /**
     * As {@link #blockable(String)}, but addresses the operator listed as protected (DNS servers, gateways, ...)
     * are never blockable either.
     */
    static String blockable(String candidate, ProtectedAddresses protectedAddresses) {
        if (candidate == null) {
            return null;
        }
        String s = candidate.trim();
        byte[] bytes = literal(s);
        if (bytes == null) {
            return null;
        }
        try {
            InetAddress a = InetAddress.getByAddress(bytes);
            boolean unusable = a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress()
                    || a.isMulticastAddress() || isBroadcast(bytes);
            return unusable || protectedAddresses.contains(bytes) ? null : a.getHostAddress();
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static boolean isBroadcast(byte[] b) {
        if (b.length != 4) {
            return false;
        }
        for (byte x : b) {
            if (x != (byte) 0xFF) {
                return false;
            }
        }
        return true;
    }

    /** Parses an IPv4 dotted quad or an IPv6 literal; null for anything else (hostnames, junk, injected text). */
    static byte[] literal(String s) {
        var m = IPV4.matcher(s);
        if (m.matches()) {
            byte[] out = new byte[4];
            for (int i = 0; i < 4; i++) {
                int part = Integer.parseInt(m.group(i + 1));
                if (part > 255) {
                    return null;
                }
                out[i] = (byte) part;
            }
            return out;
        }
        if (s.indexOf(':') >= 0 && IPV6.matcher(s).matches()) {
            try {
                // a literal containing ':' is parsed without any name lookup
                byte[] b = InetAddress.getByName(s).getAddress();
                return b.length == 16 || b.length == 4 ? b : null;
            } catch (UnknownHostException e) {
                return null;
            }
        }
        return null;
    }
}
