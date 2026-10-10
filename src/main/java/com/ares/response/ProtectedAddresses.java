package com.ares.response;

import java.util.ArrayList;
import java.util.List;

/**
 * Operator-supplied addresses that automated blocking must never touch: single IP literals or CIDR ranges
 * (for example the DNS servers and gateways that would cut the network off if blocked).
 * Entries are parsed once, as literals only, so no name is ever resolved.
 */
final class ProtectedAddresses {

    static final ProtectedAddresses NONE = new ProtectedAddresses(List.of());

    private record Range(byte[] network, int prefixBits) {
        boolean contains(byte[] address) {
            if (address.length != network.length) {
                return false;
            }
            int full = prefixBits / 8;
            for (int i = 0; i < full; i++) {
                if (address[i] != network[i]) {
                    return false;
                }
            }
            int rest = prefixBits % 8;
            if (rest == 0) {
                return true;
            }
            int mask = 0xFF << (8 - rest) & 0xFF;
            return (address[full] & mask) == (network[full] & mask);
        }
    }

    private final List<Range> ranges;

    private ProtectedAddresses(List<Range> ranges) {
        this.ranges = ranges;
    }

    /** @throws IllegalArgumentException if an entry is not an IP literal or an IP/prefix range */
    static ProtectedAddresses parse(List<String> entries) {
        if (entries == null || entries.isEmpty()) {
            return NONE;
        }
        List<Range> out = new ArrayList<>();
        for (String entry : entries) {
            String text = entry == null ? "" : entry.trim();
            int slash = text.indexOf('/');
            byte[] address = TargetAddress.literal(slash < 0 ? text : text.substring(0, slash));
            if (address == null) {
                throw new IllegalArgumentException(
                        "Invalid ares.response config: protectedAddresses entry '" + entry + "' is not an IP or CIDR range");
            }
            int bits = address.length * 8;
            if (slash >= 0) {
                try {
                    bits = Integer.parseInt(text.substring(slash + 1));
                } catch (NumberFormatException e) {
                    bits = -1;
                }
                if (bits < 0 || bits > address.length * 8) {
                    throw new IllegalArgumentException(
                            "Invalid ares.response config: protectedAddresses entry '" + entry + "' has a bad prefix length");
                }
            }
            out.add(new Range(address, bits));
        }
        return new ProtectedAddresses(List.copyOf(out));
    }

    boolean contains(byte[] address) {
        for (Range r : ranges) {
            if (r.contains(address)) {
                return true;
            }
        }
        return false;
    }
}
