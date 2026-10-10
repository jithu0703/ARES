package com.ares.response;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class TargetAddressTest {

    @Test
    void ordinaryAddressesAreBlockableAndCanonical() {
        assertEquals("203.0.113.9", TargetAddress.blockable(" 203.0.113.9 "));
        assertEquals("10.20.30.40", TargetAddress.blockable("10.20.30.40"));
        assertEquals("2001:db8:0:0:0:0:0:1", TargetAddress.blockable("2001:db8::1"));
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "  ", "not-an-ip", "evil.example.com", "1.2.3.4; shutdown", "1.2.3", "1.2.3.4.5",
            "256.1.1.1", "999.999.999.999", "1.2.3.4/24", "-1.2.3.4", "::g", "localhost",
            "127.0.0.1", "127.255.0.3", "0.0.0.0", "169.254.10.10", "224.0.0.1", "239.255.255.250",
            "255.255.255.255", "::1", "::", "fe80::1", "ff02::1"})
    void malformedOrNonRemoteAddressesAreRejected(String candidate) {
        assertNull(TargetAddress.blockable(candidate));
    }

    @Test
    void protectedAddressesAndRangesAreNotBlockable() {
        ProtectedAddresses p = ProtectedAddresses.parse(
                java.util.List.of("203.0.113.9", "10.1.0.0/16", "192.0.2.128/25", "2001:db8::/32",
                "100.64.0.0/10"));
        assertNull(TargetAddress.blockable("203.0.113.9", p));
        assertNull(TargetAddress.blockable("10.1.77.3", p));
        assertNull(TargetAddress.blockable("192.0.2.200", p));
        assertNull(TargetAddress.blockable("2001:db8::55", p));
        assertNull(TargetAddress.blockable("100.100.1.1", p));
        assertEquals("203.0.113.10", TargetAddress.blockable("203.0.113.10", p));
        assertEquals("10.2.0.1", TargetAddress.blockable("10.2.0.1", p));
        assertEquals("192.0.2.5", TargetAddress.blockable("192.0.2.5", p));
        assertEquals("2001:db9:0:0:0:0:0:1", TargetAddress.blockable("2001:db9::1", p));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "dns.example.com", "10.0.0.0/33", "10.0.0.0/x", "10.0.0.0/-1", "1.2.3/24", "::1/129"})
    void malformedProtectedEntriesFailFast(String entry) {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> ProtectedAddresses.parse(java.util.List.of(entry)));
    }
}
