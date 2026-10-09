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
}
