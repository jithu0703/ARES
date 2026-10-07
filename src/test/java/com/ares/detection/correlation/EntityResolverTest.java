package com.ares.detection.correlation;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class EntityResolverTest {

    private final EntityResolver resolver = new EntityResolver();

    @Test
    @DisplayName("dstIp resolves like srcIp, to the registered asset")
    void dstIpResolvesToAsset() {
        resolver.register("srv-1", "app-srv-01", "10.0.0.10");

        assertEquals("asset:srv-1", resolver.resolveAttribute("dstIp", "10.0.0.10"));
        assertEquals("ip:10.9.9.9", resolver.resolveAttribute("dstIp", "10.9.9.9"));
    }

    @Test
    @DisplayName("hosts and users are normalised")
    void normalisesHostsAndUsers() {
        resolver.register("srv-1", "app-srv-01", null);

        assertEquals("asset:srv-1", resolver.resolveAttribute("host", "APP-SRV-01.corp.local"));
        assertEquals("user:alice", resolver.resolveAttribute("user", "CORP\\Alice"));
    }

    @Test
    @DisplayName("blank values and non-entity attributes resolve to null")
    void blankAndUnknownAttributes() {
        assertNull(resolver.resolveAttribute("srcIp", " "));
        assertNull(resolver.resolveAttribute("srcIp", null));
        assertNull(resolver.resolveAttribute("protocol", "tcp"));
    }
}
