package com.ares.intel;

import com.ares.detection.Alert;
import com.ares.detection.Severity;
import com.typesafe.config.ConfigFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static com.ares.detection.TestEvents.T0;
import static com.ares.detection.TestEvents.tcp;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThreatIntelTest {

    @TempDir
    Path dir;

    private static ThreatIntelConfig config(String path, long reloadSeconds, int maxIndicators) {
        return new ThreatIntelConfig(true, "intel/default-feed.conf", path, reloadSeconds, maxIndicators, 60, 1000);
    }

    private Path feedFile(String body) throws IOException {
        Path f = dir.resolve("feed.conf");
        Files.writeString(f, body);
        return f;
    }

    // ---- feed ---------------------------------------------------------------------------------------

    @Test
    @DisplayName("the default feed loads from the classpath and answers lookups")
    void defaultFeed() {
        FileThreatIntelFeed feed = new FileThreatIntelFeed(ThreatIntelConfig.load(), () -> T0);

        assertAll(
                () -> assertEquals(3, feed.size()),
                () -> assertEquals(Severity.CRITICAL, feed.lookup("192.0.2.77").orElseThrow().severity()),
                () -> assertTrue(feed.lookup("192.0.2.1").isEmpty()),
                () -> assertTrue(feed.lookup(null).isEmpty()));
    }

    @Test
    @DisplayName("entries that are not IP literals are skipped; IPv6 matches however it is written")
    void badEntriesSkippedAndIpv6Normalised() throws IOException {
        Path f = feedFile("""
                indicators = [
                  { ip = "evil.example.com" }
                  { ip = "999.1.1.1" }
                  { ip = "2001:DB8::1", severity = MEDIUM }
                  { ip = "203.0.113.050" }
                  { severity = HIGH }
                ]
                """);
        FileThreatIntelFeed feed = new FileThreatIntelFeed(config(f.toString(), 0, 100), () -> T0);

        assertAll(
                () -> assertEquals(2, feed.size()),
                () -> assertEquals(Severity.MEDIUM, feed.lookup("2001:db8:0:0:0:0:0:1").orElseThrow().severity()),
                () -> assertTrue(feed.lookup("203.0.113.50").isPresent(), "leading zeros are normalised"));
    }

    @Test
    @DisplayName("a feed over the size limit, or without a list, is rejected")
    void invalidFeedsRejected() throws IOException {
        Path big = feedFile("indicators = [{ip=\"192.0.2.1\"},{ip=\"192.0.2.2\"},{ip=\"192.0.2.3\"}]");
        assertThrows(IllegalArgumentException.class, () -> new FileThreatIntelFeed(config(big.toString(), 0, 2), () -> T0));
        Path none = feedFile("other = 1");
        assertThrows(IllegalArgumentException.class, () -> new FileThreatIntelFeed(config(none.toString(), 0, 10), () -> T0));
        assertThrows(IllegalArgumentException.class,
                () -> new FileThreatIntelFeed(config(dir.resolve("missing.conf").toString(), 0, 10), () -> T0));
    }

    @Test
    @DisplayName("a changed file is picked up after the reload interval; a broken one keeps the old indicators")
    void reloadsChangedFileAndSurvivesBrokenOne() throws IOException {
        Path f = feedFile("indicators = [{ip=\"192.0.2.1\"}]");
        AtomicLong now = new AtomicLong(T0);
        FileThreatIntelFeed feed = new FileThreatIntelFeed(config(f.toString(), 10, 100), now::get);
        assertTrue(feed.lookup("192.0.2.1").isPresent());

        Files.writeString(f, "indicators = [{ip=\"192.0.2.2\"}]");
        Files.setLastModifiedTime(f, java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 5000));
        assertTrue(feed.lookup("192.0.2.2").isEmpty(), "before the interval elapses nothing is re-read");
        now.addAndGet(11_000);
        assertAll(
                () -> assertTrue(feed.lookup("192.0.2.2").isPresent()),
                () -> assertTrue(feed.lookup("192.0.2.1").isEmpty()));

        Files.writeString(f, "indicators = [ this is not valid");
        Files.setLastModifiedTime(f, java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 10_000));
        now.addAndGet(11_000);
        assertTrue(feed.lookup("192.0.2.2").isPresent(), "the previous indicators stay active");
    }

    @Test
    @DisplayName("config validation rejects an enabled feed with no source")
    void configValidation() {
        assertThrows(IllegalArgumentException.class, () -> new ThreatIntelConfig(true, "", "", 0, 10, 60, 10));
        assertThrows(IllegalArgumentException.class, () -> new ThreatIntelConfig(true, "x", "", -1, 10, 60, 10));
        assertTrue(ThreatIntelConfig.from(ConfigFactory.load()).enabled());
    }

    // ---- detector -----------------------------------------------------------------------------------

    private ThreatIntelDetector detector() {
        ThreatIntelConfig cfg = ThreatIntelConfig.load();
        return new ThreatIntelDetector(new FileThreatIntelFeed(cfg, () -> T0), cfg);
    }

    @Test
    @DisplayName("traffic from a listed address raises TI-001 with the indicator's severity and the event's entities")
    void inboundMatch() {
        List<Alert> alerts = detector().process(tcp(T0, "192.0.2.77", "10.0.20.25", 22, true, false, 60));

        assertEquals(1, alerts.size());
        Alert a = alerts.get(0);
        assertAll(
                () -> assertEquals("TI-001", a.ruleId()),
                () -> assertEquals(Severity.CRITICAL, a.severity()),
                () -> assertEquals("192.0.2.77", a.entities().get("srcIp")),
                () -> assertEquals("10.0.20.25", a.entities().get("dstIp")),
                () -> assertTrue(a.description().contains("botnet")));
    }

    @Test
    @DisplayName("traffic to a listed address raises TI-002")
    void outboundMatch() {
        List<Alert> alerts = detector().process(tcp(T0, "10.0.20.25", "192.0.2.66", 443, true, false, 60));

        assertEquals(List.of("TI-002"), alerts.stream().map(Alert::ruleId).toList());
    }

    @Test
    @DisplayName("unlisted traffic raises nothing")
    void noMatch() {
        assertTrue(detector().process(tcp(T0, "10.0.20.25", "10.0.20.26", 80, true, false, 60)).isEmpty());
    }

    @Test
    @DisplayName("a scanner alerts once per cooldown, then again after it")
    void cooldown() {
        ThreatIntelDetector d = detector();
        int alerts = 0;
        for (int i = 0; i < 100; i++) {
            alerts += d.process(tcp(T0 + i * 100L, "192.0.2.66", "10.0.20.25", 1000 + i, true, false, 60)).size();
        }
        assertEquals(1, alerts);
        assertEquals(1, d.process(tcp(T0 + 61_000, "192.0.2.66", "10.0.20.25", 22, true, false, 60)).size());
    }

    @Test
    @DisplayName("the cooldown memory is bounded")
    void cooldownMemoryBounded() {
        ThreatIntelConfig cfg = new ThreatIntelConfig(true, "intel/default-feed.conf", "", 0, 10, 600, 2);
        ThreatIntelDetector d = new ThreatIntelDetector(new FileThreatIntelFeed(cfg, () -> T0), cfg);

        d.process(tcp(T0, "192.0.2.66", "10.0.20.25", 1, true, false, 60));
        d.process(tcp(T0, "192.0.2.77", "10.0.20.25", 1, true, false, 60));
        d.process(tcp(T0, "198.51.100.66", "10.0.20.25", 1, true, false, 60)); // evicts the oldest pair

        assertEquals(1, d.process(tcp(T0 + 1000, "192.0.2.66", "10.0.20.25", 2, true, false, 60)).size(),
                "the evicted pair alerts again");
    }
}
