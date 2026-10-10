package com.ares.intel;

import com.ares.detection.Severity;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigException;
import com.typesafe.config.ConfigFactory;
import com.typesafe.config.ConfigObject;
import com.typesafe.config.ConfigValue;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/**
 * An offline indicator feed read from a HOCON file or classpath resource:
 *
 * <pre>
 * indicators = [
 *   { ip = "192.0.2.66", severity = HIGH, source = "my-feed", description = "known scanner" }
 * ]
 * </pre>
 *
 * Nothing is fetched over the network. A file feed is re-read when its modification time changes (checked at most
 * every {@code reloadSeconds}, from the lookup itself, so no extra thread is needed); a feed that fails to load keeps
 * the previous indicators. Entries that are not IP literals are skipped with a warning, and names are never resolved.
 *
 * <p>Thread-safe: lookups read an immutable snapshot.
 */
public final class FileThreatIntelFeed implements ThreatIntelProvider {

    private static final Logger logger = LoggerFactory.getLogger(FileThreatIntelFeed.class);
    private static final Pattern IPV4 = Pattern.compile("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})");
    private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F:.]{2,45}");

    private final ThreatIntelConfig config;
    private final LongSupplier clock;
    private final File file; // null for a classpath resource

    private volatile Map<String, Indicator> indicators = Map.of();
    private volatile long lastCheck;
    private volatile long lastModified = -1;

    /** @throws IllegalArgumentException if the feed cannot be loaded the first time */
    public FileThreatIntelFeed(ThreatIntelConfig config, LongSupplier clock) {
        this.config = config;
        this.clock = clock;
        this.file = config.path().isBlank() ? null : new File(config.path());
        this.indicators = load();
        this.lastCheck = clock.getAsLong();
        this.lastModified = file == null ? -1 : file.lastModified();
        logger.info("Threat intelligence feed loaded: {} indicators", indicators.size());
    }

    @Override
    public Optional<Indicator> lookup(String ip) {
        if (ip == null) {
            return Optional.empty();
        }
        maybeReload();
        Map<String, Indicator> snapshot = indicators;
        Indicator hit = snapshot.get(ip);
        if (hit == null && ip.indexOf(':') >= 0) {
            String canonical = normalize(ip.trim());
            hit = canonical == null ? null : snapshot.get(canonical);
        }
        return Optional.ofNullable(hit);
    }

    @Override
    public int size() {
        return indicators.size();
    }

    private void maybeReload() {
        if (file == null || config.reloadSeconds() == 0) {
            return;
        }
        long now = clock.getAsLong();
        if (now - lastCheck < config.reloadSeconds() * 1000L) {
            return;
        }
        lastCheck = now;
        long modified = file.lastModified();
        if (modified == lastModified) {
            return;
        }
        try {
            indicators = load();
            lastModified = modified;
            logger.info("Threat intelligence feed reloaded: {} indicators", indicators.size());
        } catch (RuntimeException e) {
            lastModified = modified; // do not retry the same broken file on every check
            logger.error("Threat intelligence reload failed; keeping the previous {} indicators: {}",
                    indicators.size(), e.getMessage());
        }
    }

    private Map<String, Indicator> load() {
        Config parsed;
        try {
            parsed = file != null ? ConfigFactory.parseFile(file).resolve()
                    : ConfigFactory.parseResources(config.resource()).resolve();
        } catch (ConfigException e) {
            throw new IllegalArgumentException("Cannot read threat intelligence feed " + origin() + ": " + e.getMessage(), e);
        }
        if (!parsed.hasPath("indicators")) {
            throw new IllegalArgumentException("Threat intelligence feed " + origin() + " has no 'indicators' list");
        }
        var list = parsed.getList("indicators");
        if (list.size() > config.maxIndicators()) {
            throw new IllegalArgumentException("Threat intelligence feed " + origin() + " lists " + list.size()
                    + " indicators, more than the limit of " + config.maxIndicators());
        }
        Map<String, Indicator> out = new HashMap<>();
        for (ConfigValue v : list) {
            try {
                Config c = ((ConfigObject) v).toConfig();
                String ip = normalize(c.getString("ip").trim());
                if (ip == null) {
                    logger.warn("Threat intelligence entry skipped: '{}' is not an IP address", c.getString("ip"));
                    continue;
                }
                out.put(ip, new Indicator(ip,
                        c.hasPath("severity") ? Severity.parse(c.getString("severity")) : Severity.HIGH,
                        c.hasPath("source") ? c.getString("source") : "feed",
                        c.hasPath("description") ? c.getString("description") : ""));
            } catch (RuntimeException e) {
                logger.warn("Threat intelligence entry skipped: {}", e.getMessage());
            }
        }
        return Map.copyOf(out);
    }

    private String origin() {
        return file != null ? file.getPath() : config.resource();
    }

    /** @return the canonical text of an IP literal, or null for anything else (names, junk) */
    static String normalize(String s) {
        var m = IPV4.matcher(s);
        if (m.matches()) {
            StringBuilder sb = new StringBuilder();
            for (int i = 1; i <= 4; i++) {
                int part = Integer.parseInt(m.group(i));
                if (part > 255) {
                    return null;
                }
                sb.append(i > 1 ? "." : "").append(part);
            }
            return sb.toString();
        }
        if (s.indexOf(':') >= 0 && IPV6.matcher(s).matches()) {
            try {
                return InetAddress.getByName(s).getHostAddress(); // a literal with ':' triggers no lookup
            } catch (UnknownHostException e) {
                return null;
            }
        }
        return null;
    }
}
