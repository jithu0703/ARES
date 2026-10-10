package com.ares.deception;

import com.ares.network.NetworkTopologyGenerator.NetworkSegment;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Typed view of the {@code ares.deception.*} configuration subtree.
 *
 * @param enabled         false adds no decoys and removes the decoy detector
 * @param criticality     business criticality given to decoys (they hold nothing of value)
 * @param cooldownSeconds one alert per rule, visitor and decoy per this long (event time)
 * @param maxTracked      bound on remembered (rule, visitor, decoy) triples for the cooldown
 * @param decoys          the decoy machines to plant in the topology
 */
public record DeceptionConfig(boolean enabled,
                              double criticality,
                              long cooldownSeconds,
                              int maxTracked,
                              List<Decoy> decoys) {

    /**
     * A decoy machine: it looks like a server but nothing legitimate ever talks to it.
     *
     * @param id       node id
     * @param hostname host name it advertises
     * @param segment  network segment it sits in
     * @param ip       its address (an unused one in that segment)
     */
    public record Decoy(String id, String hostname, NetworkSegment segment, String ip) {
        public Decoy {
            if (id == null || id.isBlank() || hostname == null || hostname.isBlank() || ip == null || ip.isBlank()
                    || segment == null) {
                throw new IllegalArgumentException("Invalid ares.deception config: a decoy needs id, hostname, segment and ip");
            }
        }
    }

    public DeceptionConfig {
        decoys = List.copyOf(decoys);
        require(criticality >= 0 && criticality <= 1, "criticality must be in [0, 1]");
        require(cooldownSeconds >= 0, "cooldownSeconds must not be negative");
        require(maxTracked > 0, "maxTracked must be positive");
        Set<String> ids = new HashSet<>();
        Set<String> ips = new HashSet<>();
        for (Decoy d : decoys) {
            require(ids.add(d.id()), "duplicate decoy id " + d.id());
            require(ips.add(d.ip()), "duplicate decoy ip " + d.ip());
        }
    }

    /** Loads from the default application configuration. */
    public static DeceptionConfig load() {
        return from(ConfigFactory.load());
    }

    /** @param root a config containing the {@code ares.deception} subtree */
    public static DeceptionConfig from(Config root) {
        Config c = root.getConfig("ares.deception");
        List<Decoy> decoys = new ArrayList<>();
        for (Config d : c.getConfigList("decoys")) {
            NetworkSegment segment;
            try {
                segment = NetworkSegment.valueOf(d.getString("segment").trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(
                        "Invalid ares.deception config: unknown segment '" + d.getString("segment") + "'", e);
            }
            decoys.add(new Decoy(d.getString("id"), d.getString("hostname"), segment, d.getString("ip")));
        }
        return new DeceptionConfig(c.getBoolean("enabled"), c.getDouble("criticality"),
                c.getLong("cooldownSeconds"), c.getInt("maxTracked"), decoys);
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException("Invalid ares.deception config: " + message);
        }
    }
}
