package com.ares.detection.correlation;

import com.ares.network.NetworkTopologyGenerator.NetworkNode;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Maps the raw identifiers that appear on alerts (IP addresses, host names, user names) onto canonical
 * entity keys, so that alerts about "10.0.20.15", "app-srv-03" and "APP-SRV-03.corp.local" are recognised
 * as concerning the same machine.
 *
 * <p>Known assets (registered directly or from a generated topology) resolve to {@code asset:<id>}.
 * Unknown identifiers keep a typed key: {@code ip:<addr>}, {@code host:<name>}, {@code user:<name>}.
 * Only {@link #LINK_KEYS} take part in resolution: {@code dstIp} is deliberately excluded, because linking
 * on the victim side would merge every alert that merely touched a busy server (DNS, file shares).
 *
 * <p>Thread-safe; registration may happen while alerts are being resolved.
 */
public class EntityResolver {

    /** Alert entity attributes that can link alerts into one incident. */
    public static final List<String> LINK_KEYS = List.of("srcIp", "host", "user");

    private final Map<String, String> assetByIp = new ConcurrentHashMap<>();
    private final Map<String, String> assetByHost = new ConcurrentHashMap<>();

    /** Registers an asset under its IP address and/or host name (either may be null). */
    public void register(String assetId, String hostname, String ip) {
        if (assetId == null || assetId.isBlank()) {
            throw new IllegalArgumentException("assetId must not be blank");
        }
        if (ip != null && !ip.isBlank()) {
            assetByIp.put(ip.trim(), assetId);
        }
        if (hostname != null && !hostname.isBlank()) {
            assetByHost.put(normalizeHost(hostname), assetId);
        }
    }

    /** Registers every node of a topology produced by {@code NetworkTopologyGenerator.generateTopology()}. */
    public static EntityResolver fromTopology(Map<String, Object> topology) {
        EntityResolver resolver = new EntityResolver();
        Object nodes = topology.get("nodes");
        if (nodes instanceof List<?>) {
            for (Object o : (List<?>) nodes) {
                if (o instanceof NetworkNode) {
                    NetworkNode n = (NetworkNode) o;
                    resolver.register(n.getId(), n.getHostname(), n.getIpAddress());
                }
            }
        }
        return resolver;
    }

    /**
     * @param entities alert entity attributes (srcIp, dstIp, user, host)
     * @return canonical keys for the linkable attributes present, in {@link #LINK_KEYS} order
     */
    public Set<String> resolve(Map<String, String> entities) {
        Set<String> keys = new LinkedHashSet<>();
        for (String attribute : LINK_KEYS) {
            String key = resolveAttribute(attribute, entities.get(attribute));
            if (key != null) {
                keys.add(key);
            }
        }
        return keys;
    }

    /**
     * Resolves one attribute value to its canonical key.
     *
     * @param attribute one of {@code srcIp}, {@code dstIp}, {@code host}, {@code user}
     * @return the key, or null when the value is blank or the attribute is not an entity attribute
     */
    public String resolveAttribute(String attribute, String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        switch (attribute) {
            case "srcIp":
            case "dstIp": {
                String ip = raw.trim();
                String asset = assetByIp.get(ip);
                return asset != null ? "asset:" + asset : "ip:" + ip;
            }
            case "host": {
                String host = normalizeHost(raw);
                String asset = assetByHost.get(host);
                return asset != null ? "asset:" + asset : "host:" + host;
            }
            case "user":
                return "user:" + normalizeUser(raw);
            default:
                return null;
        }
    }

    /** Lower-cases and drops the domain suffix: {@code APP-01.corp.local} becomes {@code app-01}. */
    static String normalizeHost(String host) {
        String h = host.trim().toLowerCase(Locale.ROOT);
        int dot = h.indexOf('.');
        return dot > 0 ? h.substring(0, dot) : h;
    }

    /** Lower-cases and drops the domain: {@code CORP\Alice} and {@code alice@corp.local} become {@code alice}. */
    static String normalizeUser(String user) {
        String u = user.trim().toLowerCase(Locale.ROOT);
        int slash = u.lastIndexOf('\\');
        if (slash >= 0) {
            u = u.substring(slash + 1);
        }
        int at = u.indexOf('@');
        return at > 0 ? u.substring(0, at) : u;
    }
}
