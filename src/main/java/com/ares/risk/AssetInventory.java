package com.ares.risk;

import com.ares.network.NetworkTopologyGenerator.NetworkNode;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The known assets, keyed the way the attack graph names them ({@code asset:<id>}).
 */
public class AssetInventory {

    /**
     * @param id          asset id (the part after {@code asset:})
     * @param type        node type name ({@code SERVER}, {@code DATABASE}, ...)
     * @param criticality business criticality in [0, 1]
     */
    public record Asset(String id, String type, double criticality) {
    }

    private final Map<String, Asset> byKey = new HashMap<>();

    /** Registers an asset; a later registration of the same id replaces the earlier one. */
    public void register(Asset asset) {
        byKey.put("asset:" + asset.id(), asset);
    }

    /**
     * Builds the inventory from a topology produced by {@code NetworkTopologyGenerator.generateTopology()}.
     * A node's own {@code criticality} attribute wins; nodes without one get the per-type fallback.
     */
    public static AssetInventory fromTopology(Map<String, Object> topology, RiskConfig config) {
        AssetInventory inventory = new AssetInventory();
        Object nodes = topology.get("nodes");
        if (nodes instanceof List<?>) {
            for (Object o : (List<?>) nodes) {
                if (o instanceof NetworkNode) {
                    NetworkNode n = (NetworkNode) o;
                    String type = n.getType().name();
                    Object c = n.getAttributes().get("criticality");
                    double criticality = c instanceof Number
                            ? Math.max(0, Math.min(1, ((Number) c).doubleValue()))
                            : config.criticalityForType(type);
                    inventory.register(new Asset(n.getId(), type, criticality));
                }
            }
        }
        return inventory;
    }

    /** @param entityKey a canonical entity key such as {@code asset:srv-01} or {@code ip:1.2.3.4} */
    public Optional<Asset> find(String entityKey) {
        return Optional.ofNullable(byKey.get(entityKey));
    }

    public int size() {
        return byKey.size();
    }
}
