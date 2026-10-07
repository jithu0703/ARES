package com.ares.detection;

import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Pulls the entity-bearing attributes out of a normalized event. */
public final class EventEntities {

    /** Attribute names that identify an entity, in resolution priority order. */
    public static final List<String> KEYS = List.of("srcIp", "dstIp", "user", "host");

    private EventEntities() {
    }

    /** @return the non-blank entity attributes present on the event, in {@link #KEYS} order */
    public static Map<String, String> of(NormalizedEvent event) {
        Map<String, String> entities = new LinkedHashMap<>();
        for (String key : KEYS) {
            Object value = event.getAttributes().get(key);
            if (value != null && !value.toString().isBlank()) {
                entities.put(key, value.toString());
            }
        }
        return entities;
    }
}
