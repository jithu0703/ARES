package com.ares.detection;

import com.ares.event.NormalizationService.NormalizedEvent;

import java.util.List;

/**
 * A detection component that consumes normalized events one at a time.
 * Implementations are stateful and NOT thread-safe: they are meant to be driven from a single
 * thread or actor.
 */
public interface Detector {

    /** Short stable name used as {@link Alert#detector()}. */
    String name();

    /**
     * Processes one event.
     *
     * @return alerts triggered by this event, possibly empty, never null
     */
    List<Alert> process(NormalizedEvent event);
}
