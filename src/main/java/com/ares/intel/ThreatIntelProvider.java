package com.ares.intel;

import java.util.Optional;

/**
 * A source of threat-intelligence indicators. Lookups run on the detection thread for every event, so they must be
 * fast and must never block on I/O or resolve names.
 */
public interface ThreatIntelProvider {

    /** @return the indicator listing {@code ip}, if any */
    Optional<Indicator> lookup(String ip);

    /** @return how many indicators are currently loaded */
    int size();
}
