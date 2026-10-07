package com.ares.response;

import com.ares.detection.correlation.Incident;

import java.util.Optional;

/**
 * A veto over automated response, consulted before any action of an incident runs. The false-positive
 * feedback mechanism is one; others (maintenance windows, change freezes) fit the same shape.
 */
@FunctionalInterface
public interface ResponseGuard {

    /** @return the reason to hold back all response to this incident, or empty to let it proceed */
    Optional<String> veto(Incident incident, ResponseContext context);
}
