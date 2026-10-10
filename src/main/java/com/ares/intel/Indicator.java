package com.ares.intel;

import com.ares.detection.Severity;

import java.util.Objects;

/**
 * One threat-intelligence indicator: an IP address known to be hostile.
 *
 * @param ip          the address, in the text form events carry
 * @param severity    how serious contact with it is
 * @param source      which feed or list it came from
 * @param description why it is listed
 */
public record Indicator(String ip, Severity severity, String source, String description) {

    public Indicator {
        Objects.requireNonNull(ip, "ip");
        Objects.requireNonNull(severity, "severity");
        source = source == null ? "feed" : source;
        description = description == null ? "" : description;
    }
}
