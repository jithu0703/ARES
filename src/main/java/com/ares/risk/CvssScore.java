package com.ares.risk;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * A CVSS v3.x base score in the range 0.0 to 10.0.
 *
 * @param base the base score
 */
public record CvssScore(double base) {

    public CvssScore {
        if (!(base >= 0 && base <= 10)) {
            throw new IllegalArgumentException("CVSS base score must be in [0, 10]: " + base);
        }
    }

    public static CvssScore of(double base) {
        return new CvssScore(base);
    }

    /** @return the score normalised to [0, 1] */
    public double normalized() {
        return base / 10.0;
    }

    /** @return the qualitative rating: NONE, LOW, MEDIUM, HIGH or CRITICAL */
    public String rating() {
        if (base == 0) {
            return "NONE";
        }
        if (base < 4.0) {
            return "LOW";
        }
        if (base < 7.0) {
            return "MEDIUM";
        }
        return base < 9.0 ? "HIGH" : "CRITICAL";
    }

    /**
     * Computes the base score of a CVSS v3.0/v3.1 vector such as
     * {@code CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H} using the specification's formulas. The
     * {@code CVSS:3.x/} prefix is optional; temporal and environmental metrics are ignored.
     *
     * @throws IllegalArgumentException if a base metric is missing, repeated or has an invalid value
     */
    public static CvssScore fromVector(String vector) {
        if (vector == null || vector.isBlank()) {
            throw new IllegalArgumentException("CVSS vector must not be blank");
        }
        Map<String, String> m = new HashMap<>();
        for (String part : vector.trim().split("/")) {
            if (part.startsWith("CVSS:")) {
                String version = part.substring("CVSS:".length());
                if (!version.equals("3.0") && !version.equals("3.1")) {
                    throw new IllegalArgumentException("Unsupported CVSS version in '" + vector + "'");
                }
                continue;
            }
            int colon = part.indexOf(':');
            if (colon <= 0 || colon == part.length() - 1) {
                throw new IllegalArgumentException("Malformed CVSS metric '" + part + "' in '" + vector + "'");
            }
            if (m.put(part.substring(0, colon).toUpperCase(Locale.ROOT),
                    part.substring(colon + 1).toUpperCase(Locale.ROOT)) != null) {
                throw new IllegalArgumentException("Repeated CVSS metric '" + part + "' in '" + vector + "'");
            }
        }

        boolean scopeChanged = pick(m, "S", vector, "U", "C").equals("C");
        double av = weight(m, "AV", vector, "N", 0.85, "A", 0.62, "L", 0.55, "P", 0.2);
        double ac = weight(m, "AC", vector, "L", 0.77, "H", 0.44);
        double pr = scopeChanged
                ? weight(m, "PR", vector, "N", 0.85, "L", 0.68, "H", 0.5)
                : weight(m, "PR", vector, "N", 0.85, "L", 0.62, "H", 0.27);
        double ui = weight(m, "UI", vector, "N", 0.85, "R", 0.62);
        double c = weight(m, "C", vector, "H", 0.56, "L", 0.22, "N", 0.0);
        double i = weight(m, "I", vector, "H", 0.56, "L", 0.22, "N", 0.0);
        double a = weight(m, "A", vector, "H", 0.56, "L", 0.22, "N", 0.0);

        double iss = 1 - (1 - c) * (1 - i) * (1 - a);
        double impact = scopeChanged
                ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
                : 6.42 * iss;
        if (impact <= 0) {
            return new CvssScore(0);
        }
        double exploitability = 8.22 * av * ac * pr * ui;
        double raw = scopeChanged ? 1.08 * (impact + exploitability) : impact + exploitability;
        return new CvssScore(roundUp(Math.min(raw, 10)));
    }

    /** Roundup from CVSS v3.1 appendix A: smallest number with one decimal that is >= the input. */
    static double roundUp(double input) {
        long scaled = Math.round(input * 100_000);
        if (scaled % 10_000 == 0) {
            return scaled / 100_000.0;
        }
        return (Math.floor(scaled / 10_000.0) + 1) / 10.0;
    }

    private static String pick(Map<String, String> m, String key, String vector, String... allowed) {
        String v = m.get(key);
        if (v == null) {
            throw new IllegalArgumentException("Missing CVSS metric " + key + " in '" + vector + "'");
        }
        for (String a : allowed) {
            if (a.equals(v)) {
                return v;
            }
        }
        throw new IllegalArgumentException("Invalid value '" + v + "' for CVSS metric " + key + " in '" + vector + "'");
    }

    /** @param valueWeightPairs alternating metric value and weight */
    private static double weight(Map<String, String> m, String key, String vector, Object... valueWeightPairs) {
        String[] allowed = new String[valueWeightPairs.length / 2];
        for (int i = 0; i < allowed.length; i++) {
            allowed[i] = (String) valueWeightPairs[2 * i];
        }
        String v = pick(m, key, vector, allowed);
        for (int i = 0; i < allowed.length; i++) {
            if (allowed[i].equals(v)) {
                return (Double) valueWeightPairs[2 * i + 1];
            }
        }
        throw new IllegalStateException();
    }
}
