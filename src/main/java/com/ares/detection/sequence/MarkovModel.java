package com.ares.detection.sequence;

import java.util.HashMap;
import java.util.Map;

/**
 * A first-order Markov chain over event symbols, learned online. It answers one question: how surprising is it that
 * {@code next} followed {@code prev}? The surprisal is {@code -log2 P(next | prev)} with additive smoothing spread over
 * every symbol the model could hold ({@code maxSymbols}), so a transition never seen before costs about
 * {@code log2(maxSymbols)} bits and a habitual one costs almost none. (Smoothing over only the symbols seen so far
 * would make a brand-new symbol look ordinary.)
 *
 * <p>Symbols are bounded: after {@code maxSymbols} distinct ones, newcomers share the {@value #OVERFLOW} symbol, which
 * keeps memory fixed however varied the input. Not thread-safe.
 */
final class MarkovModel {

    static final String OVERFLOW = "<other>";

    private final double smoothing;
    private final int maxSymbols;
    private final Map<String, Map<String, Double>> transitions = new HashMap<>();
    private final Map<String, Double> outgoing = new HashMap<>();
    private final Map<String, Boolean> symbols = new HashMap<>();
    private double learned;

    MarkovModel(double smoothing, int maxSymbols) {
        this.smoothing = smoothing;
        this.maxSymbols = maxSymbols;
    }

    /** @return the symbol to use for {@code raw}: itself while there is room for it, otherwise the overflow symbol */
    String intern(String raw) {
        if (symbols.containsKey(raw)) {
            return raw;
        }
        if (symbols.size() < maxSymbols - 1) {
            symbols.put(raw, Boolean.TRUE);
            return raw;
        }
        symbols.putIfAbsent(OVERFLOW, Boolean.TRUE);
        return OVERFLOW;
    }

    /** @return {@code -log2 P(next | prev)}, in bits */
    double surprisal(String prev, String next) {
        double from = outgoing.getOrDefault(prev, 0.0);
        double count = transitions.getOrDefault(prev, Map.of()).getOrDefault(next, 0.0);
        double p = (count + smoothing) / (from + smoothing * maxSymbols);
        return -Math.log(p) / Math.log(2);
    }

    /** Learns one observed transition with the given weight (1 for a full observation). */
    void learn(String prev, String next, double weight) {
        if (weight <= 0) {
            return;
        }
        transitions.computeIfAbsent(prev, k -> new HashMap<>()).merge(next, weight, Double::sum);
        outgoing.merge(prev, weight, Double::sum);
        learned += weight;
    }

    /** @return the total weight of the transitions learned so far */
    double learned() {
        return learned;
    }

    int symbolCount() {
        return symbols.size();
    }
}
