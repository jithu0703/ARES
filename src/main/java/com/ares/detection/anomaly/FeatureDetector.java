package com.ares.detection.anomaly;

import com.ares.detection.Alert;

import java.util.List;

/**
 * An anomaly algorithm that scores closed {@link FeatureVector} windows. Implementations keep their own
 * baselines, are not thread-safe, and learn from the vectors they are shown.
 */
public interface FeatureDetector {

    /** Short stable name used as {@link Alert#detector()}. */
    String name();

    /** @return alerts for this window, possibly empty, never null */
    List<Alert> evaluate(FeatureVector vector);
}
