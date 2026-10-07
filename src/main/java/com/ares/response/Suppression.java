package com.ares.response;

import java.util.Set;

/**
 * "This pattern was a false positive": automated response is withheld from incidents on {@code entityKey}
 * whose rules are all among {@code ruleIds}. An incident that gains a rule outside the set is a different
 * pattern and is no longer covered.
 *
 * @param entityKey  canonical entity key (e.g. {@code asset:ws-1}, {@code user:alice})
 * @param ruleIds    rules that were judged benign on that entity
 * @param incidentId the incident the report was made against
 * @param note       the operator's remark, possibly empty
 * @param createdAt  wall-clock time (ms) of the report
 * @param expiresAt  wall-clock time (ms) after which the suppression lapses
 */
public record Suppression(String entityKey,
                          Set<String> ruleIds,
                          String incidentId,
                          String note,
                          long createdAt,
                          long expiresAt) {

    public Suppression {
        ruleIds = Set.copyOf(ruleIds);
    }

    public boolean activeAt(long now) {
        return now < expiresAt;
    }
}
