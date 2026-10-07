package com.ares.response;

import com.ares.detection.correlation.Incident;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * The false-positive feedback loop. When an operator reports an incident as a false positive, this service
 *
 * <ol>
 *   <li>rolls back whatever response the incident triggered and stops further response to it, and</li>
 *   <li>remembers the pattern (each entity of the incident, with the rules that fired) so the same pattern
 *       does not trigger automated response again until the suppression expires.</li>
 * </ol>
 *
 * It registers itself as a {@link ResponseGuard} of the orchestrator, so a suppressed incident is audited as
 * held back rather than silently ignored. Detection and risk scoring are unaffected: only the automated
 * response is withheld. Thread-safe.
 */
public class FeedbackService implements ResponseGuard {

    private static final Logger logger = LoggerFactory.getLogger(FeedbackService.class);

    /** Start of the reason recorded on every rollback this service causes; reports use it to spot false positives. */
    public static final String FALSE_POSITIVE_REASON = "reported as false positive";

    /**
     * @param incidentId  the incident reported
     * @param rolledBack  audit records of the rollback
     * @param suppressions the suppressions now in force for the incident's entities
     */
    public record Result(String incidentId, List<ResponseRecord> rolledBack, List<Suppression> suppressions) {
    }

    private final ResponseOrchestrator orchestrator;
    private final FeedbackConfig config;
    private final LongSupplier clock;
    private final Map<String, Suppression> byEntity = new LinkedHashMap<>(); // oldest first; guarded by this

    /** Creates the service and registers it as a guard of the orchestrator. */
    public FeedbackService(ResponseOrchestrator orchestrator, FeedbackConfig config, LongSupplier clock) {
        this.orchestrator = orchestrator;
        this.config = config;
        this.clock = clock;
        orchestrator.addGuard(this);
    }

    /**
     * Reports the incident as a false positive.
     *
     * @param note optional remark kept with the suppression
     * @throws IllegalArgumentException if the orchestrator never saw or no longer remembers the incident
     */
    public Result markFalsePositive(String incidentId, String note) {
        Incident incident = orchestrator.incidentOf(incidentId).orElseThrow(() -> new IllegalArgumentException(
                "Unknown incident (never seen by the response engine, or already forgotten): " + incidentId));
        return markFalsePositive(incident, note);
    }

    /** Reports the incident as a false positive; usable for incidents the orchestrator has not seen. */
    public Result markFalsePositive(Incident incident, String note) {
        List<ResponseRecord> rolledBack = orchestrator.rollback(incident.incidentId(),
                FALSE_POSITIVE_REASON + (note == null || note.isBlank() ? "" : ": " + note));
        long now = clock.getAsLong();
        List<Suppression> created = new ArrayList<>();
        synchronized (this) {
            purgeExpired(now);
            for (String entity : incident.entityKeys()) {
                Set<String> rules = new LinkedHashSet<>(incident.ruleIds());
                Suppression old = byEntity.remove(entity); // re-insert so the oldest is evicted first
                if (old != null) {
                    rules.addAll(old.ruleIds());
                }
                Suppression s = new Suppression(entity, rules, incident.incidentId(), note == null ? "" : note, now,
                        now + config.suppressionSeconds() * 1000);
                byEntity.put(entity, s);
                created.add(s);
            }
            while (byEntity.size() > config.maxSuppressions()) {
                byEntity.remove(byEntity.keySet().iterator().next());
            }
        }
        logger.info("False positive reported for incident {}: {} suppression(s) for {}s", incident.incidentId(),
                created.size(), config.suppressionSeconds());
        return new Result(incident.incidentId(), rolledBack, created);
    }

    @Override
    public synchronized Optional<String> veto(Incident incident, ResponseContext context) {
        long now = clock.getAsLong();
        for (String entity : incident.entityKeys()) {
            Suppression s = byEntity.get(entity);
            if (s != null && s.activeAt(now) && s.ruleIds().containsAll(incident.ruleIds())) {
                return Optional.of("matches a false positive reported on incident " + s.incidentId() + " ("
                        + entity + ")");
            }
        }
        return Optional.empty();
    }

    /** Lifts the suppression on an entity. @return true if there was one in force */
    public synchronized boolean unsuppress(String entityKey) {
        Suppression s = byEntity.remove(entityKey);
        return s != null && s.activeAt(clock.getAsLong());
    }

    /** @return the suppressions in force, oldest first */
    public synchronized List<Suppression> suppressions() {
        purgeExpired(clock.getAsLong());
        return new ArrayList<>(byEntity.values());
    }

    private void purgeExpired(long now) {
        byEntity.values().removeIf(s -> !s.activeAt(now));
    }
}
