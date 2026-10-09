package com.ares.dashboard.view;

import com.ares.dashboard.view.TopologyViewModel.Health;
import com.ares.detection.Severity;
import com.ares.graph.AttackStage;
import com.ares.response.ResponseRecord.Status;
import com.ares.risk.RiskLevel;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PaletteTest {

    private static final String HEX = "#[0-9a-f]{6}";

    private static <E extends Enum<E>> Set<String> colours(E[] values, Function<E, String> f) {
        Set<String> out = new HashSet<>();
        for (E e : values) {
            String c = f.apply(e);
            assertTrue(c.matches(HEX), e + " -> " + c);
            out.add(c);
        }
        return out;
    }

    @Test
    void everyValueHasAValidColour() {
        colours(Health.values(), Palette::health);
        colours(Severity.values(), Palette::severity);
        colours(RiskLevel.values(), Palette::level);
        colours(AttackStage.values(), Palette::stage);
        colours(Status.values(), Palette::status);
    }

    @Test
    void graduatedScalesUseDistinctColours() {
        assertEquals(Health.values().length, colours(Health.values(), Palette::health).size());
        assertEquals(Severity.values().length, colours(Severity.values(), Palette::severity).size());
        assertEquals(AttackStage.values().length, colours(AttackStage.values(), Palette::stage).size());
    }

    @Test
    void severityLevelAndHealthShareOneRamp() {
        for (RiskLevel l : RiskLevel.values()) {
            assertEquals(Palette.level(l), Palette.severity(Severity.valueOf(l.name())));
            assertEquals(Palette.level(l), Palette.health(TopologyViewModel.healthOf(l)));
        }
        assertEquals(Palette.MUTED, Palette.level(null));
    }

    @Test
    void failuresStandOutFromRoutineOutcomes() {
        assertEquals(Palette.status(Status.FAILED), Palette.status(Status.ROLLBACK_FAILED));
        assertTrue(Arrays.stream(new Status[]{Status.EXECUTED, Status.PENDING_APPROVAL, Status.ROLLED_BACK})
                .map(Palette::status).noneMatch(Palette.status(Status.FAILED)::equals));
    }
}
