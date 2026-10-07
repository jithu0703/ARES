package com.ares.risk;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CvssScoreTest {

    @ParameterizedTest(name = "{0} = {1}")
    @CsvSource({
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, 9.8",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H, 10.0",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N, 6.1",
            "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H, 7.8",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N, 6.5",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L, 7.3",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N, 0.0"})
    @DisplayName("reproduces published CVSS v3.1 base scores")
    void knownVectors(String vector, double expected) {
        assertEquals(expected, CvssScore.fromVector(vector).base(), 1e-9);
    }

    @Test
    @DisplayName("the version prefix is optional and v3.0 is accepted")
    void prefixOptional() {
        assertAll(
                () -> assertEquals(9.8, CvssScore.fromVector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").base()),
                () -> assertEquals(9.8, CvssScore.fromVector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").base()));
    }

    @Test
    @DisplayName("roundUp returns the smallest one-decimal value not below the input")
    void roundUpFollowsSpec() {
        assertAll(
                () -> assertEquals(4.0, CvssScore.roundUp(4.0)),
                () -> assertEquals(3.9, CvssScore.roundUp(3.9000001), "float noise below 5 decimals is ignored"),
                () -> assertEquals(4.0, CvssScore.roundUp(3.90001)),
                () -> assertEquals(4.1, CvssScore.roundUp(4.02)),
                () -> assertEquals(10.0, CvssScore.roundUp(9.99)));
    }

    @Test
    @DisplayName("malformed vectors are rejected with a message naming the problem")
    void malformedRejected() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class, () -> CvssScore.fromVector(null)),
                () -> assertThrows(IllegalArgumentException.class, () -> CvssScore.fromVector(" ")),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> CvssScore.fromVector("CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> CvssScore.fromVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> CvssScore.fromVector("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> CvssScore.fromVector("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> CvssScore.fromVector("CVSS:3.1/AVN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")));
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> CvssScore.fromVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"));
        assertTrue(ex.getMessage().contains("A"), ex.getMessage());
    }

    @Test
    @DisplayName("scores outside 0-10 are rejected and ratings follow the spec bands")
    void rangeAndRating() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class, () -> CvssScore.of(10.1)),
                () -> assertThrows(IllegalArgumentException.class, () -> CvssScore.of(-0.1)),
                () -> assertEquals("NONE", CvssScore.of(0).rating()),
                () -> assertEquals("LOW", CvssScore.of(3.9).rating()),
                () -> assertEquals("MEDIUM", CvssScore.of(4.0).rating()),
                () -> assertEquals("HIGH", CvssScore.of(7.0).rating()),
                () -> assertEquals("CRITICAL", CvssScore.of(9.0).rating()),
                () -> assertEquals(0.98, CvssScore.of(9.8).normalized(), 1e-9));
    }
}
