package com.ares.integration;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the packaged uber-JAR with the scripted intrusion and checks it starts, detects, responds and exits cleanly.
 * Opt-in ({@code mvn verify -Psmoke}); it needs {@code target/*-shaded.jar}, which only exists after packaging.
 */
@Tag("smoke")
class PackagedJarSmokeTest {

    @TempDir
    Path workDir;

    private static Path shadedJar() throws IOException {
        try (Stream<Path> files = Files.list(Path.of("target"))) {
            return files.filter(p -> p.getFileName().toString().endsWith("-shaded.jar")).findFirst()
                    .orElseThrow(() -> new AssertionError("no shaded JAR in target/; run `mvn verify -Psmoke`"))
                    .toAbsolutePath();
        }
    }

    @Test
    void demoRunsAndExitsCleanly() throws Exception {
        Path jar = shadedJar();
        Path java = Path.of(System.getProperty("java.home"), "bin", "java");
        Path out = workDir.resolve("out.txt");
        Process p = new ProcessBuilder(java.toString(), "-jar", jar.toString(), "--demo", "--run-seconds", "16")
                .directory(workDir.toFile()).redirectErrorStream(true).redirectOutput(out.toFile()).start();

        boolean finished = p.waitFor(90, TimeUnit.SECONDS);
        if (!finished) {
            p.destroyForcibly();
        }
        String log = Files.readString(out, StandardCharsets.UTF_8);

        assertTrue(finished, "the JAR did not exit in time:\n" + log);
        assertEquals(0, p.exitValue(), log);
        for (String expected : List.of("ARES initialization complete", "DEMO 1/5", "INCIDENT", "RESPONSE EXECUTED")) {
            assertTrue(log.contains(expected), "missing '" + expected + "' in:\n" + log);
        }
    }
}
