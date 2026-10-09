package com.ares.dashboard.ui;

import com.ares.dashboard.DashboardContext;
import javafx.application.Application;
import javafx.application.Platform;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Starts the JavaFX dashboard from a plain class. {@code Main} must not extend {@link Application}: launched
 * from the class path (as in the shaded JAR), such a main class fails with "JavaFX runtime components are
 * missing", while launching through a helper works. The FX toolkit runs on its own threads; a failure to start
 * it (no display, missing natives) is logged and ARES carries on headless.
 */
public final class DashboardLauncher {

    private static final Logger logger = LoggerFactory.getLogger(DashboardLauncher.class);

    private static volatile DashboardContext context;

    private DashboardLauncher() {
    }

    /** Opens the dashboard window and returns at once. May be called once per JVM (a JavaFX restriction). */
    public static synchronized void start(DashboardContext ctx) {
        if (context != null) {
            throw new IllegalStateException("The dashboard has already been started");
        }
        context = ctx;
        Thread t = new Thread(() -> {
            try {
                Application.launch(DashboardApp.class);
            } catch (RuntimeException | LinkageError e) {
                logger.error("Dashboard could not start, continuing without it: {}", e.getMessage(), e);
            }
        }, "javafx-launcher");
        t.setDaemon(true);
        t.start();
    }

    /** Closes the window if the dashboard was started; safe to call from any thread, more than once. */
    public static void stop() {
        if (context != null) {
            Platform.exit();
        }
    }

    static DashboardContext context() {
        DashboardContext ctx = context;
        if (ctx == null) {
            throw new IllegalStateException("DashboardApp must be started through DashboardLauncher.start");
        }
        return ctx;
    }
}
