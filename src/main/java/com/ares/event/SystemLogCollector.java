package com.ares.event;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Collects system logs from Windows Event Log and Syslog sources.
 * For demonstration purposes, this implementation simulates log collection.
 * In a production environment, this would integrate with actual OS logging APIs.
 */
public class SystemLogCollector implements Runnable {

    private static final Logger logger = LoggerFactory.getLogger(SystemLogCollector.class);
    private final Config config;
    private final BlockingQueue<LogEvent> logQueue;
    private static final String[] WINDOWS_HOSTS = {"dc-01", "ws-user-01", "ws-user-02", "app-server-01", "db-server-01"};
    private static final String[] USERS = {"alice", "bob", "carol", "dave", "svc-backup", "administrator"};

    private volatile boolean running = false;
    private Thread collectionThread;

    public SystemLogCollector() {
        this.config = ConfigFactory.load();
        this.logQueue = new ArrayBlockingQueue<>(10000);
    }

    @Override
    public void run() {
        running = true;
        logger.info("Starting system log collection");

        boolean winLogEnabled = config.getBoolean("ares.event.collection.log.windowsEventLogEnabled");
        boolean syslogEnabled = config.getBoolean("ares.event.collection.log.syslogEnabled");
        long pollInterval = config.getLong("ares.event.collection.log.pollIntervalMs");

        if (winLogEnabled) {
            logger.info("Windows Event Log collection enabled");
        }
        if (syslogEnabled) {
            int syslogPort = config.getInt("ares.event.collection.log.syslogPort");
            logger.info("Syslog collection enabled on port {}", syslogPort);
        }

        while (running) {
            try {
                // Simulate collecting logs from various sources
                if (winLogEnabled) {
                    collectWindowsEventLogs();
                }
                if (syslogEnabled) {
                    collectSyslog();
                }

                // Sleep until next polling interval
                TimeUnit.MILLISECONDS.sleep(pollInterval);
            } catch (InterruptedException e) {
                logger.info("System log collector interrupted");
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                logger.error("Error in log collection", e);
                try {
                    TimeUnit.MILLISECONDS.sleep(5000); // Wait before retrying after error
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    private void collectWindowsEventLogs() {
        // Simulated Windows Event Log collection
        // In production, this would use JNA/JNI to interact with Windows Event Log API
        long timestamp = System.currentTimeMillis();

        // Simulate different types of events
        String[] eventTypes = {"Security", "System", "Application"};
        String[] eventSources = {"Microsoft-Windows-Security-Auditing", "Microsoft-Windows-WindowsUpdateClient",
                                "Microsoft-Windows-DNS-Client", "Microsoft-Windows-PowerShell"};
        int[] eventIds = {4624, 4625, 4634, 4648, 4672, 4688, 4698, 4700, 4702, 4703, 4704, 4705, 4716, 4717, 4718, 4719, 4720};

        String eventType = eventTypes[(int) (Math.random() * eventTypes.length)];
        String provider = eventSources[(int) (Math.random() * eventSources.length)];
        int eventId = eventIds[(int) (Math.random() * eventIds.length)];

        // The provider name used to be passed in the severity/event-level slot, which
        // left every Windows event with a bogus level and no usable severity signal.
        String level = windowsEventLevel(eventId);

        String host = WINDOWS_HOSTS[(int) (Math.random() * WINDOWS_HOSTS.length)];
        String user = USERS[(int) (Math.random() * USERS.length)];
        String srcIp = randomInternalIp();

        String message = String.format("Simulated %s event from source %s with ID %d on %s user=%s from %s",
                eventType, provider, eventId, host, user, srcIp);

        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("host", host);
        fields.put("user", user);
        fields.put("srcIp", srcIp);

        LogEvent event = new LogEvent(timestamp, "Windows Event Log", eventType, level, String.valueOf(eventId),
                message, fields);
        try {
            if (!logQueue.offer(event)) {
                logger.warn("Log queue full, dropping Windows event log entry");
            }
        } catch (Exception e) {
            logger.error("Failed to queue Windows event log", e);
        }
    }

    private void collectSyslog() {
        // Simulated Syslog collection
        // In production, this would listen on UDP/TCP port for syslog messages
        long timestamp = System.currentTimeMillis();

        String[] facilities = {"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron"};
        String[] severities = {"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"};
        String[] hostnames = {"web-server-01", "db-server-01", "app-server-01", "dc-01", "ws-user-01"};
        String[] messages = {
            "User login successful",
            "Failed password attempt",
            "Service started",
            "Service stopped",
            "Configuration changed",
            "Disk usage above threshold",
            "Network interface link down",
            "Network interface link up",
            "Firewall packet dropped",
            "Antivirus signature update"
        };

        String facility = facilities[(int) (Math.random() * facilities.length)];
        String severity = severities[(int) (Math.random() * severities.length)];
        String hostname = hostnames[(int) (Math.random() * hostnames.length)];
        String message = messages[(int) (Math.random() * messages.length)];

        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("host", hostname);
        if (message.startsWith("Failed password") || message.startsWith("User login")) {
            String user = USERS[(int) (Math.random() * USERS.length)];
            String srcIp = randomInternalIp();
            fields.put("user", user);
            fields.put("srcIp", srcIp);
            message = message + " for " + "user=" + user + " from " + srcIp;
        }

        // Simulate RFC 3164 or RFC 5424 syslog format
        String syslogMessage = String.format("<%d>%s %s %s: %s",
                facilityCode(facility) * 8 + severityCode(severity),
                hostname,
                facility,
                severity,
                message);

        LogEvent event = new LogEvent(timestamp, "Syslog", facility, severity, "-1", syslogMessage, fields);
        try {
            if (!logQueue.offer(event)) {
                logger.warn("Log queue full, dropping syslog entry");
            }
        } catch (Exception e) {
            logger.error("Failed to queue syslog entry", e);
        }
    }

    /**
     * Maps a simulated Windows Security event ID to the event level Windows would
     * record for it, so downstream normalization has a real severity to work with.
     *
     * @param eventId Windows event ID
     * @return "Error", "Warning" or "Information"
     */
    private String windowsEventLevel(int eventId) {
        switch (eventId) {
            case 4625: // An account failed to log on
                return "Error";
            case 4648: // Logon attempted using explicit credentials
            case 4672: // Special privileges assigned to new logon
            case 4698: // Scheduled task created
            case 4720: // User account created
                return "Warning";
            default:
                return "Information";
        }
    }

    private static String randomInternalIp() {
        return "10.0." + (int) (Math.random() * 4) + "." + (1 + (int) (Math.random() * 254));
    }

    private int facilityCode(String facility) {
        String[] facilities = {"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron"};
        for (int i = 0; i < facilities.length; i++) {
            if (facilities[i].equals(facility)) return i;
        }
        return 1; // default to user-level
    }

    private int severityCode(String severity) {
        String[] severities = {"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"};
        for (int i = 0; i < severities.length; i++) {
            if (severities[i].equals(severity)) return i;
        }
        return 4; // default to warning
    }

    /**
     * Stops the system log collector gracefully.
     */
    public void stop() {
        logger.info("Stopping system log collector");
        running = false;
        if (collectionThread != null) {
            collectionThread.interrupt();
        }
    }

    /**
     * Starts the system log collector in a new thread.
     */
    public void start() {
        collectionThread = new Thread(this, "SystemLogCollector");
        collectionThread.setDaemon(true);
        collectionThread.start();
    }

    /**
     * Retrieves a log event from the queue (blocking).
     * @return LogEvent or null if interrupted
     * @throws InterruptedException
     */
    public LogEvent getLogEvent() throws InterruptedException {
        return logQueue.take();
    }

    /**
     * Retrieves a log event from the queue with timeout.
     * @param timeoutMillis timeout in milliseconds
     * @return LogEvent or null if timeout
     * @throws InterruptedException
     */
    public LogEvent getLogEvent(long timeoutMillis) throws InterruptedException {
        return logQueue.poll(timeoutMillis, TimeUnit.MILLISECONDS);
    }

    /**
     * Represents a system log event with timestamp and metadata.
     */
    public static class LogEvent {
        private final long timestamp;
        private final String source; // Windows Event Log, Syslog, etc.
        private final String facilityOrLogType; // For Syslog: facility, for Windows: Log type (Security/System/Application)
        private final String severityOrEventLevel; // For Syslog: severity, for Windows: Event level
        private final String eventId; // Event ID
        private final String message; // The log message
        // Structured entity fields (host, user, srcIp) when the source provides them
        private final Map<String, String> fields;

        public LogEvent(long timestamp, String source, String facilityOrLogType,
                       String severityOrEventLevel, String eventId, String message) {
            this(timestamp, source, facilityOrLogType, severityOrEventLevel, eventId, message,
                    Collections.emptyMap());
        }

        public LogEvent(long timestamp, String source, String facilityOrLogType,
                       String severityOrEventLevel, String eventId, String message,
                       Map<String, String> fields) {
            this.fields = fields == null ? Collections.emptyMap() : Map.copyOf(fields);
            this.timestamp = timestamp;
            this.source = source;
            this.facilityOrLogType = facilityOrLogType;
            this.severityOrEventLevel = severityOrEventLevel;
            this.eventId = eventId;
            this.message = message;
        }

        public long getTimestamp() { return timestamp; }
        public String getSource() { return source; }
        public String getFacilityOrLogType() { return facilityOrLogType; }
        public String getSeverityOrEventLevel() { return severityOrEventLevel; }
        public String getEventId() { return eventId; }
        public String getMessage() { return message; }
        public Map<String, String> getFields() { return fields; }

        @Override
        public String toString() {
            return String.format("LogEvent{ts=%d, src='%s', facility='%s', severity='%s', id='%s', msg='%s'}",
                    timestamp, source, facilityOrLogType, severityOrEventLevel, eventId, message.length() > 50 ?
                    message.substring(0, 47) + "..." : message);
        }
    }
}