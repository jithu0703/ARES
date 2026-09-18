package com.ares.event;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.pcap4j.core.*;
import org.pcap4j.packet.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;

/**
 * Captures network packets using Pcap4J and forwards them for processing.
 * Operates as a continuous capture loop in a separate thread.
 */
public class PacketCaptureAgent implements Runnable {

    private static final Logger logger = LoggerFactory.getLogger(PacketCaptureAgent.class);
    private final Config config;
    private final PcapHandle handle;
    private final BlockingQueue<PacketEvent> packetQueue;
    private volatile boolean running = false;
    private Thread captureThread;

    public PacketCaptureAgent() {
        this.config = ConfigFactory.load();
        this.packetQueue = new ArrayBlockingQueue<>(10000);

        String interfaceName = config.getString("ares.event.collection.packet.interface");
        int snapshotLength = 65536; // Capture entire packet
        int readTimeout = config.getInt("ares.event.collection.packet.timeoutMs");

        try {
            PcapNetworkInterface nif = Pcaps.getDevByName(interfaceName);
            if (nif == null) {
                throw new RuntimeException("No such network interface: " + interfaceName);
            }
            this.handle = nif.openLive(snapshotLength, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, readTimeout);
            logger.info("Packet capture agent initialized on interface: {}", interfaceName);
        } catch (PcapNativeException e) {
            throw new RuntimeException("Failed to open packet capture interface: " + interfaceName, e);
        }
    }

    @Override
    public void run() {
        running = true;
        logger.info("Starting packet capture loop");

        try {
            handle.loop(-1, new PacketListener() {
                @Override
                public void gotPacket(Packet packet) {
                    if (!running) return;
                    try {
                        long timestamp = System.currentTimeMillis();
                        PacketEvent event = new PacketEvent(timestamp, packet);
                        if (!packetQueue.offer(event)) {
                            logger.warn("Packet queue full, dropping packet");
                        }
                    } catch (Exception e) {
                        logger.error("Error processing packet", e);
                    }
                }
            });
        } catch (InterruptedException e) {
            logger.info("Packet capture loop interrupted");
            Thread.currentThread().interrupt();
        } catch (PcapNativeException e) {
            logger.error("Native pcap error during capture loop", e);
        } catch (NotOpenException e) {
            logger.error("Handle was not open when capture loop started", e);
        } finally {
            cleanup();
        }
    }

    /**
     * Stops the packet capture agent gracefully.
     */
    public void stop() {
        logger.info("Stopping packet capture agent");
        running = false;
        if (handle != null && handle.isOpen()) {
            try {
                handle.breakLoop();
            } catch (NotOpenException e) {
                logger.warn("Handle already closed when attempting to break loop", e);
            }
        }
        if (captureThread != null) {
            captureThread.interrupt();
        }
    }

    /**
     * Starts the packet capture agent in a new thread.
     */
    public void start() {
        captureThread = new Thread(this, "PacketCaptureAgent");
        captureThread.setDaemon(true);
        captureThread.start();
    }

    /**
     * Retrieves a packet from the queue (blocking).
     * @return PacketEvent or null if interrupted
     * @throws InterruptedException
     */
    public PacketEvent getPacket() throws InterruptedException {
        return packetQueue.take();
    }

    /**
     * Retrieves a packet from the queue with timeout.
     * @param timeoutMillis timeout in milliseconds
     * @return PacketEvent or null if timeout
     * @throws InterruptedException
     */
    public PacketEvent getPacket(long timeoutMillis) throws InterruptedException {
        return packetQueue.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS);
    }

    private void cleanup() {
        if (handle != null && handle.isOpen()) {
            handle.close();
        }
        logger.info("Packet capture agent cleaned up");
    }

    /**
     * Represents a captured packet event with timestamp.
     */
    public static class PacketEvent {
        private final long timestamp;
        private final Packet packet;

        public PacketEvent(long timestamp, Packet packet) {
            this.timestamp = timestamp;
            this.packet = packet;
        }

        public long getTimestamp() { return timestamp; }
        public Packet getPacket() { return packet; }
    }
}