package telemetry;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

public class TelemetryLogger {

    private static final int MAX_EVENTS = 30;
    private static final Path LOG_FILE = Path.of("audit.log");
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final AtomicLong allowedCount = new AtomicLong(0);
    private final AtomicLong blockedCount = new AtomicLong(0);
    private final Deque<String> recentEvents = new ArrayDeque<>();

    public TelemetryLogger() {
        loadFromDisk();
    }

    public synchronized void record(String path, String status, String reason) {
        record(path, status, reason, -1);
    }

    public synchronized void record(String path, String status, String reason, long latencyMs) {
        boolean allowed = "ALLOWED".equalsIgnoreCase(status);
        if (allowed) {
            allowedCount.incrementAndGet();
        } else {
            blockedCount.incrementAndGet();
        }

        String time = LocalTime.now().format(TIME_FMT);
        String normalizedStatus = allowed ? "ALLOWED" : "BLOCKED";
        String jsonLine = String.format(
                "{\"time\":\"%s\",\"path\":\"%s\",\"status\":\"%s\",\"reason\":\"%s\",\"latencyMs\":%d}",
                escape(time), escape(path), normalizedStatus, escape(reason), latencyMs
        );

        recentEvents.addFirst(jsonLine);
        if (recentEvents.size() > MAX_EVENTS) {
            recentEvents.removeLast();
        }

        appendToDisk(jsonLine);
    }

    public synchronized String toJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"allowed\":").append(allowedCount.get()).append(",");
        sb.append("\"blocked\":").append(blockedCount.get()).append(",");
        sb.append("\"total\":").append(allowedCount.get() + blockedCount.get()).append(",");
        sb.append("\"events\":[").append(String.join(",", recentEvents)).append("]");
        sb.append("}");
        return sb.toString();
    }

    private void appendToDisk(String jsonLine) {
        try {
            Files.writeString(
                    LOG_FILE,
                    jsonLine + System.lineSeparator(),
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            );
        } catch (IOException e) {
            System.err.println("Warning: Failed to write audit log: " + e.getMessage());
        }
    }

    private void loadFromDisk() {
        if (!Files.exists(LOG_FILE)) return;
        try {
            List<String> lines = Files.readAllLines(LOG_FILE, StandardCharsets.UTF_8);
            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) continue;

                if (trimmed.contains("\"status\":\"ALLOWED\"")) {
                    allowedCount.incrementAndGet();
                } else if (trimmed.contains("\"status\":\"BLOCKED\"")) {
                    blockedCount.incrementAndGet();
                }

                recentEvents.addFirst(trimmed);
                if (recentEvents.size() > MAX_EVENTS) {
                    recentEvents.removeLast();
                }
            }
        } catch (IOException e) {
            System.err.println("Warning: Failed to load audit log: " + e.getMessage());
        }
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}