package telemetry;

import db.DatabaseManager;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

public class TelemetryLogger {

    private static final int MAX_EVENTS = 30;
    private static final Path LOG_FILE = Path.of("audit.log");
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final AtomicLong allowedCount = new AtomicLong(0);
    private final AtomicLong blockedCount = new AtomicLong(0);
    private final Deque<String> recentEvents = new ArrayDeque<>();
    private final DatabaseManager db;

    public TelemetryLogger() {
        this(null);
    }

    public TelemetryLogger(DatabaseManager db) {
        this.db = db;
        if (useDatabase()) {
            loadFromDatabase();
        } else {
            loadFromDisk();
        }
    }

    private boolean useDatabase() {
        return db != null && db.isEnabled();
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
        String jsonLine = formatEventJson(time, path, normalizedStatus, reason, latencyMs);

        recentEvents.addFirst(jsonLine);
        if (recentEvents.size() > MAX_EVENTS) {
            recentEvents.removeLast();
        }

        if (useDatabase()) {
            insertEventInDatabase(time, path, normalizedStatus, reason, latencyMs);
        } else {
            appendToDisk(jsonLine);
        }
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

    private String formatEventJson(String time, String path, String status, String reason, long latencyMs) {
        return String.format(
                "{\"time\":\"%s\",\"path\":\"%s\",\"status\":\"%s\",\"reason\":\"%s\",\"latencyMs\":%d}",
                escape(time), escape(path), escape(status), escape(reason), latencyMs
        );
    }

    private void insertEventInDatabase(String time, String path, String status, String reason, long latencyMs) {
        String sql = "INSERT INTO audit_logs (event_time, path, status, reason, latency_ms) VALUES (?, ?, ?, ?, ?)";
        try (Connection conn = db.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, time);
            ps.setString(2, path);
            ps.setString(3, status);
            ps.setString(4, reason);
            ps.setLong(5, latencyMs);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Warning: Failed to insert audit log in Neon DB: " + e.getMessage());
        }
    }

    private void loadFromDatabase() {
        String countSql = "SELECT status, COUNT(*) AS cnt FROM audit_logs GROUP BY status";
        String recentSql = "SELECT event_time, path, status, reason, latency_ms FROM audit_logs ORDER BY id DESC LIMIT ?";

        try (Connection conn = db.getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement(countSql);
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String st = rs.getString("status");
                    long cnt = rs.getLong("cnt");
                    if ("ALLOWED".equalsIgnoreCase(st)) {
                        allowedCount.set(cnt);
                    } else if ("BLOCKED".equalsIgnoreCase(st)) {
                        blockedCount.set(cnt);
                    }
                }
            }

            try (PreparedStatement ps = conn.prepareStatement(recentSql)) {
                ps.setInt(1, MAX_EVENTS);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        String jsonLine = formatEventJson(
                                rs.getString("event_time"),
                                rs.getString("path"),
                                rs.getString("status"),
                                rs.getString("reason"),
                                rs.getLong("latency_ms")
                        );
                        recentEvents.addLast(jsonLine);
                    }
                }
            }
        } catch (SQLException e) {
            System.err.println("Warning: Failed to load audit logs from Neon DB: " + e.getMessage());
        }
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
    public synchronized String exportJson() {
        if (!useDatabase()) {
            return "[" + String.join(",", recentEvents) + "]";
        }

        List<String> rows = new ArrayList<>();
        String sql = "SELECT event_time, path, status, reason, latency_ms FROM audit_logs ORDER BY id DESC LIMIT 1000";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                rows.add(formatEventJson(
                        rs.getString("event_time"),
                        rs.getString("path"),
                        rs.getString("status"),
                        rs.getString("reason"),
                        rs.getLong("latency_ms")
                ));
            }
        } catch (SQLException e) {
            System.err.println("Warning: Failed to export JSON audit logs: " + e.getMessage());
        }
        return "[" + String.join(",", rows) + "]";
    }

    public synchronized String exportCsv() {
        StringBuilder sb = new StringBuilder();
        sb.append("time,path,status,reason,latency_ms\n");

        if (!useDatabase()) {
            for (String line : recentEvents) {
                sb.append(csvEscape(line)).append(",,,,\n");
            }
            return sb.toString();
        }

        String sql = "SELECT event_time, path, status, reason, latency_ms FROM audit_logs ORDER BY id DESC LIMIT 1000";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                sb.append(csvEscape(rs.getString("event_time"))).append(",")
                  .append(csvEscape(rs.getString("path"))).append(",")
                  .append(csvEscape(rs.getString("status"))).append(",")
                  .append(csvEscape(rs.getString("reason"))).append(",")
                  .append(rs.getLong("latency_ms")).append("\n");
            }
        } catch (SQLException e) {
            System.err.println("Warning: Failed to export CSV audit logs: " + e.getMessage());
        }
        return sb.toString();
    }

    private String csvEscape(String s) {
        if (s == null) return "";
        String escaped = s.replace("\"", "\"\"");
        return "\"" + escaped + "\"";
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}