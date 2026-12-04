package gateway;

import db.DatabaseManager;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ThreatDetector {

    private final DatabaseManager db;
    private final int strikeThreshold;
    private final Map<String, Integer> strikes = new ConcurrentHashMap<>();
    private final Map<String, BanEntry> bannedIps = new ConcurrentHashMap<>();

    public static class BanEntry {
        public final String ip;
        public final String reason;
        public final int strikeCount;
        public final String bannedAt;

        public BanEntry(String ip, String reason, int strikeCount, String bannedAt) {
            this.ip = ip;
            this.reason = reason;
            this.strikeCount = strikeCount;
            this.bannedAt = bannedAt;
        }
    }

    public ThreatDetector(DatabaseManager db, int strikeThreshold) {
        this.db = db;
        this.strikeThreshold = strikeThreshold;
        if (useDatabase()) {
            loadBansFromDatabase();
        }
    }

    private boolean useDatabase() {
        return db != null && db.isEnabled();
    }

    public boolean isBanned(String ip) {
        if (ip == null || ip.isBlank()) return false;
        return bannedIps.containsKey(ip);
    }

    public synchronized boolean recordStrike(String ip, String reason) {
        if (ip == null || ip.isBlank()) return false;
        if (bannedIps.containsKey(ip)) return true;

        int count = strikes.getOrDefault(ip, 0) + 1;
        strikes.put(ip, count);

        if (count >= strikeThreshold) {
            BanEntry entry = new BanEntry(ip, reason, count, Instant.now().toString());
            bannedIps.put(ip, entry);
            strikes.remove(ip);
            if (useDatabase()) {
                saveBanToDatabase(entry);
            }
            return true;
        }
        return false;
    }

    public synchronized boolean unban(String ip) {
        if (ip == null || ip.isBlank()) return false;
        strikes.remove(ip);
        BanEntry removed = bannedIps.remove(ip);
        if (removed == null) return false;

        if (useDatabase()) {
            deleteBanFromDatabase(ip);
        }
        return true;
    }

    public synchronized String toJson() {
        List<String> items = new ArrayList<>();
        for (BanEntry b : bannedIps.values()) {
            items.add(String.format(
                    "{\"ip\":\"%s\",\"reason\":\"%s\",\"strikes\":%d,\"bannedAt\":\"%s\"}",
                    escape(b.ip), escape(b.reason), b.strikeCount, escape(b.bannedAt)
            ));
        }
        return "{\"threshold\":" + strikeThreshold + ",\"bans\":[" + String.join(",", items) + "]}";
    }

    private void loadBansFromDatabase() {
        String sql = "SELECT ip, reason, strikes, banned_at FROM banned_ips ORDER BY banned_at DESC";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String ip = rs.getString("ip");
                String reason = rs.getString("reason");
                int count = rs.getInt("strikes");
                String bannedAt = String.valueOf(rs.getTimestamp("banned_at"));
                bannedIps.put(ip, new BanEntry(ip, reason, count, bannedAt));
            }
        } catch (SQLException e) {
            System.err.println("Warning: Failed to load banned_ips from Neon DB: " + e.getMessage());
        }
    }

    private void saveBanToDatabase(BanEntry entry) {
        String sql = """
                INSERT INTO banned_ips (ip, reason, strikes)
                VALUES (?, ?, ?)
                ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason, strikes = EXCLUDED.strikes
                """;
        try (Connection conn = db.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, entry.ip);
            ps.setString(2, entry.reason);
            ps.setInt(3, entry.strikeCount);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Warning: Failed to save ban to Neon DB: " + e.getMessage());
        }
    }

    private void deleteBanFromDatabase(String ip) {
        String sql = "DELETE FROM banned_ips WHERE ip = ?";
        try (Connection conn = db.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ip);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Warning: Failed to delete ban from Neon DB: " + e.getMessage());
        }
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r");
    }
}