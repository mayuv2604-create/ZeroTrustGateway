package gateway;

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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public class AppRegistry {

    private static final Path STORE_FILE = Path.of("apps.db");
    private final Map<String, AppEntry> apps = new LinkedHashMap<>();
    private final DatabaseManager db;

    public static class AppEntry {
        public final String id;
        public final String name;
        public final String targetUrl;
        public final String type; // COMPANY or USER
        public final String ownerUsername;
        public boolean enabled;

        public AppEntry(String id, String name, String targetUrl, String type, String ownerUsername, boolean enabled) {
            this.id = id;
            this.name = name;
            this.targetUrl = targetUrl;
            this.type = type;
            this.ownerUsername = ownerUsername;
            this.enabled = enabled;
        }
    }

    public static class RegisterResult {
        public final boolean success;
        public final AppEntry app;
        public final String error;

        public RegisterResult(boolean success, AppEntry app, String error) {
            this.success = success;
            this.app = app;
            this.error = error;
        }
    }

    public AppRegistry() {
        this(null);
    }

    public AppRegistry(DatabaseManager db) {
        this.db = db;
        seedDefaultAppsInMemory();
        if (useDatabase()) {
            syncDefaultsAndLoadFromDatabase();
        } else {
            loadFromDisk();
        }
    }

    private boolean useDatabase() {
        return db != null && db.isEnabled();
    }

    private void seedDefaultAppsInMemory() {
        apps.put("company-posts", new AppEntry(
                "company-posts",
                "Company Feed API",
                "https://jsonplaceholder.typicode.com/posts",
                "COMPANY",
                null,
                true
        ));
        apps.put("company-users", new AppEntry(
                "company-users",
                "Company Directory API",
                "https://jsonplaceholder.typicode.com/users",
                "COMPANY",
                null,
                true
        ));
    }

    public synchronized AppEntry getApp(String id) {
        if (id == null) return null;
        return apps.get(id);
    }

   public synchronized RegisterResult registerApp(String name, String targetUrl, String ownerUsername) {
        if (name == null || name.isBlank()) {
            return new RegisterResult(false, null, "MISSING_APP_NAME");
        }
        String trimmedName = name.trim();
        if (containsForbiddenFieldChars(trimmedName)) {
            return new RegisterResult(false, null, "INVALID_APP_NAME");
        }
        if (trimmedName.length() > 40) {
            return new RegisterResult(false, null, "APP_NAME_TOO_LONG");
        }

        if (targetUrl != null && containsForbiddenFieldChars(targetUrl.trim())) {
            return new RegisterResult(false, null, "INVALID_TARGET_URL");
        }

        String urlError = ProxyRouter.validateTargetUrl(targetUrl);
        if (urlError != null) {
            return new RegisterResult(false, null, urlError);
        }

        String cleanName = trimmedName;
        String cleanUrl = targetUrl.trim();        String slug = cleanName.toLowerCase().replaceAll("[^a-z0-9]+", "-").replaceAll("^-|-$", "");
        if (slug.isEmpty()) slug = "app";
        if (slug.length() > 16) slug = slug.substring(0, 16);

        String suffix = UUID.randomUUID().toString().substring(0, 4);
        String id = slug + "-" + suffix;

        String cleanOwner = (ownerUsername == null || ownerUsername.isBlank()) ? null : sanitizeField(ownerUsername.trim());
        AppEntry entry = new AppEntry(id, cleanName, cleanUrl, "USER", cleanOwner, true);
        apps.put(id, entry);

        if (useDatabase()) {
            insertAppInDatabase(entry);
        } else {
            saveToDisk();
        }
        return new RegisterResult(true, entry, null);
    }

    public synchronized AppEntry toggleApp(String id) {
        AppEntry entry = apps.get(id);
        if (entry == null) return null;
        entry.enabled = !entry.enabled;

        if (useDatabase()) {
            updateAppStatusInDatabase(entry.id, entry.enabled);
        } else {
            saveToDisk();
        }
        return entry;
    }

    public synchronized boolean deleteApp(String id) {
        AppEntry entry = apps.get(id);
        if (entry == null || "COMPANY".equals(entry.type)) {
            return false;
        }
        apps.remove(id);

        if (useDatabase()) {
            deleteAppFromDatabase(id);
        } else {
            saveToDisk();
        }
        return true;
    }

    public synchronized boolean deleteAppByOwner(String id, String requesterUsername) {
        AppEntry entry = apps.get(id);
        if (entry == null || !"USER".equals(entry.type)) {
            return false;
        }
        if (requesterUsername == null || entry.ownerUsername == null
                || !entry.ownerUsername.equalsIgnoreCase(requesterUsername.trim())) {
            return false;
        }
        return deleteApp(id);
    }

    public synchronized String toJson(boolean includeDisabled) {
        List<String> items = new ArrayList<>();
        for (AppEntry app : apps.values()) {
            if (!includeDisabled && !app.enabled) continue;
            items.add(entryToJson(app));
        }
        return "{\"apps\":[" + String.join(",", items) + "]}";
    }

    public synchronized String toJsonForOwner(boolean includeDisabled, String ownerUsername) {
        List<String> items = new ArrayList<>();
        String cleanOwner = (ownerUsername == null) ? null : ownerUsername.trim();
        for (AppEntry app : apps.values()) {
            if (!includeDisabled && !app.enabled) continue;
            boolean isCompany = "COMPANY".equalsIgnoreCase(app.type);
            boolean isOwnedByUser = cleanOwner != null
                    && !cleanOwner.isBlank()
                    && app.ownerUsername != null
                    && cleanOwner.equalsIgnoreCase(app.ownerUsername);
            if (!isCompany && !isOwnedByUser) continue;
            items.add(entryToJson(app));
        }
        return "{\"apps\":[" + String.join(",", items) + "]}";
    }

    public String entryToJson(AppEntry app) {
        String owner = app.ownerUsername == null ? "" : app.ownerUsername;
        return String.format(
                "{\"id\":\"%s\",\"name\":\"%s\",\"targetUrl\":\"%s\",\"type\":\"%s\",\"owner\":\"%s\",\"enabled\":%s,\"proxyPath\":\"/proxy/%s\"}",
                escape(app.id),
                escape(app.name),
                escape(app.targetUrl),
                escape(app.type),
                escape(owner),
                app.enabled,
                escape(app.id)
        );
    }

    private void syncDefaultsAndLoadFromDatabase() {
        String insertDefaultSql = """
                INSERT INTO apps (id, name, target_url, type, owner_username, enabled)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (id) DO NOTHING
                """;
        String selectAllSql = "SELECT id, name, target_url, type, owner_username, enabled FROM apps ORDER BY created_at ASC, id ASC";

        try (Connection conn = db.getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement(insertDefaultSql)) {
                for (AppEntry def : apps.values()) {
                    ps.setString(1, def.id);
                    ps.setString(2, def.name);
                    ps.setString(3, def.targetUrl);
                    ps.setString(4, def.type);
                    ps.setString(5, def.ownerUsername);
                    ps.setBoolean(6, def.enabled);
                    ps.executeUpdate();
                }
            }

            Map<String, AppEntry> loaded = new LinkedHashMap<>();
            try (PreparedStatement ps = conn.prepareStatement(selectAllSql);
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    AppEntry entry = new AppEntry(
                            rs.getString("id"),
                            rs.getString("name"),
                            rs.getString("target_url"),
                            rs.getString("type"),
                            rs.getString("owner_username"),
                            rs.getBoolean("enabled")
                    );
                    loaded.put(entry.id, entry);
                }
            }
            if (!loaded.isEmpty()) {
                apps.clear();
                apps.putAll(loaded);
            }
        } catch (SQLException e) {
            System.err.println("Warning: Failed to load apps from Neon DB: " + e.getMessage());
        }
    }

    private void insertAppInDatabase(AppEntry app) {
        String sql = "INSERT INTO apps (id, name, target_url, type, owner_username, enabled) VALUES (?, ?, ?, ?, ?, ?)";
        try (Connection conn = db.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, app.id);
            ps.setString(2, app.name);
            ps.setString(3, app.targetUrl);
            ps.setString(4, app.type);
            ps.setString(5, app.ownerUsername);
            ps.setBoolean(6, app.enabled);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Warning: Failed to save app to Neon DB: " + e.getMessage());
        }
    }

    private void updateAppStatusInDatabase(String id, boolean enabled) {
        String sql = "UPDATE apps SET enabled = ? WHERE id = ?";
        try (Connection conn = db.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setBoolean(1, enabled);
            ps.setString(2, id);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Warning: Failed to update app status in Neon DB: " + e.getMessage());
        }
    }

    private void deleteAppFromDatabase(String id) {
        String sql = "DELETE FROM apps WHERE id = ? AND type <> 'COMPANY'";
        try (Connection conn = db.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, id);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Warning: Failed to delete app from Neon DB: " + e.getMessage());
        }
    }

    private void loadFromDisk() {
        if (!Files.exists(STORE_FILE)) return;
        try {
            List<String> lines = Files.readAllLines(STORE_FILE, StandardCharsets.UTF_8);
            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) continue;
                String[] parts = trimmed.split("\\|", -1);
                if (parts.length < 5) continue;
                if (parts.length >= 6) {
                    String owner = parts[4].isBlank() ? null : parts[4];
                    apps.put(parts[0], new AppEntry(parts[0], parts[1], parts[2], parts[3], owner, Boolean.parseBoolean(parts[5])));
                } else {
                    apps.put(parts[0], new AppEntry(parts[0], parts[1], parts[2], parts[3], null, Boolean.parseBoolean(parts[4])));
                }
            }
        } catch (IOException e) {
            System.err.println("Warning: Failed to load apps.db: " + e.getMessage());
        }
    }

    private void saveToDisk() {
        StringBuilder sb = new StringBuilder();
        for (AppEntry app : apps.values()) {
            sb.append(app.id).append("|")
              .append(sanitizeField(app.name)).append("|")
              .append(sanitizeField(app.targetUrl)).append("|")
              .append(app.type).append("|")
              .append(app.ownerUsername == null ? "" : sanitizeField(app.ownerUsername)).append("|")
              .append(app.enabled).append(System.lineSeparator());
        }
        try {
            Files.writeString(
                    STORE_FILE,
                    sb.toString(),
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING
            );
        } catch (IOException e) {
            System.err.println("Warning: Failed to save apps.db: " + e.getMessage());
        }
    }
    private boolean containsForbiddenFieldChars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '|' || c < 0x20 || c == 0x7F) {
                return true;
            }
        }
        return false;
    }

    private String sanitizeField(String s) {
        return s.replace("|", "").replace("\r", "").replace("\n", "");
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}