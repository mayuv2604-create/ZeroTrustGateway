package gateway;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public class AppRegistry {

    private static final Path STORE_FILE = Path.of("apps.db");
    private final Map<String, AppEntry> apps = new LinkedHashMap<>();

    public static class AppEntry {
        public final String id;
        public final String name;
        public final String targetUrl;
        public final String type; // COMPANY or USER
        public boolean enabled;

        public AppEntry(String id, String name, String targetUrl, String type, boolean enabled) {
            this.id = id;
            this.name = name;
            this.targetUrl = targetUrl;
            this.type = type;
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
        // Default curated Company APIs (Option B)
        apps.put("company-posts", new AppEntry(
                "company-posts",
                "Company Feed API",
                "https://jsonplaceholder.typicode.com/posts",
                "COMPANY",
                true
        ));
        apps.put("company-users", new AppEntry(
                "company-users",
                "Company Directory API",
                "https://jsonplaceholder.typicode.com/users",
                "COMPANY",
                true
        ));
        loadFromDisk();
    }

    public synchronized AppEntry getApp(String id) {
        if (id == null) return null;
        return apps.get(id);
    }

    public synchronized RegisterResult registerApp(String name, String targetUrl) {
        if (name == null || name.isBlank()) {
            return new RegisterResult(false, null, "MISSING_APP_NAME");
        }
        String cleanName = sanitizeField(name.trim());
        if (cleanName.length() > 40) {
            cleanName = cleanName.substring(0, 40);
        }

        String urlError = ProxyRouter.validateTargetUrl(targetUrl);
        if (urlError != null) {
            return new RegisterResult(false, null, urlError);
        }

        String cleanUrl = sanitizeField(targetUrl.trim());
        String slug = cleanName.toLowerCase().replaceAll("[^a-z0-9]+", "-").replaceAll("^-|-$", "");
        if (slug.isEmpty()) slug = "app";
        if (slug.length() > 16) slug = slug.substring(0, 16);

        String suffix = UUID.randomUUID().toString().substring(0, 4);
        String id = slug + "-" + suffix;

        AppEntry entry = new AppEntry(id, cleanName, cleanUrl, "USER", true);
        apps.put(id, entry);
        saveToDisk();
        return new RegisterResult(true, entry, null);
    }

    public synchronized AppEntry toggleApp(String id) {
        AppEntry entry = apps.get(id);
        if (entry == null) return null;
        entry.enabled = !entry.enabled;
        saveToDisk();
        return entry;
    }

    public synchronized boolean deleteApp(String id) {
        AppEntry entry = apps.get(id);
        if (entry == null || "COMPANY".equals(entry.type)) {
            return false;
        }
        apps.remove(id);
        saveToDisk();
        return true;
    }

    public synchronized String toJson(boolean includeDisabled) {
        List<String> items = new ArrayList<>();
        for (AppEntry app : apps.values()) {
            if (!includeDisabled && !app.enabled) continue;
            items.add(entryToJson(app));
        }
        return "{\"apps\":[" + String.join(",", items) + "]}";
    }

    public String entryToJson(AppEntry app) {
        return String.format(
                "{\"id\":\"%s\",\"name\":\"%s\",\"targetUrl\":\"%s\",\"type\":\"%s\",\"enabled\":%s,\"proxyPath\":\"/proxy/%s\"}",
                escape(app.id),
                escape(app.name),
                escape(app.targetUrl),
                escape(app.type),
                app.enabled,
                escape(app.id)
        );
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
                String id = parts[0];
                String name = parts[1];
                String targetUrl = parts[2];
                String type = parts[3];
                boolean enabled = Boolean.parseBoolean(parts[4]);
                apps.put(id, new AppEntry(id, name, targetUrl, type, enabled));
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

    private String sanitizeField(String s) {
        return s.replace("|", "").replace("\r", "").replace("\n", "");
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}