package db;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;

public class DatabaseManager {

    private final String jdbcUrl;
    private final String username;
    private final String password;
    private boolean enabled;

    public DatabaseManager() {
        String rawUrl = System.getenv("DATABASE_URL");
        if (rawUrl == null || rawUrl.isBlank()) {
            this.jdbcUrl = null;
            this.username = null;
            this.password = null;
            this.enabled = false;
            System.out.println("Database: DATABASE_URL not set. Using local file storage (apps.db + audit.log + users.db).");
            return;
        }

        String parsedUrl = null;
        String parsedUser = null;
        String parsedPass = null;
        boolean ok = false;

        try {
            Class.forName("org.postgresql.Driver");
            String trimmed = rawUrl.trim();

            if (trimmed.startsWith("jdbc:postgresql://")) {
                parsedUrl = trimmed;
            } else {
                String normalized = trimmed.startsWith("postgres://")
                        ? "postgresql://" + trimmed.substring("postgres://".length())
                        : trimmed;

                URI uri = URI.create(normalized);
                String host = uri.getHost();
                int port = uri.getPort();
                String path = uri.getPath();

                String userInfo = uri.getRawUserInfo();
                if (userInfo != null && !userInfo.isBlank()) {
                    int colon = userInfo.indexOf(':');
                    if (colon >= 0) {
                        parsedUser = URLDecoder.decode(userInfo.substring(0, colon), StandardCharsets.UTF_8);
                        parsedPass = URLDecoder.decode(userInfo.substring(colon + 1), StandardCharsets.UTF_8);
                    } else {
                        parsedUser = URLDecoder.decode(userInfo, StandardCharsets.UTF_8);
                    }
                }

                parsedUrl = "jdbc:postgresql://" + host + (port > 0 ? ":" + port : "") + path;
            }
            ok = true;
        } catch (Exception e) {
            System.err.println("Database config error (falling back to local files): " + e.getMessage());
        }

        this.jdbcUrl = parsedUrl;
        this.username = parsedUser;
        this.password = parsedPass;
        this.enabled = ok;

        if (this.enabled) {
            initSchema();
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    public Connection getConnection() throws SQLException {
        if (!enabled || jdbcUrl == null) {
            throw new SQLException("Database is not enabled.");
        }
        if (username == null) {
            return DriverManager.getConnection(jdbcUrl);
        }
        Properties props = new Properties();
        props.setProperty("user", username);
        if (password != null) {
            props.setProperty("password", password);
        }
        props.setProperty("sslmode", "require");
        props.setProperty("connectTimeout", "10");
        return DriverManager.getConnection(jdbcUrl, props);
    }

    private void initSchema() {
        String createUsers = """
                CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    username VARCHAR(32) UNIQUE NOT NULL,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role VARCHAR(16) NOT NULL DEFAULT 'USER',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """;

        String createApps = """
                CREATE TABLE IF NOT EXISTS apps (
                    id VARCHAR(64) PRIMARY KEY,
                    name VARCHAR(100) NOT NULL,
                    target_url TEXT NOT NULL,
                    type VARCHAR(20) NOT NULL,
                    owner_username VARCHAR(32),
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """;

        String alterAppsOwner = """
                ALTER TABLE apps ADD COLUMN IF NOT EXISTS owner_username VARCHAR(32)
                """;

        String createAuditLogs = """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id BIGSERIAL PRIMARY KEY,
                    event_time VARCHAR(16) NOT NULL,
                    path TEXT NOT NULL,
                    status VARCHAR(16) NOT NULL,
                    reason TEXT NOT NULL,
                    latency_ms BIGINT NOT NULL DEFAULT -1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """;

        String createBannedIps = """
                CREATE TABLE IF NOT EXISTS banned_ips (
                    ip VARCHAR(64) PRIMARY KEY,
                    reason TEXT NOT NULL,
                    strikes INT NOT NULL DEFAULT 0,
                    banned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """;

        try (Connection conn = getConnection(); Statement stmt = conn.createStatement()) {
            stmt.execute(createUsers);
            stmt.execute(createApps);
            stmt.execute(alterAppsOwner);
            stmt.execute(createAuditLogs);
            stmt.execute(createBannedIps);
            System.out.println("Database: Connected to Neon PostgreSQL and verified schema.");
        } catch (SQLException e) {
            System.err.println("Database connection failed (falling back to local files): " + e.getMessage());
            this.enabled = false;
        }
    }
}