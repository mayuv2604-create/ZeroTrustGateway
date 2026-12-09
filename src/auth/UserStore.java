package auth;

import db.DatabaseManager;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class UserStore {

    private static final Path STORE_FILE = Path.of("users.db");
    private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9_.-]{3,24}$");
    private static final int MIN_PASSWORD_LENGTH = 8;
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final int PBKDF2_ITERATIONS = 100_000;
    private static final int SALT_BYTES = 16;
    private static final int KEY_BITS = 256;
    private static final byte[] DUMMY_SALT = new byte[] {
        0x4a, 0x19, 0x7c, 0x22, 0x5f, 0x08, 0x3b, 0x61,
        0x14, 0x73, 0x2d, 0x55, 0x6e, 0x0c, 0x41, 0x79
    };

    private final DatabaseManager db;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, UserRecord> usersByLowerName = new ConcurrentHashMap<>();

    public static class UserRecord {
        public final String username;
        public final String saltBase64;
        public final String hashBase64;
        public final String role;

        public UserRecord(String username, String saltBase64, String hashBase64, String role) {
            this.username = username;
            this.saltBase64 = saltBase64;
            this.hashBase64 = hashBase64;
            this.role = role;
        }
    }

    public static class AuthResult {
        public final boolean success;
        public final String username;
        public final String role;
        public final String errorReason;

        public AuthResult(boolean success, String username, String role, String errorReason) {
            this.success = success;
            this.username = username;
            this.role = role;
            this.errorReason = errorReason;
        }
    }

    public UserStore(DatabaseManager db) {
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

    public AuthResult signup(String rawUsername, String rawPassword) {
        if (rawUsername == null || rawUsername.isBlank()) {
            return new AuthResult(false, null, null, "MISSING_USERNAME");
        }
        String username = rawUsername.trim();
        if (!USERNAME_PATTERN.matcher(username).matches()) {
            return new AuthResult(false, null, null, "INVALID_USERNAME_FORMAT");
        }
        if (rawPassword == null || rawPassword.length() < MIN_PASSWORD_LENGTH || rawPassword.length() > MAX_PASSWORD_LENGTH) {
            return new AuthResult(false, null, null, "WEAK_PASSWORD");
        }

        String key = username.toLowerCase();
        if (usersByLowerName.containsKey(key)) {
            return new AuthResult(false, null, null, "USERNAME_TAKEN");
        }

        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        String saltB64 = Base64.getEncoder().encodeToString(salt);
        String hashB64 = hashPassword(rawPassword, salt);

        UserRecord record = new UserRecord(username, saltB64, hashB64, "USER");
        synchronized (this) {
            if (usersByLowerName.containsKey(key)) {
                return new AuthResult(false, null, null, "USERNAME_TAKEN");
            }
            usersByLowerName.put(key, record);
            if (useDatabase()) {
                if (!insertUserInDatabase(record)) {
                    usersByLowerName.remove(key);
                    return new AuthResult(false, null, null, "DB_WRITE_FAILED");
                }
            } else {
                saveToDisk();
            }
        }
        return new AuthResult(true, record.username, record.role, null);
    }

    public AuthResult login(String rawUsername, String rawPassword) {
        if (rawUsername == null || rawUsername.isBlank()
                || rawPassword == null || rawPassword.isEmpty()
                || rawPassword.length() > MAX_PASSWORD_LENGTH) {
            return new AuthResult(false, null, null, "INVALID_CREDENTIALS");
        }
        UserRecord record = usersByLowerName.get(rawUsername.trim().toLowerCase());
        if (record == null) {
            // Equalize PBKDF2 work to prevent timing-based username enumeration
            hashPassword(rawPassword, DUMMY_SALT);
            return new AuthResult(false, null, null, "INVALID_CREDENTIALS");
        }

        byte[] salt = Base64.getDecoder().decode(record.saltBase64);
        byte[] expectedHash = Base64.getDecoder().decode(record.hashBase64);
        byte[] actualHash = Base64.getDecoder().decode(hashPassword(rawPassword, salt));

        if (!MessageDigest.isEqual(expectedHash, actualHash)) {
            return new AuthResult(false, null, null, "INVALID_CREDENTIALS");
        }
        return new AuthResult(true, record.username, record.role, null);
    }

    private String hashPassword(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_BITS);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] hash = skf.generateSecret(spec).getEncoded();
            spec.clearPassword();
            return Base64.getEncoder().encodeToString(hash);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2 hashing unavailable", e);
        }
    }

    private void loadFromDatabase() {
        String sql = "SELECT username, password_salt, password_hash, role FROM users";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String u = rs.getString("username");
                UserRecord rec = new UserRecord(
                        u,
                        rs.getString("password_salt"),
                        rs.getString("password_hash"),
                        rs.getString("role")
                );
                usersByLowerName.put(u.toLowerCase(), rec);
            }
        } catch (SQLException e) {
            System.err.println("Warning: Failed to load users from Neon DB: " + e.getMessage());
        }
    }

    private boolean insertUserInDatabase(UserRecord rec) {
        String sql = "INSERT INTO users (username, password_salt, password_hash, role) VALUES (?, ?, ?, ?)";
        try (Connection conn = db.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, rec.username);
            ps.setString(2, rec.saltBase64);
            ps.setString(3, rec.hashBase64);
            ps.setString(4, rec.role);
            ps.executeUpdate();
            return true;
        } catch (SQLException e) {
            System.err.println("Warning: Failed to insert user into Neon DB: " + e.getMessage());
            return false;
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
                if (parts.length < 4) continue;
                usersByLowerName.put(parts[0].toLowerCase(), new UserRecord(parts[0], parts[1], parts[2], parts[3]));
            }
        } catch (IOException e) {
            System.err.println("Warning: Failed to load users.db: " + e.getMessage());
        }
    }

    private void saveToDisk() {
        StringBuilder sb = new StringBuilder();
        for (UserRecord rec : usersByLowerName.values()) {
            sb.append(rec.username.replace("|", "")).append("|")
              .append(rec.saltBase64).append("|")
              .append(rec.hashBase64).append("|")
              .append(rec.role).append(System.lineSeparator());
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
            System.err.println("Warning: Failed to save users.db: " + e.getMessage());
        }
    }
}