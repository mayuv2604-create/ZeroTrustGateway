package vault;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class TokenVault {

    public static final long ADMIN_ABSOLUTE_MAX_MS = 4L * 60L * 60L * 1000L; // 4-hour shift cap
    private static final int REVOKED_PRUNE_THRESHOLD = 1_000;

    private final TokenSigner signer = new TokenSigner();
    private final Map<String, Long> revokedTokens = new ConcurrentHashMap<>();

    public static class RotationResult {
        public final boolean success;
        public final String token;
        public final long expiresInSeconds;
        public final long absoluteRemainingSeconds;
        public final String errorReason;

        public RotationResult(boolean success, String token, long expiresInSeconds, long absoluteRemainingSeconds, String errorReason) {
            this.success = success;
            this.token = token;
            this.expiresInSeconds = expiresInSeconds;
            this.absoluteRemainingSeconds = absoluteRemainingSeconds;
            this.errorReason = errorReason;
        }
    }

    public String computeBindingHash(String ip, String userAgent) {
        String raw = (ip == null ? "" : ip.trim()) + "|" + (userAgent == null ? "" : userAgent.trim());
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < 8; i++) { // 16 hex chars (64-bit fingerprint)
                hex.append(String.format("%02x", digest[i]));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public String issueToken(long ttlSeconds, String role) {
        return issueBoundToken(ttlSeconds, role, "NONE", System.currentTimeMillis(), "");
    }

    public String issueUserToken(long ttlSeconds, String role, String username) {
        return issueBoundToken(ttlSeconds, role, "NONE", System.currentTimeMillis(), username);
    }

    public String issueBoundToken(long ttlSeconds, String role, String bindingHash, long sessionStartMs) {
        return issueBoundToken(ttlSeconds, role, bindingHash, sessionStartMs, "");
    }

    public String issueBoundToken(long ttlSeconds, String role, String bindingHash, long sessionStartMs, String subject) {
        String normalizedRole = normalizeRole(role);
        long expiryTime = System.currentTimeMillis() + (ttlSeconds * 1000L);
        String nonce = UUID.randomUUID().toString().substring(0, 8);
        String safeBinding = (bindingHash == null || bindingHash.isBlank()) ? "NONE" : bindingHash;
        String safeSubject = (subject == null) ? "" : subject.replace("|", "").trim();

        // Payload: ROLE|EXPIRY_TIMESTAMP|NONCE|BINDING_HASH|SESSION_START_MS|SUBJECT
        String payload = normalizedRole + "|" + expiryTime + "|" + nonce + "|" + safeBinding + "|" + sessionStartMs + "|" + safeSubject;
        return signer.sign(payload);
    }

    private String normalizeRole(String role) {
        if ("ADMIN".equalsIgnoreCase(role)) return "ADMIN";
        if ("GUEST".equalsIgnoreCase(role)) return "GUEST";
        return "USER";
    }

    public RotationResult rotateAdminToken(String oldToken, long newTtlSeconds, String expectedBindingHash) {
        String check = getFailureReason(oldToken, expectedBindingHash);
        if (!"VALID".equals(check)) {
            return new RotationResult(false, null, 0, 0, check);
        }

        String payload = signer.verifyAndExtractPayload(oldToken);
        String[] parts = payload.split("\\|", -1);
        if (!"ADMIN".equalsIgnoreCase(parts[0])) {
            return new RotationResult(false, null, 0, 0, "INSUFFICIENT_ROLE");
        }

        long sessionStart = extractSessionStart(parts);
        long remainingMs = (sessionStart + ADMIN_ABSOLUTE_MAX_MS) - System.currentTimeMillis();
        if (remainingMs <= 0) {
            addRevoked(oldToken, extractExpiry(parts));
            return new RotationResult(false, null, 0, 0, "SESSION_ABSOLUTE_EXPIRED");
        }

        long effectiveTtl = Math.min(newTtlSeconds, Math.max(1, remainingMs / 1000L));
        String binding = parts.length >= 4 ? parts[3] : expectedBindingHash;
        String subject = parts.length >= 6 ? parts[5] : "";

        addRevoked(oldToken, extractExpiry(parts));
        String freshToken = issueBoundToken(effectiveTtl, "ADMIN", binding, sessionStart, subject);
        return new RotationResult(true, freshToken, effectiveTtl, remainingMs / 1000L, null);
    }

    public String getRole(String token) {
        String payload = signer.verifyAndExtractPayload(token);
        if (payload == null) return null;
        String[] parts = payload.split("\\|", -1);
        return parts.length >= 1 ? parts[0] : null;
    }

    public String getSubject(String token) {
        String payload = signer.verifyAndExtractPayload(token);
        if (payload == null) return null;
        String[] parts = payload.split("\\|", -1);
        return (parts.length >= 6 && !parts[5].isBlank()) ? parts[5] : null;
    }

    public boolean isValid(String token) {
        return "VALID".equals(getFailureReason(token, null));
    }

    public boolean isValid(String token, String expectedBindingHash) {
        return "VALID".equals(getFailureReason(token, expectedBindingHash));
    }

    public String getFailureReason(String token) {
        return getFailureReason(token, null);
    }

    public String getFailureReason(String token, String expectedBindingHash) {
        if (token == null || token.isBlank()) return "MISSING_TOKEN";
        if (revokedTokens.containsKey(token)) return "TOKEN_REVOKED";

        String payload = signer.verifyAndExtractPayload(token);
        if (payload == null) return "INVALID_SIGNATURE";

        String[] parts = payload.split("\\|", -1);
        if (parts.length < 2) return "INVALID_SIGNATURE";

        long now = System.currentTimeMillis();
        try {
            long expiryTime = Long.parseLong(parts[1]);
            if (now > expiryTime) return "TOKEN_EXPIRED";
        } catch (NumberFormatException e) {
            return "INVALID_SIGNATURE";
        }

        if (parts.length >= 4 && !"NONE".equals(parts[3])) {
            if (expectedBindingHash == null || !constantTimeEquals(parts[3], expectedBindingHash)) {
                return "TOKEN_BINDING_MISMATCH";
            }
        }

        if ("ADMIN".equalsIgnoreCase(parts[0]) && parts.length >= 5) {
            long sessionStart = extractSessionStart(parts);
            if (now - sessionStart > ADMIN_ABSOLUTE_MAX_MS) {
                return "SESSION_ABSOLUTE_EXPIRED";
            }
        }

        return "VALID";
    }

    public boolean revokeToken(String token) {
        if (token == null) return false;
        String payload = signer.verifyAndExtractPayload(token);
        if (payload == null) return false;
        String[] parts = payload.split("\\|", -1);
        addRevoked(token, extractExpiry(parts));
        return true;
    }

    public int pruneExpiredRevocations() {
        long now = System.currentTimeMillis();
        revokedTokens.entrySet().removeIf(entry -> now > entry.getValue());
        return revokedTokens.size();
    }

    private void addRevoked(String token, long expiryTimeMs) {
        if (revokedTokens.size() >= REVOKED_PRUNE_THRESHOLD) {
            pruneExpiredRevocations();
        }
        revokedTokens.put(token, expiryTimeMs);
    }

    private long extractExpiry(String[] parts) {
        if (parts.length >= 2) {
            try {
                return Long.parseLong(parts[1]);
            } catch (NumberFormatException ignored) {}
        }
        return System.currentTimeMillis() + 300_000L;
    }

    private long extractSessionStart(String[] parts) {
        if (parts.length >= 5) {
            try {
                return Long.parseLong(parts[4]);
            } catch (NumberFormatException ignored) {}
        }
        return System.currentTimeMillis();
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }
}