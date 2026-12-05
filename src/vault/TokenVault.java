package vault;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class TokenVault {

    public static final long ADMIN_ABSOLUTE_MAX_MS = 4L * 60L * 60L * 1000L; // 4-hour shift cap

    private final TokenSigner signer = new TokenSigner();
    private final Set<String> revokedTokens = ConcurrentHashMap.newKeySet();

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
            revokedTokens.add(oldToken);
            return new RotationResult(false, null, 0, 0, "SESSION_ABSOLUTE_EXPIRED");
        }

        long effectiveTtl = Math.min(newTtlSeconds, Math.max(1, remainingMs / 1000L));
        String binding = parts.length >= 4 ? parts[3] : expectedBindingHash;
        String subject = parts.length >= 6 ? parts[5] : "";

        revokedTokens.add(oldToken);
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
        if (revokedTokens.contains(token)) return "TOKEN_REVOKED";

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
            if (expectedBindingHash == null || !parts[3].equals(expectedBindingHash)) {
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
        if (token == null || signer.verifyAndExtractPayload(token) == null) return false;
        revokedTokens.add(token);
        return true;
    }

    private long extractSessionStart(String[] parts) {
        if (parts.length >= 5) {
            try {
                return Long.parseLong(parts[4]);
            } catch (NumberFormatException ignored) {}
        }
        return System.currentTimeMillis();
    }
}