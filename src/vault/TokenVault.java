package vault;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class TokenVault {

    private final Map<String, Long> tokenExpiryMap = new ConcurrentHashMap<>();
    private final Map<String, String> tokenRoleMap = new ConcurrentHashMap<>();
    private final Set<String> revokedTokens = ConcurrentHashMap.newKeySet();

    public String issueToken(long ttlSeconds, String role) {
        String normalizedRole = "ADMIN".equalsIgnoreCase(role) ? "ADMIN" : "USER";
        String token = "zt_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        long expiryTime = System.currentTimeMillis() + (ttlSeconds * 1000L);
        tokenExpiryMap.put(token, expiryTime);
        tokenRoleMap.put(token, normalizedRole);
        return token;
    }

    public String getRole(String token) {
        if (token == null) return null;
        return tokenRoleMap.get(token);
    }

    public boolean isValid(String token) {
        if (token == null || token.isBlank()) return false;
        if (revokedTokens.contains(token)) return false;
        Long expiryTime = tokenExpiryMap.get(token);
        if (expiryTime == null) return false;
        return System.currentTimeMillis() <= expiryTime;
    }

    public String getFailureReason(String token) {
        if (token == null || token.isBlank()) return "MISSING_TOKEN";
        if (revokedTokens.contains(token)) return "TOKEN_REVOKED";
        Long expiryTime = tokenExpiryMap.get(token);
        if (expiryTime == null) return "INVALID_TOKEN";
        if (System.currentTimeMillis() > expiryTime) return "TOKEN_EXPIRED";
        return "VALID";
    }

    public boolean revokeToken(String token) {
        if (token == null || !tokenExpiryMap.containsKey(token)) return false;
        revokedTokens.add(token);
        return true;
    }
}