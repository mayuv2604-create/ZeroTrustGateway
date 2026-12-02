package vault;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class TokenVault {

    // Stores active tokens and their expiration time (in milliseconds)
    private final Map<String, Long> tokenExpiryMap = new ConcurrentHashMap<>();

    // Stores revoked (cancelled) tokens
    private final Set<String> revokedTokens = ConcurrentHashMap.newKeySet();

    // Creates a new temporary token valid for `ttlSeconds` (time-to-live)
    public String issueToken(long ttlSeconds) {
        String token = "zt_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        long expiryTime = System.currentTimeMillis() + (ttlSeconds * 1000L);
        tokenExpiryMap.put(token, expiryTime);
        return token;
    }

    // Checks whether a token is currently valid
    public boolean isValid(String token) {
        if (token == null || token.isBlank()) {
            return false;
        }
        if (revokedTokens.contains(token)) {
            return false;
        }
        Long expiryTime = tokenExpiryMap.get(token);
        if (expiryTime == null) {
            return false;
        }
        if (System.currentTimeMillis() > expiryTime) {
            return false; // Token expired
        }
        return true;
    }

    // Returns a clear reason why a token failed (useful for logs & dashboard)
    public String getFailureReason(String token) {
        if (token == null || token.isBlank()) {
            return "MISSING_TOKEN";
        }
        if (revokedTokens.contains(token)) {
            return "TOKEN_REVOKED";
        }
        Long expiryTime = tokenExpiryMap.get(token);
        if (expiryTime == null) {
            return "INVALID_TOKEN";
        }
        if (System.currentTimeMillis() > expiryTime) {
            return "TOKEN_EXPIRED";
        }
        return "VALID";
    }

    // Immediately revokes (kills) a token
    public boolean revokeToken(String token) {
        if (token == null || !tokenExpiryMap.containsKey(token)) {
            return false;
        }
        revokedTokens.add(token);
        return true;
    }
}