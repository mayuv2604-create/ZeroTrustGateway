package vault;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class TokenVault {

    private final TokenSigner signer = new TokenSigner();
    private final Set<String> revokedTokens = ConcurrentHashMap.newKeySet();

    public String issueToken(long ttlSeconds, String role) {
        String normalizedRole = "ADMIN".equalsIgnoreCase(role) ? "ADMIN" : "USER";
        long expiryTime = System.currentTimeMillis() + (ttlSeconds * 1000L);
        String nonce = UUID.randomUUID().toString().substring(0, 8);

        // Payload format: ROLE|EXPIRY_TIMESTAMP|NONCE
        String payload = normalizedRole + "|" + expiryTime + "|" + nonce;
        return signer.sign(payload);
    }

    public String getRole(String token) {
        String payload = signer.verifyAndExtractPayload(token);
        if (payload == null) return null;
        String[] parts = payload.split("\\|");
        return parts.length >= 1 ? parts[0] : null;
    }

    public boolean isValid(String token) {
        return "VALID".equals(getFailureReason(token));
    }

    public String getFailureReason(String token) {
        if (token == null || token.isBlank()) return "MISSING_TOKEN";
        if (revokedTokens.contains(token)) return "TOKEN_REVOKED";

        String payload = signer.verifyAndExtractPayload(token);
        if (payload == null) return "INVALID_SIGNATURE";

        String[] parts = payload.split("\\|");
        if (parts.length < 2) return "INVALID_SIGNATURE";

        try {
            long expiryTime = Long.parseLong(parts[1]);
            if (System.currentTimeMillis() > expiryTime) return "TOKEN_EXPIRED";
        } catch (NumberFormatException e) {
            return "INVALID_SIGNATURE";
        }

        return "VALID";
    }

    public boolean revokeToken(String token) {
        if (token == null || signer.verifyAndExtractPayload(token) == null) return false;
        revokedTokens.add(token);
        return true;
    }
}