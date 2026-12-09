package vault;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class TokenSigner {

    private static final String HMAC_ALGO = "HmacSHA256";
    private static final int MIN_SECRET_LENGTH = 32;
    private final byte[] secretKey;

    public TokenSigner() {
        this(System.getenv("GATEWAY_SECRET"));
    }

    public TokenSigner(String secret) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException(
                "Missing required GATEWAY_SECRET environment variable (min " + MIN_SECRET_LENGTH + " chars)."
            );
        }
        String trimmed = secret.trim();
        if (trimmed.length() < MIN_SECRET_LENGTH) {
            throw new IllegalStateException(
                "GATEWAY_SECRET is too short. Minimum length is " + MIN_SECRET_LENGTH + " characters."
            );
        }
        this.secretKey = trimmed.getBytes(StandardCharsets.UTF_8);
    }
    public String sign(String payload) {
        String encodedPayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        String signature = computeHmac(encodedPayload);
        return encodedPayload + "." + signature;
    }

    public String verifyAndExtractPayload(String token) {
        if (token == null || !token.contains(".")) return null;
        String[] parts = token.split("\\.");
        if (parts.length != 2) return null;

        String encodedPayload = parts[0];
        String providedSig = parts[1];
        String expectedSig = computeHmac(encodedPayload);

        // Constant-time comparison prevents timing attacks
        boolean valid = MessageDigest.isEqual(
                providedSig.getBytes(StandardCharsets.UTF_8),
                expectedSig.getBytes(StandardCharsets.UTF_8)
        );
        if (!valid) return null;

        try {
            byte[] decoded = Base64.getUrlDecoder().decode(encodedPayload);
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private String computeHmac(String data) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(new SecretKeySpec(secretKey, HMAC_ALGO));
            byte[] rawHmac = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(rawHmac);
        } catch (Exception e) {
            throw new RuntimeException("Failed to compute HMAC-SHA256", e);
        }
    }
}