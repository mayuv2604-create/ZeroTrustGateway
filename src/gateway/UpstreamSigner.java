package gateway;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class UpstreamSigner {

    public static final String HEADER_TIMESTAMP = "X-Gateway-Timestamp";
    public static final String HEADER_NONCE = "X-Gateway-Nonce";
    public static final String HEADER_USER = "X-Gateway-User";
    public static final String HEADER_ROLE = "X-Gateway-Role";
    public static final String HEADER_SIGNATURE = "X-Gateway-Signature";

    private static final String HMAC_ALGO = "HmacSHA256";
    private static final int MIN_SECRET_LENGTH = 32;
    private static final int NONCE_BYTES = 16;

    private final byte[] secretKey;
    private final Set<String> signedHosts;
    private final SecureRandom secureRandom = new SecureRandom();

    public static class SignedHeaders {
        public final String timestamp;
        public final String nonce;
        public final String user;
        public final String role;
        public final String signature;

        public SignedHeaders(String timestamp, String nonce, String user, String role, String signature) {
            this.timestamp = timestamp;
            this.nonce = nonce;
            this.user = user;
            this.role = role;
            this.signature = signature;
        }
    }

    public UpstreamSigner(String secret, Set<String> hosts) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException("UPSTREAM_AUTH_SECRET cannot be empty.");
        }
        String trimmed = secret.trim();
        if (trimmed.length() < MIN_SECRET_LENGTH) {
            throw new IllegalStateException(
                "UPSTREAM_AUTH_SECRET is too short. Minimum length is " + MIN_SECRET_LENGTH + " characters."
            );
        }
        this.secretKey = trimmed.getBytes(StandardCharsets.UTF_8);

        Set<String> normalized = new HashSet<>();
        if (hosts != null) {
            for (String h : hosts) {
                if (h != null && !h.isBlank()) {
                    normalized.add(h.trim().toLowerCase(Locale.ROOT));
                }
            }
        }
        this.signedHosts = Collections.unmodifiableSet(normalized);
    }

    public boolean shouldSignHost(String host) {
        if (host == null || host.isBlank()) return false;
        return signedHosts.contains(host.trim().toLowerCase(Locale.ROOT));
    }

    public Set<String> getSignedHosts() {
        return signedHosts;
    }

    public SignedHeaders signRequest(String method, URI targetUri, byte[] body, String user, String role) {
        String timestamp = String.valueOf(Instant.now().getEpochSecond());
        String nonce = generateNonce();
        String safeUser = sanitizeHeaderValue(user);
        String safeRole = sanitizeHeaderValue(role);
        String pathAndQuery = buildPathAndQuery(targetUri);

        String canonical = buildCanonicalString(method, pathAndQuery, timestamp, nonce, safeUser, safeRole, body);
        String signature = computeHmac(canonical);
        return new SignedHeaders(timestamp, nonce, safeUser, safeRole, signature);
    }

    public boolean verifySignature(
            String method,
            String pathAndQuery,
            String timestampHeader,
            String nonce,
            String user,
            String role,
            byte[] body,
            String providedSignature,
            long maxSkewSeconds) {
        if (timestampHeader == null || timestampHeader.isBlank()
                || nonce == null || nonce.isBlank()
                || providedSignature == null || providedSignature.isBlank()) {
            return false;
        }

        long timestamp;
        try {
            timestamp = Long.parseLong(timestampHeader.trim());
        } catch (NumberFormatException e) {
            return false;
        }

        long now = Instant.now().getEpochSecond();
        if (Math.abs(now - timestamp) > maxSkewSeconds) {
            return false;
        }

        String safeUser = sanitizeHeaderValue(user);
        String safeRole = sanitizeHeaderValue(role);
        String canonical = buildCanonicalString(method, pathAndQuery, String.valueOf(timestamp), nonce.trim(), safeUser, safeRole, body);
        String expectedSignature = computeHmac(canonical);

        return MessageDigest.isEqual(
                providedSignature.trim().getBytes(StandardCharsets.UTF_8),
                expectedSignature.getBytes(StandardCharsets.UTF_8)
        );
    }

    public static String buildPathAndQuery(URI uri) {
        if (uri == null) return "/";
        String path = (uri.getRawPath() == null || uri.getRawPath().isEmpty()) ? "/" : uri.getRawPath();
        String query = uri.getRawQuery();
        return (query == null || query.isEmpty()) ? path : (path + "?" + query);
    }

    private String buildCanonicalString(
            String method,
            String pathAndQuery,
            String timestamp,
            String nonce,
            String user,
            String role,
            byte[] body) {
        String upperMethod = (method == null || method.isBlank()) ? "GET" : method.trim().toUpperCase(Locale.ROOT);
        String safePath = (pathAndQuery == null || pathAndQuery.isEmpty()) ? "/" : pathAndQuery;
        return upperMethod + "\n"
                + safePath + "\n"
                + timestamp + "\n"
                + nonce + "\n"
                + user + "\n"
                + role + "\n"
                + sha256Hex(body);
    }

    private String generateNonce() {
        byte[] bytes = new byte[NONCE_BYTES];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sanitizeHeaderValue(String value) {
        if (value == null) return "";
        return value.replace("\r", "").replace("\n", "").trim();
    }

    private String computeHmac(String data) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(new SecretKeySpec(secretKey, HMAC_ALGO));
            byte[] raw = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to compute upstream HMAC-SHA256", e);
        }
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data == null ? new byte[0] : data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}