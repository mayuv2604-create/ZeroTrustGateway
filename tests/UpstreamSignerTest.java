package tests;

import gateway.UpstreamSigner;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Set;

public class UpstreamSignerTest {

    public static void main(String[] args) {
        String secret = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
        UpstreamSigner signer = new UpstreamSigner(secret, Set.of("api.projpilot.com"));

        // 1. Allowlist check prevents signing-oracle leaks to random user URLs
        assertTrue(signer.shouldSignHost("API.PROJPILOT.COM"), "Allowlisted host should match case-insensitively");
        assertTrue(!signer.shouldSignHost("evil-attacker.com"), "Unlisted host must NOT receive signed headers");

        // 2. Valid request verifies cleanly
        URI uri = URI.create("https://api.projpilot.com/v1/projects?status=active");
        byte[] body = "{\"title\":\"Stage 1\"}".getBytes(StandardCharsets.UTF_8);
        UpstreamSigner.SignedHeaders h = signer.signRequest("POST", uri, body, "mayuresh", "USER");
        String pq = UpstreamSigner.buildPathAndQuery(uri);

        assertTrue(
            signer.verifySignature("POST", pq, h.timestamp, h.nonce, h.user, h.role, body, h.signature, 30),
            "Valid signed request must verify"
        );

        // 3. Role escalation tamper (USER -> ADMIN) must fail
        assertTrue(
            !signer.verifySignature("POST", pq, h.timestamp, h.nonce, h.user, "ADMIN", body, h.signature, 30),
            "Role tamper must be rejected"
        );

        // 4. Body tamper must fail
        byte[] tamperedBody = "{\"title\":\"Hacked\"}".getBytes(StandardCharsets.UTF_8);
        assertTrue(
            !signer.verifySignature("POST", pq, h.timestamp, h.nonce, h.user, h.role, tamperedBody, h.signature, 30),
            "Body tamper must be rejected"
        );

        // 5. Path tamper must fail
        assertTrue(
            !signer.verifySignature("POST", "/v1/admin", h.timestamp, h.nonce, h.user, h.role, body, h.signature, 30),
            "Path tamper must be rejected"
        );

        // 6. Expired timestamp (> 30s skew) must fail
        String oldTs = String.valueOf(Instant.now().getEpochSecond() - 120);
        assertTrue(
            !signer.verifySignature("POST", pq, oldTs, h.nonce, h.user, h.role, body, h.signature, 30),
            "Stale timestamp must be rejected"
        );

        System.out.println("ALL 6 UPSTREAM SIGNER SECURITY TESTS PASSED!");
    }

    private static void assertTrue(boolean condition, String msg) {
        if (!condition) {
            throw new AssertionError("TEST FAILED: " + msg);
        }
    }
}