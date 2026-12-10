package tests;

import auth.UserStore;
import gateway.RateLimiter;
import gateway.ThreatDetector;
import vault.TokenVault;

public class AuthAndMemoryTest {

    public static void main(String[] args) throws InterruptedException {
        // 1. UserStore: reject oversized login passwords immediately without PBKDF2 burn
        UserStore userStore = new UserStore(null);
        String giantPassword = "A".repeat(50_000);
        long startNs = System.nanoTime();
        UserStore.AuthResult giantRes = userStore.login("nonexistent_user", giantPassword);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertTrue(!giantRes.success && "INVALID_CREDENTIALS".equals(giantRes.errorReason),
                "Oversized password must fail with INVALID_CREDENTIALS");
        assertTrue(elapsedMs < 50, "Oversized password should be rejected fast without hashing (took " + elapsedMs + "ms)");

        // 2. RateLimiter: bounded capacity + automatic pruning after window expires
        RateLimiter limiter = new RateLimiter(5, 1, 2);
        assertTrue(limiter.isAllowed("10.0.0.1"), "First IP should be allowed");
        assertTrue(limiter.isAllowed("10.0.0.2"), "Second IP should be allowed");
        assertTrue(!limiter.isAllowed("10.0.0.3"), "Third IP must fail-closed when capacity (2) is full");
        Thread.sleep(1150);
        assertTrue(limiter.isAllowed("10.0.0.3"), "After window expires, old IPs should be pruned and new IP allowed");
        assertTrue(limiter.getTrackedKeyCount() == 1, "Only active IP should remain after pruning");

        // 3. ThreatDetector: strike TTL expiry clears stale strikes
        ThreatDetector detector = new ThreatDetector(null, 3, 200, 100);
        assertTrue(!detector.recordStrike("198.51.100.1", "TEST"), "Strike 1 should not ban");
        assertTrue(!detector.recordStrike("198.51.100.1", "TEST"), "Strike 2 should not ban");
        Thread.sleep(250);
        assertTrue(detector.getActiveStrikeCount() == 0, "Expired strikes should be pruned");
        assertTrue(!detector.recordStrike("198.51.100.1", "TEST"), "Fresh strike after TTL should reset to 1, not ban");

        // 4. TokenVault: revoked tokens are pruned once expired
        TokenVault vault = new TokenVault();
        String shortTok = vault.issueToken(1, "USER");
        assertTrue(vault.revokeToken(shortTok), "Revoking valid token should succeed");
        assertTrue("TOKEN_REVOKED".equals(vault.getFailureReason(shortTok)), "Revoked token must be blocked");
        Thread.sleep(1150);
        assertTrue(vault.pruneExpiredRevocations() == 0, "Expired revoked token must be pruned from memory");
        assertTrue("TOKEN_EXPIRED".equals(vault.getFailureReason(shortTok)), "Pruned expired token must still fail as TOKEN_EXPIRED");

        // 5. ThreatDetector: bounded bannedIps map evicts oldest entry at capacity
        ThreatDetector boundedBans = new ThreatDetector(null, 1, 60_000, 100, 2);
        assertTrue(boundedBans.recordStrike("198.51.100.10", "TEST"), "IP 1 should be banned");
        assertTrue(boundedBans.recordStrike("198.51.100.11", "TEST"), "IP 2 should be banned");
        assertTrue(boundedBans.recordStrike("198.51.100.12", "TEST"), "IP 3 should be banned");
        assertTrue(boundedBans.getBannedCount() == 2, "Banned map must stay capped at maxBannedEntries (2)");
        assertTrue(!boundedBans.isBanned("198.51.100.10"), "Oldest ban should be evicted");
        assertTrue(boundedBans.isBanned("198.51.100.11") && boundedBans.isBanned("198.51.100.12"),
                "Newest bans should remain active");

        System.out.println("ALL AUTH & ANTI-DOS MEMORY HARDENING TESTS PASSED!");
    }

    private static void assertTrue(boolean condition, String msg) {
        if (!condition) {
            throw new AssertionError("TEST FAILED: " + msg);
        }
    }
}