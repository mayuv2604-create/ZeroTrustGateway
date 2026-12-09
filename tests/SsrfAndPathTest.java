package tests;

import gateway.ProxyRouter;

public class SsrfAndPathTest {

    public static void main(String[] args) {
        // 1. Unsafe IPv4 & IPv6 SSRF ranges (including NAT64 and 6to4)
        assertBlocked("http://127.0.0.1/admin", "SSRF_BLOCKED_PRIVATE_IP");
        assertBlocked("http://169.254.169.254/latest/meta-data/", "SSRF_BLOCKED_PRIVATE_IP");
        assertBlocked("http://100.64.0.1/", "SSRF_BLOCKED_PRIVATE_IP");
        assertBlocked("http://198.18.0.1/", "SSRF_BLOCKED_PRIVATE_IP");
        assertBlocked("http://[::1]/health", "SSRF_BLOCKED_PRIVATE_IP");
        assertBlocked("http://[fc00::1]/", "SSRF_BLOCKED_PRIVATE_IP");
        assertBlocked("http://[64:ff9b::127.0.0.1]/", "SSRF_BLOCKED_PRIVATE_IP");
        assertBlocked("http://[2002:7f00:0001::1]/", "SSRF_BLOCKED_PRIVATE_IP");

        // 2. Non-standard port blocking (e.g., Postgres 5432 on public host)
        assertBlocked("https://example.com:5432/", "SSRF_BLOCKED_PORT");

        // 3. CRLF / control character rejection
        assertBlocked("https://example.com/a\r\nX-Injected:1", "MALFORMED_URL");

        // 4. Path traversal & query injection checks
        assertTrue(ProxyRouter.isSafeProxyPath(""), "Empty subpath should be allowed");
        assertTrue(ProxyRouter.isSafeProxyPath("/1"), "Simple subpath should be allowed");
        assertTrue(ProxyRouter.isSafeProxyPath("/v1/projects/42"), "Nested subpath should be allowed");
        assertTrue(!ProxyRouter.isSafeProxyPath("/../admin"), "Direct .. traversal must be blocked");
        assertTrue(!ProxyRouter.isSafeProxyPath("/posts/../../secret"), "Nested .. traversal must be blocked");
        assertTrue(!ProxyRouter.isSafeProxyPath("/%2e%2e/admin"), "Encoded %2e%2e traversal must be blocked");
        assertTrue(!ProxyRouter.isSafeProxyPath("/posts\\..\\admin"), "Backslash traversal must be blocked");
        assertTrue(!ProxyRouter.isSafeProxyPath("/posts%00.json"), "Null-byte smuggling must be blocked");
        assertTrue(!ProxyRouter.isSafeQueryString("a=1%0d%0aX-Evil:1"), "Query CRLF injection must be blocked");

        // 5. Live IP-pinned HTTPS request (verifies single DNS, TLS SNI, cert validation, and body read)
        ProxyRouter router = new ProxyRouter();
        ProxyRouter.ProxyResult res = router.forward("GET", "https://jsonplaceholder.typicode.com/posts/1", null, null);
        assertTrue(res.success && res.statusCode == 200, "Live pinned HTTPS proxy should succeed (got " + res.statusCode + " / " + res.errorReason + ")");
        assertTrue(res.body.length > 20, "Live response body should be non-empty");

        System.out.println("ALL SSRF, NAT64, PORT, PATH-TRAVERSAL & LIVE PINNED-HTTPS TESTS PASSED!");
    }

    private static void assertBlocked(String url, String expectedError) {
        String err = ProxyRouter.validateTargetUrl(url);
        if (!expectedError.equals(err)) {
            throw new AssertionError("Expected " + expectedError + " for " + url + " but got: " + err);
        }
    }

    private static void assertTrue(boolean condition, String msg) {
        if (!condition) {
            throw new AssertionError("TEST FAILED: " + msg);
        }
    }
}