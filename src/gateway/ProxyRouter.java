package gateway;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

public class ProxyRouter {

    private final HttpClient httpClient;

    public ProxyRouter() {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(8))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public static class ProxyResult {
        public final boolean success;
        public final int statusCode;
        public final String contentType;
        public final byte[] body;
        public final long latencyMs;
        public final String errorReason;

        public ProxyResult(boolean success, int statusCode, String contentType,
                           byte[] body, long latencyMs, String errorReason) {
            this.success = success;
            this.statusCode = statusCode;
            this.contentType = contentType;
            this.body = body;
            this.latencyMs = latencyMs;
            this.errorReason = errorReason;
        }
    }

    public static String validateTargetUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "EMPTY_TARGET_URL";
        }
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            return "MALFORMED_URL";
        }

        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            return "INVALID_URL_SCHEME";
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return "MISSING_HOST";
        }

        String lowerHost = host.toLowerCase();
        if (lowerHost.equals("localhost") || lowerHost.endsWith(".local") || lowerHost.endsWith(".internal")) {
            return "SSRF_BLOCKED_LOCAL_HOST";
        }

        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            for (InetAddress addr : addresses) {
                if (isPrivateOrUnsafe(addr)) {
                    return "SSRF_BLOCKED_PRIVATE_IP";
                }
            }
        } catch (UnknownHostException e) {
            return "UNRESOLVABLE_HOST";
        }

        return null;
    }

    private static boolean isPrivateOrUnsafe(InetAddress addr) {
        if (addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = addr.getAddress();
        if (bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            if (b0 == 100 && (b1 >= 64 && b1 <= 127)) return true; // Carrier-grade NAT
            if (b0 == 0) return true;
        } else if (bytes.length == 16) {
            if ((bytes[0] & 0xFE) == 0xFC) return true; // IPv6 Unique Local fc00::/7
        }
        return false;
    }

    public ProxyResult forward(String method, String targetUrl, byte[] requestBody, String contentType) {
        String ssrfError = validateTargetUrl(targetUrl);
        if (ssrfError != null) {
            return new ProxyResult(false, 403, "application/json", new byte[0], 0, ssrfError);
        }

        long startNs = System.nanoTime();
        try {
            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                    .uri(URI.create(targetUrl))
                    .timeout(Duration.ofSeconds(12))
                    .header("User-Agent", "ZeroTrust-API-Gateway/4.0")
                    .header("Accept", "application/json, text/plain, */*");

            if ("POST".equalsIgnoreCase(method)) {
                String ct = (contentType != null && !contentType.isBlank()) ? contentType : "application/json";
                reqBuilder.header("Content-Type", ct);
                byte[] safeBody = (requestBody != null) ? requestBody : new byte[0];
                reqBuilder.POST(HttpRequest.BodyPublishers.ofByteArray(safeBody));
            } else {
                reqBuilder.GET();
            }

            HttpResponse<byte[]> response = httpClient.send(
                    reqBuilder.build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );

            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            String respContentType = response.headers()
                    .firstValue("Content-Type")
                    .orElse("application/json; charset=UTF-8");

            return new ProxyResult(true, response.statusCode(), respContentType, response.body(), latencyMs, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 504, "application/json", new byte[0], latencyMs, "UPSTREAM_INTERRUPTED");
        } catch (IOException e) {
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 502, "application/json", new byte[0], latencyMs, "UPSTREAM_UNREACHABLE");
        }
    }
}