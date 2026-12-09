package gateway;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Locale;

public class ProxyRouter {

    private static final int MAX_REDIRECTS = 3;
    private static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB upstream cap

    private final HttpClient httpClient;
    private final UpstreamSigner upstreamSigner;

    public ProxyRouter() {
        this(null);
    }

    public ProxyRouter(UpstreamSigner upstreamSigner) {
        this.upstreamSigner = upstreamSigner;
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

        if (uri.getRawUserInfo() != null) {
            return "SSRF_BLOCKED_USERINFO";
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return "MISSING_HOST";
        }

        String lowerHost = host.toLowerCase(Locale.ROOT);
        if (lowerHost.equals("localhost")
                || lowerHost.endsWith(".local")
                || lowerHost.endsWith(".internal")) {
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
            if (b0 == 127 || b0 == 0) return true;
            if (b0 == 169 && b1 == 254) return true; // Cloud metadata link-local
            if (b0 == 100 && (b1 >= 64 && b1 <= 127)) return true; // Carrier-grade NAT
        } else if (bytes.length == 16) {
            if ((bytes[0] & 0xFE) == 0xFC) return true; // IPv6 Unique Local fc00::/7
        }
        return false;
    }

    public ProxyResult forward(String method, String targetUrl, byte[] requestBody, String contentType) {
        return forward(method, targetUrl, requestBody, contentType, "", "");
    }

    public ProxyResult forward(
            String method, String targetUrl, byte[] requestBody, String contentType,
            String callerUser, String callerRole) {
        long startNs = System.nanoTime();
        String currentUrl = targetUrl;
        String currentMethod = method;
        byte[] currentBody = requestBody;
        String initialOrigin = null;

        try {
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                String ssrfError = validateTargetUrl(currentUrl);
                if (ssrfError != null) {
                    long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
                    String reason = (hop == 0) ? ssrfError : "SSRF_REDIRECT_BLOCKED_" + ssrfError;
                    return new ProxyResult(false, 403, "application/json", new byte[0], latencyMs, reason);
                }

                URI currentUri = URI.create(currentUrl.trim());
                if (hop == 0) {
                    initialOrigin = extractOrigin(currentUri);
                }
                boolean sameOrigin = initialOrigin != null && initialOrigin.equals(extractOrigin(currentUri));

                String effectiveMethod = "POST".equalsIgnoreCase(currentMethod) ? "POST" : "GET";
                byte[] effectiveBody = ("POST".equals(effectiveMethod) && currentBody != null)
                        ? currentBody
                        : new byte[0];

                HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                        .uri(currentUri)
                        .timeout(Duration.ofSeconds(12))
                        .header("User-Agent", "ZeroTrust-API-Gateway/5.0")
                        .header("Accept", "application/json, text/plain, */*");

                if (upstreamSigner != null && sameOrigin && upstreamSigner.shouldSignHost(currentUri.getHost())) {
                    UpstreamSigner.SignedHeaders signed = upstreamSigner.signRequest(
                            effectiveMethod, currentUri, effectiveBody, callerUser, callerRole
                    );
                    reqBuilder.header(UpstreamSigner.HEADER_TIMESTAMP, signed.timestamp);
                    reqBuilder.header(UpstreamSigner.HEADER_NONCE, signed.nonce);
                    reqBuilder.header(UpstreamSigner.HEADER_USER, signed.user);
                    reqBuilder.header(UpstreamSigner.HEADER_ROLE, signed.role);
                    reqBuilder.header(UpstreamSigner.HEADER_SIGNATURE, signed.signature);
                }

                if ("POST".equals(effectiveMethod)) {
                    String ct = (contentType != null && !contentType.isBlank()) ? contentType : "application/json";
                    reqBuilder.header("Content-Type", ct);
                    reqBuilder.POST(HttpRequest.BodyPublishers.ofByteArray(effectiveBody));
                } else {
                    reqBuilder.GET();
                }

                HttpResponse<InputStream> response = httpClient.send(
                        reqBuilder.build(),
                        HttpResponse.BodyHandlers.ofInputStream()
                );

                int status = response.statusCode();
                if (isRedirectStatus(status)) {
                    String location = response.headers().firstValue("Location").orElse(null);
                    if (location != null && !location.isBlank()) {
                        response.body().close();
                        if (hop == MAX_REDIRECTS) {
                            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
                            return new ProxyResult(false, 502, "application/json", new byte[0], latencyMs, "TOO_MANY_REDIRECTS");
                        }
                        URI nextUri = currentUri.resolve(location.trim());
                        currentUrl = nextUri.toString();
                        if (status == 303 || ((status == 301 || status == 302) && "POST".equalsIgnoreCase(currentMethod))) {
                            currentMethod = "GET";
                            currentBody = new byte[0];
                        }
                        continue;
                    }
                }

                byte[] bodyBytes;
                try (InputStream in = response.body()) {
                    bodyBytes = readStreamLimited(in, MAX_RESPONSE_BYTES);
                }

                long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
                if (bodyBytes == null) {
                    return new ProxyResult(false, 502, "application/json", new byte[0], latencyMs, "UPSTREAM_RESPONSE_TOO_LARGE");
                }

                String respContentType = response.headers()
                        .firstValue("Content-Type")
                        .orElse("application/json; charset=UTF-8");

                return new ProxyResult(true, status, respContentType, bodyBytes, latencyMs, null);
            }

            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 502, "application/json", new byte[0], latencyMs, "TOO_MANY_REDIRECTS");
        } catch (IllegalArgumentException e) {
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 403, "application/json", new byte[0], latencyMs, "SSRF_INVALID_REDIRECT_URI");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 504, "application/json", new byte[0], latencyMs, "UPSTREAM_INTERRUPTED");
        } catch (IOException e) {
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 502, "application/json", new byte[0], latencyMs, "UPSTREAM_UNREACHABLE");
        }
    }

    private static String extractOrigin(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        if (port == -1) {
            port = "https".equals(scheme) ? 443 : 80;
        }
        return scheme + "://" + host + ":" + port;
    }

    private static boolean isRedirectStatus(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    private static byte[] readStreamLimited(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            total += read;
            if (total > maxBytes) {
                return null;
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }
}