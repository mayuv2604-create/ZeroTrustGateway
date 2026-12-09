package gateway;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

public class ProxyRouter {

    private static final int MAX_REDIRECTS = 3;
    private static final int CONNECT_TIMEOUT_MS = 8_000;
    private static final int READ_TIMEOUT_MS = 12_000;
    private static final int MAX_HEADER_BYTES = 32 * 1024;       // 32 KB header cap
    private static final int MAX_HEADER_COUNT = 100;
    private static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB upstream cap

    private final UpstreamSigner upstreamSigner;

    public ProxyRouter() {
        this(null);
    }

    public ProxyRouter(UpstreamSigner upstreamSigner) {
        this.upstreamSigner = upstreamSigner;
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

    private static class ResolvedTarget {
        final String error;
        final URI uri;
        final String scheme;
        final String host;
        final int port;
        final List<InetAddress> pinnedAddresses;

        private ResolvedTarget(String error, URI uri, String scheme, String host, int port, List<InetAddress> pinnedAddresses) {
            this.error = error;
            this.uri = uri;
            this.scheme = scheme;
            this.host = host;
            this.port = port;
            this.pinnedAddresses = pinnedAddresses;
        }

        static ResolvedTarget fail(String error) {
            return new ResolvedTarget(error, null, null, null, -1, List.of());
        }

        static ResolvedTarget ok(URI uri, String scheme, String host, int port, List<InetAddress> pinnedAddresses) {
            return new ResolvedTarget(null, uri, scheme, host, port, pinnedAddresses);
        }
    }

    public static String validateTargetUrl(String rawUrl) {
        return validateAndResolve(rawUrl).error;
    }

    public static boolean isSafeProxyPath(String rawSubPath) {
        if (rawSubPath == null || rawSubPath.isEmpty()) return true;
        if (!rawSubPath.startsWith("/")) return false;
        if (containsControlChars(rawSubPath) || rawSubPath.indexOf('\\') >= 0) return false;

        String lower = rawSubPath.toLowerCase(Locale.ROOT);
        if (lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c")
                || lower.contains("%00") || lower.contains("%0d") || lower.contains("%0a")) {
            return false;
        }

        for (String seg : rawSubPath.split("/", -1)) {
            if (".".equals(seg) || "..".equals(seg)) {
                return false;
            }
        }
        return true;
    }

    public static boolean isSafeQueryString(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) return true;
        if (containsControlChars(rawQuery)) return false;
        for (int i = 0; i < rawQuery.length(); i++) {
            if (Character.isWhitespace(rawQuery.charAt(i))) return false;
        }
        String lower = rawQuery.toLowerCase(Locale.ROOT);
        return !lower.contains("%00") && !lower.contains("%0d") && !lower.contains("%0a");
    }

    private static ResolvedTarget validateAndResolve(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return ResolvedTarget.fail("EMPTY_TARGET_URL");
        }
        String trimmed = rawUrl.trim();
        if (containsControlChars(trimmed)) {
            return ResolvedTarget.fail("MALFORMED_URL");
        }

        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            return ResolvedTarget.fail("MALFORMED_URL");
        }

        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            return ResolvedTarget.fail("INVALID_URL_SCHEME");
        }
        String lowerScheme = scheme.toLowerCase(Locale.ROOT);

        if (uri.getRawUserInfo() != null) {
            return ResolvedTarget.fail("SSRF_BLOCKED_USERINFO");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return ResolvedTarget.fail("MISSING_HOST");
        }

        String lowerHost = host.toLowerCase(Locale.ROOT);
        if (lowerHost.equals("localhost")
                || lowerHost.endsWith(".local")
                || lowerHost.endsWith(".internal")) {
            return ResolvedTarget.fail("SSRF_BLOCKED_LOCAL_HOST");
        }

        int port = uri.getPort();
        int effectivePort = (port == -1) ? ("https".equals(lowerScheme) ? 443 : 80) : port;

        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            return ResolvedTarget.fail("UNRESOLVABLE_HOST");
        }

        if (addresses.length == 0) {
            return ResolvedTarget.fail("UNRESOLVABLE_HOST");
        }

        List<InetAddress> ipv4 = new ArrayList<>();
        List<InetAddress> ipv6 = new ArrayList<>();
        for (InetAddress addr : addresses) {
            if (isPrivateOrUnsafe(addr)) {
                return ResolvedTarget.fail("SSRF_BLOCKED_PRIVATE_IP");
            }
            if (addr instanceof Inet4Address) {
                ipv4.add(addr);
            } else {
                ipv6.add(addr);
            }
        }

        if (effectivePort != 80 && effectivePort != 443) {
            return ResolvedTarget.fail("SSRF_BLOCKED_PORT");
        }

        // Prefer validated IPv4 first for IPv4-only networks, falling back to validated IPv6
        List<InetAddress> ordered = new ArrayList<>(ipv4.size() + ipv6.size());
        ordered.addAll(ipv4);
        ordered.addAll(ipv6);
        return ResolvedTarget.ok(uri, lowerScheme, host, effectivePort, ordered);
    }

    static boolean isPrivateOrUnsafe(InetAddress addr) {
        if (addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = addr.getAddress();
        if (bytes.length == 4) {
            return isUnsafeIpv4Bytes(bytes[0] & 0xFF, bytes[1] & 0xFF, bytes[2] & 0xFF, bytes[3] & 0xFF);
        } else if (bytes.length == 16) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            int b2 = bytes[2] & 0xFF;
            int b3 = bytes[3] & 0xFF;
            int b4 = bytes[4] & 0xFF;
            int b5 = bytes[5] & 0xFF;

            if ((b0 & 0xFE) == 0xFC) return true; // Unique Local fc00::/7
            if (b0 == 0xFE && (b1 & 0xC0) == 0x80) return true; // Link-local fe80::/10
            if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) return true; // NAT64 64:ff9b::/96 & 64:ff9b:1::/48
            if (b0 == 0x20 && b1 == 0x02) return true; // 6to4 2002::/16 (embeds arbitrary IPv4)
            if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) return true; // Documentation 2001:db8::/32
            if (b0 == 0x01 && b1 == 0x00 && b2 == 0x00 && b3 == 0x00 && b4 == 0x00 && b5 == 0x00) return true; // Discard 100::/64

            // Explicit IPv4-mapped IPv6 ::ffff:0:0/96 safeguard
            boolean isIpv4Mapped = true;
            for (int i = 0; i < 10; i++) {
                if (bytes[i] != 0) {
                    isIpv4Mapped = false;
                    break;
                }
            }
            if (isIpv4Mapped && (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF) {
                return isUnsafeIpv4Bytes(bytes[12] & 0xFF, bytes[13] & 0xFF, bytes[14] & 0xFF, bytes[15] & 0xFF);
            }
        }
        return false;
    }

    private static boolean isUnsafeIpv4Bytes(int b0, int b1, int b2, int b3) {
        if (b0 == 0 || b0 == 10 || b0 == 127) return true;
        if (b0 == 100 && b1 >= 64 && b1 <= 127) return true;  // CGNAT 100.64.0.0/10
        if (b0 == 169 && b1 == 254) return true;              // Link-local / Cloud metadata
        if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;   // Private 172.16.0.0/12
        if (b0 == 192 && b1 == 0 && b2 == 0) return true;     // IETF Protocol Assignments
        if (b0 == 192 && b1 == 0 && b2 == 2) return true;     // TEST-NET-1
        if (b0 == 192 && b1 == 168) return true;              // Private 192.168.0.0/16
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return true; // Benchmarking 198.18.0.0/15
        if (b0 == 198 && b1 == 51 && b2 == 100) return true;  // TEST-NET-2
        if (b0 == 203 && b1 == 0 && b2 == 113) return true;   // TEST-NET-3
        if (b0 >= 224) return true;                           // Multicast, Reserved, Broadcast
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
                ResolvedTarget target = validateAndResolve(currentUrl);
                if (target.error != null) {
                    long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
                    String reason = (hop == 0) ? target.error : "SSRF_REDIRECT_BLOCKED_" + target.error;
                    return new ProxyResult(false, 403, "application/json", new byte[0], latencyMs, reason);
                }

                URI currentUri = target.uri;
                if (hop == 0) {
                    initialOrigin = extractOrigin(currentUri);
                }
                boolean sameOrigin = initialOrigin != null && initialOrigin.equals(extractOrigin(currentUri));

                String effectiveMethod = "POST".equalsIgnoreCase(currentMethod) ? "POST" : "GET";
                byte[] effectiveBody = ("POST".equals(effectiveMethod) && currentBody != null)
                        ? currentBody
                        : new byte[0];

                Map<String, String> headers = new LinkedHashMap<>();
                headers.put("Host", buildHostHeader(target.host, target.scheme, target.port));
                headers.put("User-Agent", "ZeroTrust-API-Gateway/5.0");
                headers.put("Accept", "application/json, text/plain, */*");
                headers.put("Accept-Encoding", "identity");
                headers.put("Connection", "close");

                if (upstreamSigner != null && sameOrigin && upstreamSigner.shouldSignHost(target.host)) {
                    UpstreamSigner.SignedHeaders signed = upstreamSigner.signRequest(
                            effectiveMethod, currentUri, effectiveBody, callerUser, callerRole
                    );
                    headers.put(UpstreamSigner.HEADER_TIMESTAMP, signed.timestamp);
                    headers.put(UpstreamSigner.HEADER_NONCE, signed.nonce);
                    headers.put(UpstreamSigner.HEADER_USER, signed.user);
                    headers.put(UpstreamSigner.HEADER_ROLE, signed.role);
                    headers.put(UpstreamSigner.HEADER_SIGNATURE, signed.signature);
                }

                if ("POST".equals(effectiveMethod)) {
                    String safeCt = sanitizeHeaderSingleLine(contentType);
                    headers.put("Content-Type", safeCt.isEmpty() ? "application/json" : safeCt);
                    headers.put("Content-Length", String.valueOf(effectiveBody.length));
                }

                RawHttpResponse response = executePinnedHttpRequest(target, effectiveMethod, headers, effectiveBody);
                if (response == null) {
                    long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
                    return new ProxyResult(false, 502, "application/json", new byte[0], latencyMs, "UPSTREAM_RESPONSE_TOO_LARGE");
                }

                int status = response.statusCode;
                if (isRedirectStatus(status)) {
                    String location = response.headers.get("location");
                    if (location != null && !location.isBlank()) {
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

                long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
                String respContentType = response.headers.getOrDefault("content-type", "application/json; charset=UTF-8");
                return new ProxyResult(true, status, respContentType, response.body, latencyMs, null);
            }

            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 502, "application/json", new byte[0], latencyMs, "TOO_MANY_REDIRECTS");
        } catch (IllegalArgumentException e) {
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 403, "application/json", new byte[0], latencyMs, "SSRF_INVALID_REDIRECT_URI");
        } catch (SocketTimeoutException e) {
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 504, "application/json", new byte[0], latencyMs, "UPSTREAM_TIMEOUT");
        } catch (IOException e) {
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;
            return new ProxyResult(false, 502, "application/json", new byte[0], latencyMs, "UPSTREAM_UNREACHABLE");
        }
    }

    private static class RawHttpResponse {
        final int statusCode;
        final Map<String, String> headers;
        final byte[] body;

        RawHttpResponse(int statusCode, Map<String, String> headers, byte[] body) {
            this.statusCode = statusCode;
            this.headers = headers;
            this.body = body;
        }
    }

    private RawHttpResponse executePinnedHttpRequest(
            ResolvedTarget target, String method, Map<String, String> headers, byte[] body) throws IOException {
        try (Socket socket = openPinnedSocket(target)) {
            socket.setSoTimeout(READ_TIMEOUT_MS);

            OutputStream out = socket.getOutputStream();
            String pathAndQuery = UpstreamSigner.buildPathAndQuery(target.uri);
            if (containsControlChars(pathAndQuery)) {
                throw new IllegalArgumentException("Control characters in request target");
            }

            StringBuilder reqHead = new StringBuilder();
            reqHead.append(method).append(' ').append(pathAndQuery).append(" HTTP/1.1\r\n");
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                reqHead.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
            }
            reqHead.append("\r\n");

            out.write(reqHead.toString().getBytes(StandardCharsets.ISO_8859_1));
            if (body != null && body.length > 0) {
                out.write(body);
            }
            out.flush();

            BufferedInputStream in = new BufferedInputStream(socket.getInputStream(), 8192);
            return readHttpResponse(in);
        }
    }

    private Socket openPinnedSocket(ResolvedTarget target) throws IOException {
        IOException lastIo = null;
        for (InetAddress pinnedAddr : target.pinnedAddresses) {
            Socket raw = new Socket();
            try {
                raw.connect(new InetSocketAddress(pinnedAddr, target.port), CONNECT_TIMEOUT_MS);
                if (!"https".equals(target.scheme)) {
                    return raw;
                }

                String peerHost = stripBrackets(target.host);
                SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket sslSocket = (SSLSocket) factory.createSocket(raw, peerHost, target.port, true);
                SSLParameters params = sslSocket.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                if (!isIpLiteral(peerHost)) {
                    params.setServerNames(List.of(new SNIHostName(peerHost)));
                }
                sslSocket.setSSLParameters(params);
                sslSocket.setSoTimeout(CONNECT_TIMEOUT_MS);
                sslSocket.startHandshake();
                return sslSocket;
            } catch (IOException e) {
                try { raw.close(); } catch (IOException ignored) {}
                lastIo = e;
            }
        }
        throw (lastIo != null) ? lastIo : new IOException("No reachable validated IP address");
    }

    private RawHttpResponse readHttpResponse(BufferedInputStream in) throws IOException {
        while (true) {
            String statusLine = readAsciiLine(in, 8192);
            if (statusLine == null) {
                throw new IOException("Empty upstream response");
            }
            if (statusLine.isEmpty()) continue;

            String[] parts = statusLine.split(" ", 3);
            if (parts.length < 2 || !parts[0].startsWith("HTTP/")) {
                throw new IOException("Malformed HTTP status line");
            }
            int statusCode;
            try {
                statusCode = Integer.parseInt(parts[1].trim());
            } catch (NumberFormatException e) {
                throw new IOException("Invalid HTTP status code");
            }

            Map<String, String> respHeaders = new LinkedHashMap<>();
            int headerBytes = statusLine.length();
            int headerCount = 0;
            while (true) {
                String line = readAsciiLine(in, 8192);
                if (line == null || line.isEmpty()) break;
                headerBytes += line.length();
                headerCount++;
                if (headerBytes > MAX_HEADER_BYTES || headerCount > MAX_HEADER_COUNT) {
                    return null;
                }
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                    String val = line.substring(colon + 1).trim();
                    respHeaders.putIfAbsent(name, val);
                }
            }

            // Skip 1xx interim responses (e.g., 100 Continue)
            if (statusCode >= 100 && statusCode < 200) {
                continue;
            }

            // Redirects or empty-body statuses do not need body buffering
            if (isRedirectStatus(statusCode) || statusCode == 204 || statusCode == 304) {
                return new RawHttpResponse(statusCode, respHeaders, new byte[0]);
            }

            byte[] bodyBytes;
            String transferEncoding = respHeaders.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT);
            if (transferEncoding.contains("chunked")) {
                bodyBytes = readChunkedLimited(in, MAX_RESPONSE_BYTES);
            } else if (respHeaders.containsKey("content-length")) {
                long declared;
                try {
                    declared = Long.parseLong(respHeaders.get("content-length").trim());
                } catch (NumberFormatException e) {
                    throw new IOException("Invalid Content-Length from upstream");
                }
                if (declared < 0 || declared > MAX_RESPONSE_BYTES) {
                    return null;
                }
                bodyBytes = readExactLimited(in, (int) declared);
            } else {
                bodyBytes = readStreamLimited(in, MAX_RESPONSE_BYTES);
            }

            if (bodyBytes == null) {
                return null;
            }
            return new RawHttpResponse(statusCode, respHeaders, bodyBytes);
        }
    }

    private static String readAsciiLine(InputStream in, int maxLen) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') {
                byte[] arr = buf.toByteArray();
                int len = arr.length;
                if (len > 0 && arr[len - 1] == '\r') len--;
                return new String(arr, 0, len, StandardCharsets.ISO_8859_1);
            }
            if (buf.size() >= maxLen) {
                throw new IOException("Header line exceeded limit");
            }
            buf.write(b);
        }
        return buf.size() == 0 ? null : buf.toString(StandardCharsets.ISO_8859_1);
    }

    private static byte[] readChunkedLimited(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int total = 0;
        while (true) {
            String sizeLine = readAsciiLine(in, 256);
            if (sizeLine == null) {
                throw new IOException("Unexpected EOF in chunked stream");
            }
            int semi = sizeLine.indexOf(';');
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            if (hex.isEmpty()) continue;

            int chunkSize;
            try {
                chunkSize = Integer.parseInt(hex, 16);
            } catch (NumberFormatException e) {
                throw new IOException("Invalid chunk size");
            }
            if (chunkSize < 0) {
                throw new IOException("Negative chunk size");
            }
            if (chunkSize == 0) {
                break;
            }
            if (total + chunkSize > maxBytes) {
                return null;
            }

            byte[] buf = new byte[Math.min(8192, chunkSize)];
            int remaining = chunkSize;
            while (remaining > 0) {
                int r = in.read(buf, 0, Math.min(buf.length, remaining));
                if (r == -1) {
                    throw new IOException("Truncated chunk data");
                }
                out.write(buf, 0, r);
                remaining -= r;
                total += r;
            }

            // Consume trailing CRLF after chunk payload
            int c1 = in.read();
            if (c1 == '\r') {
                in.read();
            }
        }
        return out.toByteArray();
    }

    private static byte[] readExactLimited(InputStream in, int expectedBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(expectedBytes);
        byte[] buf = new byte[8192];
        int remaining = expectedBytes;
        while (remaining > 0) {
            int r = in.read(buf, 0, Math.min(buf.length, remaining));
            if (r == -1) break;
            out.write(buf, 0, r);
            remaining -= r;
        }
        return out.toByteArray();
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

    private static String buildHostHeader(String host, String scheme, int port) {
        boolean isDefault = ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
        return isDefault ? host : (host + ":" + port);
    }

    private static String stripBrackets(String host) {
        if (host.startsWith("[") && host.endsWith("]")) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    private static boolean isIpLiteral(String host) {
        if (host.indexOf(':') >= 0) return true;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if ((c < '0' || c > '9') && c != '.') return false;
        }
        return !host.isEmpty();
    }

    private static boolean containsControlChars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7F) return true;
        }
        return false;
    }

    private static String sanitizeHeaderSingleLine(String val) {
        if (val == null) return "";
        return val.replace("\r", "").replace("\n", "").trim();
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
}