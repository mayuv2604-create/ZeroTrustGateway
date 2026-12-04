import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import db.DatabaseManager;
import gateway.AppRegistry;
import gateway.GatewayGuard;
import gateway.ProxyRouter;
import gateway.RateLimiter;
import gateway.ThreatDetector;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import telemetry.TelemetryLogger;
import vault.TokenVault;

public class Main {

    private static final int MAX_REQUEST_BODY_BYTES = 1024 * 1024; // 1 MB cap
    private static final byte[] ADMIN_KEY_BYTES = loadAdminKey();

    public static void main(String[] args) throws IOException {
        String portEnv = System.getenv("PORT");
        int port = (portEnv != null && !portEnv.isBlank()) ? Integer.parseInt(portEnv) : 8080;

        DatabaseManager db = new DatabaseManager();
        TokenVault vault = new TokenVault();
        GatewayGuard guard = new GatewayGuard(vault);
        TelemetryLogger telemetry = new TelemetryLogger(db);
        RateLimiter rateLimiter = new RateLimiter(5, 10);
        ThreatDetector threatDetector = new ThreatDetector(db, 5);
        AppRegistry appRegistry = new AppRegistry(db);
        ProxyRouter proxyRouter = new ProxyRouter();

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

        // User / Developer Portal
        server.createContext("/", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            serveHtml(exchange, Path.of("web", "index.html"), "web/index.html not found");
        });

        // Private Admin Console
        server.createContext("/admin", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            serveHtml(exchange, Path.of("web", "admin.html"), "Admin UI (web/admin.html) not created yet");
        });

        server.createContext("/health", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            String storage = db.isEnabled() ? "postgresql-neon" : "local-files";
            sendJson(exchange, 200, "{\"status\": \"UP\", \"service\": \"Zero-Trust API Gateway\", \"storage\": \"" + storage + "\"}");
        });

        // Public Token Minting: Strictly USER role only
        server.createContext("/token/issue", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/token/issue", clientIp, threatDetector, telemetry)) return;

            String token = vault.issueToken(60, "USER");
            sendJson(exchange, 200, "{\"token\": \"" + token + "\", \"role\": \"USER\", \"expiresInSeconds\": 60}");
        });

        // Private Admin Login: Requires POST + X-Admin-Key header
        server.createContext("/admin/login", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}");
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/admin/login", clientIp, threatDetector, telemetry)) return;

            if (!rateLimiter.isAllowed(clientIp)) {
                telemetry.record("/admin/login", "BLOCKED", "RATE_LIMIT_EXCEEDED");
                handleStrike(threatDetector, telemetry, "/admin/login", clientIp, "RATE_LIMIT_EXCEEDED");
                sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}");
                return;
            }

            String providedKey = exchange.getRequestHeaders().getFirst("X-Admin-Key");
            if (!isValidAdminKey(providedKey)) {
                telemetry.record("/admin/login", "BLOCKED", "INVALID_ADMIN_KEY");
                handleStrike(threatDetector, telemetry, "/admin/login", clientIp, "INVALID_ADMIN_KEY");
                sendJson(exchange, 401, "{\"status\": \"BLOCKED\", \"reason\": \"INVALID_ADMIN_KEY\"}");
                return;
            }

            String bindingHash = guard.getClientBindingHash(exchange);
            String adminToken = vault.issueBoundToken(300, "ADMIN", bindingHash, System.currentTimeMillis());
            long absoluteMaxSeconds = TokenVault.ADMIN_ABSOLUTE_MAX_MS / 1000L;
            telemetry.record("/admin/login", "ALLOWED", "ADMIN_LOGIN_SUCCESS");
            sendJson(exchange, 200, "{\"token\": \"" + adminToken + "\", \"role\": \"ADMIN\", \"expiresInSeconds\": 300, \"absoluteRemainingSeconds\": " + absoluteMaxSeconds + "}");
        });

        // Silent Admin Token Rotation: Requires POST + valid bound ADMIN token
        server.createContext("/admin/refresh", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}");
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/admin/refresh", clientIp, threatDetector, telemetry)) return;

            String currentToken = guard.extractToken(exchange);
            String bindingHash = guard.getClientBindingHash(exchange);
            TokenVault.RotationResult rot = vault.rotateAdminToken(currentToken, 300, bindingHash);

            if (!rot.success) {
                telemetry.record("/admin/refresh", "BLOCKED", rot.errorReason);
                handleStrike(threatDetector, telemetry, "/admin/refresh", clientIp, rot.errorReason);
                int code = "TOKEN_BINDING_MISMATCH".equals(rot.errorReason) ? 403 : 401;
                sendJson(exchange, code, "{\"status\": \"BLOCKED\", \"reason\": \"" + rot.errorReason + "\"}");
                return;
            }

            telemetry.record("/admin/refresh", "ALLOWED", "ADMIN_TOKEN_ROTATED");
            sendJson(exchange, 200, "{\"token\": \"" + rot.token + "\", \"role\": \"ADMIN\", \"expiresInSeconds\": " + rot.expiresInSeconds + ", \"absoluteRemainingSeconds\": " + rot.absoluteRemainingSeconds + "}");
        });

        // Public list of active apps (Company APIs + User-Registered Apps)
        server.createContext("/apps", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            sendJson(exchange, 200, appRegistry.toJson(false));
        });

        // Register a User App ("Shield My App"): Requires valid USER/ADMIN token
        server.createContext("/apps/register", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}");
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/apps/register", clientIp, threatDetector, telemetry)) return;

            if (!rateLimiter.isAllowed(clientIp)) {
                telemetry.record("/apps/register", "BLOCKED", "RATE_LIMIT_EXCEEDED");
                handleStrike(threatDetector, telemetry, "/apps/register", clientIp, "RATE_LIMIT_EXCEEDED");
                sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}");
                return;
            }

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "USER");
            if (!decision.allowed) {
                telemetry.record("/apps/register", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/apps/register", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}");
                return;
            }

            byte[] rawBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
            if (rawBody == null) {
                telemetry.record("/apps/register", "BLOCKED", "PAYLOAD_TOO_LARGE");
                handleStrike(threatDetector, telemetry, "/apps/register", clientIp, "PAYLOAD_TOO_LARGE");
                sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}");
                return;
            }

            String body = new String(rawBody, StandardCharsets.UTF_8);
            String query = exchange.getRequestURI().getRawQuery();
            String name = extractJsonField(body, "name");
            if (name == null) name = extractQueryParam(query, "name");
            String targetUrl = extractJsonField(body, "targetUrl");
            if (targetUrl == null) targetUrl = extractQueryParam(query, "targetUrl");

            AppRegistry.RegisterResult result = appRegistry.registerApp(name, targetUrl);
            if (!result.success) {
                telemetry.record("/apps/register", "BLOCKED", result.error);
                handleStrike(threatDetector, telemetry, "/apps/register", clientIp, result.error);
                int code = result.error.startsWith("SSRF_") ? 403 : 400;
                sendJson(exchange, code, "{\"status\": \"BLOCKED\", \"reason\": \"" + result.error + "\"}");
                return;
            }

            telemetry.record("/apps/register", "ALLOWED", "REGISTERED:" + result.app.id);
            sendJson(exchange, 201, "{\"status\": \"REGISTERED\", \"app\": " + appRegistry.entryToJson(result.app) + "}");
        });

        // Admin App Management (List all including disabled, Toggle, Delete)
        server.createContext("/admin/apps", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            String clientIp = getClientIp(exchange);
            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/admin/apps", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/admin/apps", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}");
                return;
            }

            String path = exchange.getRequestURI().getPath();
            String id = extractQueryParam(exchange.getRequestURI().getRawQuery(), "id");

            if (path.endsWith("/toggle")) {
                AppRegistry.AppEntry updated = appRegistry.toggleApp(id);
                if (updated == null) {
                    sendJson(exchange, 404, "{\"error\": \"APP_NOT_FOUND\"}");
                    return;
                }
                telemetry.record("/admin/apps/toggle", "ALLOWED", updated.id + ":" + (updated.enabled ? "ENABLED" : "DISABLED"));
                sendJson(exchange, 200, "{\"status\": \"UPDATED\", \"app\": " + appRegistry.entryToJson(updated) + "}");
            } else if (path.endsWith("/delete")) {
                boolean deleted = appRegistry.deleteApp(id);
                if (!deleted) {
                    sendJson(exchange, 400, "{\"error\": \"CANNOT_DELETE_OR_NOT_FOUND\"}");
                    return;
                }
                telemetry.record("/admin/apps/delete", "ALLOWED", "DELETED:" + id);
                sendJson(exchange, 200, "{\"status\": \"DELETED\", \"id\": \"" + id + "\"}");
            } else {
                sendJson(exchange, 200, appRegistry.toJson(true));
            }
        });

        // Admin Ban List: View auto-banned IPs
        server.createContext("/admin/bans", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            String clientIp = getClientIp(exchange);
            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/admin/bans", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/admin/bans", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}");
                return;
            }

            sendJson(exchange, 200, threatDetector.toJson());
        });

        // Admin Unban: Remove an IP from banned_ips
        server.createContext("/admin/unban", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            String clientIp = getClientIp(exchange);
            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/admin/unban", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/admin/unban", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}");
                return;
            }

            String ip = extractQueryParam(exchange.getRequestURI().getRawQuery(), "ip");
            if ((ip == null || ip.isBlank()) && "POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                byte[] rawBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
                if (rawBody == null) {
                    telemetry.record("/admin/unban", "BLOCKED", "PAYLOAD_TOO_LARGE");
                    handleStrike(threatDetector, telemetry, "/admin/unban", clientIp, "PAYLOAD_TOO_LARGE");
                    sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}");
                    return;
                }
                String body = new String(rawBody, StandardCharsets.UTF_8);
                ip = extractJsonField(body, "ip");
            }

            if (ip == null || ip.isBlank()) {
                sendJson(exchange, 400, "{\"unbanned\": false, \"error\": \"MISSING_IP\"}");
                return;
            }

            boolean unbanned = threatDetector.unban(ip);
            String safeIp = ip.replace("\\", "\\\\").replace("\"", "\\\"");
            if (unbanned) {
                telemetry.record("/admin/unban", "ALLOWED", "IP_UNBANNED:" + ip);
                sendJson(exchange, 200, "{\"unbanned\": true, \"ip\": \"" + safeIp + "\"}");
            } else {
                sendJson(exchange, 404, "{\"unbanned\": false, \"error\": \"IP_NOT_FOUND\"}");
            }
        });

        // Real Reverse Proxy: /proxy/<appId>[/sub/path]
        server.createContext("/proxy/", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            String reqPath = exchange.getRequestURI().getPath();
            String clientIp = getClientIp(exchange);

            if (blockIfBanned(exchange, reqPath, clientIp, threatDetector, telemetry)) return;

            if (!rateLimiter.isAllowed(clientIp)) {
                telemetry.record(reqPath, "BLOCKED", "RATE_LIMIT_EXCEEDED");
                handleStrike(threatDetector, telemetry, reqPath, clientIp, "RATE_LIMIT_EXCEEDED");
                sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}");
                return;
            }

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "USER");
            if (!decision.allowed) {
                telemetry.record(reqPath, decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, reqPath, clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}");
                return;
            }

            String remainder = reqPath.substring("/proxy/".length());
            if (remainder.isBlank()) {
                sendJson(exchange, 400, "{\"status\": \"BLOCKED\", \"reason\": \"MISSING_APP_ID\"}");
                return;
            }

            int slashIdx = remainder.indexOf('/');
            String appId = (slashIdx == -1) ? remainder : remainder.substring(0, slashIdx);
            String subPath = (slashIdx == -1) ? "" : remainder.substring(slashIdx);

            AppRegistry.AppEntry app = appRegistry.getApp(appId);
            if (app == null) {
                telemetry.record(reqPath, "BLOCKED", "APP_NOT_FOUND");
                sendJson(exchange, 404, "{\"status\": \"BLOCKED\", \"reason\": \"APP_NOT_FOUND\"}");
                return;
            }
            if (!app.enabled) {
                telemetry.record(reqPath, "BLOCKED", "APP_DISABLED_BY_ADMIN");
                sendJson(exchange, 503, "{\"status\": \"BLOCKED\", \"reason\": \"APP_DISABLED_BY_ADMIN\"}");
                return;
            }

            String targetUrl = buildUpstreamUrl(app.targetUrl, subPath, exchange.getRequestURI().getRawQuery());
            byte[] reqBody = new byte[0];
            if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                reqBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
                if (reqBody == null) {
                    telemetry.record(reqPath, "BLOCKED", "PAYLOAD_TOO_LARGE");
                    handleStrike(threatDetector, telemetry, reqPath, clientIp, "PAYLOAD_TOO_LARGE");
                    sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}");
                    return;
                }
            }
            String reqContentType = exchange.getRequestHeaders().getFirst("Content-Type");

            ProxyRouter.ProxyResult proxyResult = proxyRouter.forward(
                    exchange.getRequestMethod(), targetUrl, reqBody, reqContentType
            );

            if (!proxyResult.success) {
                telemetry.record(reqPath, "BLOCKED", proxyResult.errorReason, proxyResult.latencyMs);
                handleStrike(threatDetector, telemetry, reqPath, clientIp, proxyResult.errorReason);
                sendJson(exchange, proxyResult.statusCode,
                        "{\"status\": \"BLOCKED\", \"reason\": \"" + proxyResult.errorReason + "\", \"latencyMs\": " + proxyResult.latencyMs + "}");
                return;
            }

            telemetry.record(reqPath, "ALLOWED", "PROXIED_HTTP_" + proxyResult.statusCode, proxyResult.latencyMs);
            addCorsHeaders(exchange);
            addSecurityHeaders(exchange);
            exchange.getResponseHeaders().set("Content-Type", proxyResult.contentType);
            exchange.getResponseHeaders().set("X-Proxied-By", "ZeroTrust-API-Gateway");
            exchange.getResponseHeaders().set("X-Gateway-Latency-Ms", String.valueOf(proxyResult.latencyMs));
            exchange.sendResponseHeaders(proxyResult.statusCode, proxyResult.body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(proxyResult.body);
            }
        });

        // Protected Kill Switch: ADMIN token required
        server.createContext("/token/revoke", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            String clientIp = getClientIp(exchange);
            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/token/revoke", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/token/revoke", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}");
                return;
            }

            String token = extractQueryParam(exchange.getRequestURI().getRawQuery(), "token");
            boolean revoked = vault.revokeToken(token);
            if (revoked) {
                telemetry.record("/token/revoke", "ALLOWED", "TOKEN_REVOKED_BY_ADMIN");
                sendJson(exchange, 200, "{\"revoked\": true, \"token\": \"" + token + "\"}");
            } else {
                sendJson(exchange, 400, "{\"revoked\": false, \"error\": \"Token not found or invalid\"}");
            }
        });

        // Protected Audit Log Export: ?format=csv or ?format=json (ADMIN token required)
        server.createContext("/telemetry/export", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            String clientIp = getClientIp(exchange);
            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/telemetry/export", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/telemetry/export", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}");
                return;
            }

            String format = extractQueryParam(exchange.getRequestURI().getRawQuery(), "format");
            if ("csv".equalsIgnoreCase(format)) {
                telemetry.record("/telemetry/export", "ALLOWED", "EXPORTED_CSV");
                sendDownload(exchange, "text/csv; charset=UTF-8", "audit_logs.csv", telemetry.exportCsv());
            } else {
                telemetry.record("/telemetry/export", "ALLOWED", "EXPORTED_JSON");
                sendDownload(exchange, "application/json; charset=UTF-8", "audit_logs.json", telemetry.exportJson());
            }
        });

        // Protected Telemetry Feed: ADMIN token required
        server.createContext("/telemetry", exchange -> {
            if (handleCorsPreflight(exchange)) return;

            String clientIp = getClientIp(exchange);
            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/telemetry", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/telemetry", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}");
                return;
            }

            sendJson(exchange, 200, telemetry.toJson());
        });

        server.createContext("/api/data", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            handleProtectedRoute(exchange, "/api/data", "USER", rateLimiter, threatDetector, guard, telemetry,
                "{\"status\": \"ALLOWED\", \"message\": \"Standard user data reached!\", \"protected\": true}");
        });

        server.createContext("/api/admin", exchange -> {
            if (handleCorsPreflight(exchange)) return;
            handleProtectedRoute(exchange, "/api/admin", "ADMIN", rateLimiter, threatDetector, guard, telemetry,
                "{\"status\": \"ALLOWED\", \"message\": \"Top-secret ADMIN vault reached!\", \"role\": \"ADMIN\"}");
        });

        server.setExecutor(null);
        server.start();
        System.out.println("=====================================================================");
        System.out.println(" Zero-Trust Gateway (Stage 5: Hardened Proxy + Token Binding) on " + port);
        System.out.println(" User Portal:   http://localhost:" + port + "/");
        System.out.println(" Admin Console: http://localhost:" + port + "/admin");
        System.out.println("=====================================================================");
    }

    private static byte[] readBodyLimited(HttpExchange exchange, int maxBytes) throws IOException {
        String contentLengthHeader = exchange.getRequestHeaders().getFirst("Content-Length");
        if (contentLengthHeader != null && !contentLengthHeader.isBlank()) {
            try {
                if (Long.parseLong(contentLengthHeader.trim()) > maxBytes) {
                    return null;
                }
            } catch (NumberFormatException ignored) {}
        }

        try (InputStream in = exchange.getRequestBody()) {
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

    private static boolean blockIfBanned(
            HttpExchange exchange, String path, String clientIp,
            ThreatDetector threatDetector, TelemetryLogger telemetry) throws IOException {
        if (threatDetector.isBanned(clientIp)) {
            telemetry.record(path, "BLOCKED", "IP_BANNED:" + clientIp);
            sendJson(exchange, 403, "{\"status\": \"BLOCKED\", \"reason\": \"IP_BANNED\"}");
            return true;
        }
        return false;
    }

    private static void handleStrike(
            ThreatDetector threatDetector, TelemetryLogger telemetry,
            String path, String clientIp, String reason) {
        if (!isStrikeReason(reason)) return;
        boolean newlyBanned = threatDetector.recordStrike(clientIp, reason);
        if (newlyBanned) {
            telemetry.record(path, "BLOCKED", "IP_AUTO_BANNED:" + clientIp + " (" + reason + ")");
        }
    }

    private static boolean isStrikeReason(String reason) {
        if (reason == null) return false;
        return reason.equals("INVALID_ADMIN_KEY")
                || reason.equals("RATE_LIMIT_EXCEEDED")
                || reason.equals("TOKEN_BINDING_MISMATCH")
                || reason.equals("PAYLOAD_TOO_LARGE")
                || reason.startsWith("SSRF_")
                || reason.startsWith("INVALID_")
                || reason.contains("TAMPER")
                || reason.contains("REVOKED")
                || reason.contains("FORBIDDEN")
                || reason.contains("INSUFFICIENT");
    }

    private static String buildUpstreamUrl(String baseUrl, String subPath, String rawQuery) {
        String base = baseUrl.endsWith("/") && subPath.startsWith("/")
                ? baseUrl.substring(0, baseUrl.length() - 1)
                : baseUrl;
        String combined = base + subPath;
        if (rawQuery != null && !rawQuery.isBlank()) {
            combined += (combined.contains("?") ? "&" : "?") + rawQuery;
        }
        return combined;
    }

    private static byte[] loadAdminKey() {
        String envKey = System.getenv("ADMIN_KEY");
        String key = (envKey != null && !envKey.isBlank())
                ? envKey
                : "ZeroTrust_LocalAdmin_2026!";
        return key.getBytes(StandardCharsets.UTF_8);
    }

    private static boolean isValidAdminKey(String providedKey) {
        if (providedKey == null || providedKey.isBlank()) return false;
        return MessageDigest.isEqual(
                providedKey.getBytes(StandardCharsets.UTF_8),
                ADMIN_KEY_BYTES
        );
    }

    private static void handleProtectedRoute(
            HttpExchange exchange, String path, String requiredRole,
            RateLimiter rateLimiter, ThreatDetector threatDetector,
            GatewayGuard guard, TelemetryLogger telemetry,
            String successJson) throws IOException {

        String clientIp = getClientIp(exchange);
        if (blockIfBanned(exchange, path, clientIp, threatDetector, telemetry)) return;

        if (!rateLimiter.isAllowed(clientIp)) {
            telemetry.record(path, "BLOCKED", "RATE_LIMIT_EXCEEDED");
            handleStrike(threatDetector, telemetry, path, clientIp, "RATE_LIMIT_EXCEEDED");
            sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}");
            return;
        }

        GatewayGuard.Decision decision = guard.checkRequest(exchange, requiredRole);
        telemetry.record(path, decision.status, decision.reason);

        if (!decision.allowed) {
            handleStrike(threatDetector, telemetry, path, clientIp, decision.reason);
            String blockedJson = "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}";
            sendJson(exchange, decision.statusCode, blockedJson);
            return;
        }

        sendJson(exchange, 200, successJson);
    }

    private static String getClientIp(HttpExchange exchange) {
        String forwarded = exchange.getRequestHeaders().getFirst("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return exchange.getRemoteAddress().getAddress().getHostAddress();
    }

    private static void addCorsHeaders(HttpExchange exchange) {
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Admin-Key");
    }

    private static void addSecurityHeaders(HttpExchange exchange) {
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("X-Frame-Options", "DENY");
        exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");
    }

    private static boolean handleCorsPreflight(HttpExchange exchange) throws IOException {
        addCorsHeaders(exchange);
        addSecurityHeaders(exchange);
        if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return true;
        }
        return false;
    }

    private static void serveHtml(HttpExchange exchange, Path htmlPath, String notFoundMessage) throws IOException {
        addSecurityHeaders(exchange);
        if (Files.exists(htmlPath)) {
            byte[] bytes = Files.readAllBytes(htmlPath);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        } else {
            sendJson(exchange, 404, "{\"error\": \"" + notFoundMessage + "\"}");
        }
    }

    private static String extractQueryParam(String query, String key) {
        if (query == null) return null;
        String prefix = key + "=";
        for (String part : query.split("&")) {
            if (part.startsWith(prefix)) {
                return URLDecoder.decode(part.substring(prefix.length()), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static String extractJsonField(String json, String key) {
        if (json == null || json.isBlank()) return null;
        String marker = "\"" + key + "\"";
        int keyIdx = json.indexOf(marker);
        if (keyIdx == -1) return null;
        int colonIdx = json.indexOf(':', keyIdx + marker.length());
        if (colonIdx == -1) return null;
        int startQuote = json.indexOf('"', colonIdx + 1);
        if (startQuote == -1) return null;
        StringBuilder sb = new StringBuilder();
        boolean escaped = false;
        for (int i = startQuote + 1; i < json.length(); i++) {
            char c = json.charAt(i);
            if (escaped) {
                sb.append(c);
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                return sb.toString();
            } else {
                sb.append(c);
            }
        }
        return null;
    }

    private static void sendDownload(
            HttpExchange exchange, String contentType, String filename, String content) throws IOException {
        addCorsHeaders(exchange);
        addSecurityHeaders(exchange);
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + filename + "\"");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void sendJson(HttpExchange exchange, int statusCode, String jsonBody) throws IOException {
        addCorsHeaders(exchange);
        addSecurityHeaders(exchange);
        byte[] bytes = jsonBody.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}