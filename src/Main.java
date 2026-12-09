import auth.UserStore;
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
import java.util.concurrent.Executors;
import telemetry.TelemetryLogger;
import vault.TokenVault;
import gateway.UpstreamSigner;
import java.util.HashSet;
import java.util.Set;

public class Main {

    private static final int MAX_REQUEST_BODY_BYTES = 1024 * 1024; // 1 MB cap
    private static final int MIN_SECRET_LENGTH = 32;
    private static volatile byte[] adminKeyBytes;

    public static void main(String[] args) throws IOException {
        final TokenVault vault;
        final UpstreamSigner upstreamSigner;
        try {
            adminKeyBytes = loadRequiredSecret("ADMIN_KEY", MIN_SECRET_LENGTH);
            byte[] gatewaySecretBytes = loadRequiredSecret("GATEWAY_SECRET", MIN_SECRET_LENGTH);
            if (MessageDigest.isEqual(adminKeyBytes, gatewaySecretBytes)) {
                throw new IllegalStateException("ADMIN_KEY and GATEWAY_SECRET must not be identical.");
            }
            upstreamSigner = loadOptionalUpstreamSigner(adminKeyBytes, gatewaySecretBytes);
            vault = new TokenVault();
        } catch (IllegalStateException e) {
            System.err.println("STARTUP ERROR: " + e.getMessage());
            System.err.println("See .env.example for required environment variables.");
            System.exit(1);
            return;
        }

        String portEnv = System.getenv("PORT");
        int port = (portEnv != null && !portEnv.isBlank()) ? Integer.parseInt(portEnv) : 8080;

        DatabaseManager db = new DatabaseManager();
        UserStore userStore = new UserStore(db);
        GatewayGuard guard = new GatewayGuard(vault);
        TelemetryLogger telemetry = new TelemetryLogger(db);
        RateLimiter rateLimiter = new RateLimiter(5, 10);
        ThreatDetector threatDetector = new ThreatDetector(db, 5);
        AppRegistry appRegistry = new AppRegistry(db);
       ProxyRouter proxyRouter = new ProxyRouter(upstreamSigner);

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

        // User / Developer Portal
        server.createContext("/", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;
            serveHtml(exchange, Path.of("web", "index.html"), "web/index.html not found");
        });

        // Private Admin Console
        server.createContext("/admin", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;
            serveHtml(exchange, Path.of("web", "admin.html"), "Admin UI (web/admin.html) not created yet");
        });

        // Stage 7: Brand Icons & SEO Discovery Assets
        server.createContext("/icon.svg", exchange -> serveStaticFile(exchange, Path.of("web", "icon.svg"), "image/svg+xml"));
        server.createContext("/favicon.ico", exchange -> serveStaticFile(exchange, Path.of("web", "icon.svg"), "image/svg+xml"));
        server.createContext("/manifest.json", exchange -> serveStaticFile(exchange, Path.of("web", "manifest.json"), "application/manifest+json; charset=utf-8"));
        server.createContext("/robots.txt", exchange -> serveStaticFile(exchange, Path.of("web", "robots.txt"), "text/plain; charset=utf-8"));
        server.createContext("/sitemap.xml", exchange -> serveStaticFile(exchange, Path.of("web", "sitemap.xml"), "application/xml; charset=utf-8"));
        server.createContext("/app.js", exchange -> serveStaticFile(exchange, Path.of("web", "app.js"), "application/javascript; charset=utf-8"));
        server.createContext("/admin.js", exchange -> serveStaticFile(exchange, Path.of("web", "admin.js"), "application/javascript; charset=utf-8"));

        server.createContext("/health", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;
            String storage = db.isEnabled() ? "postgresql-neon" : "local-files";
            sendJson(exchange, 200, "{\"status\": \"UP\", \"service\": \"Zero-Trust API Gateway\", \"storage\": \"" + storage + "\"}", true);
        });

        // Guest Sandbox Token Minting: Strictly GUEST role (60s TTL)
        server.createContext("/token/issue", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;
            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/token/issue", clientIp, threatDetector, telemetry, true)) return;

            String token = vault.issueToken(60, "GUEST");
            sendJson(exchange, 200, "{\"token\": \"" + token + "\", \"role\": \"GUEST\", \"username\": \"guest\", \"expiresInSeconds\": 60}", true);
        });

        // Developer Sign Up: POST JSON {username, password} -> issues 15m USER token
        server.createContext("/auth/signup", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", true);
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/auth/signup", clientIp, threatDetector, telemetry, true)) return;

            if (!rateLimiter.isAllowed(clientIp)) {
                telemetry.record("/auth/signup", "BLOCKED", "RATE_LIMIT_EXCEEDED");
                handleStrike(threatDetector, telemetry, "/auth/signup", clientIp, "RATE_LIMIT_EXCEEDED");
                sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}", true);
                return;
            }

            byte[] rawBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
            if (rawBody == null) {
                telemetry.record("/auth/signup", "BLOCKED", "PAYLOAD_TOO_LARGE");
                handleStrike(threatDetector, telemetry, "/auth/signup", clientIp, "PAYLOAD_TOO_LARGE");
                sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}", true);
                return;
            }

            String body = new String(rawBody, StandardCharsets.UTF_8);
            String username = extractJsonField(body, "username");
            String password = extractJsonField(body, "password");

            UserStore.AuthResult res = userStore.signup(username, password);
            if (!res.success) {
                telemetry.record("/auth/signup", "BLOCKED", res.errorReason);
                int status = "USERNAME_TAKEN".equals(res.errorReason) ? 409 : 400;
                sendJson(exchange, status, "{\"status\": \"BLOCKED\", \"reason\": \"" + res.errorReason + "\"}", true);
                return;
            }

            String token = vault.issueUserToken(900, res.role, res.username);
            telemetry.record("/auth/signup", "ALLOWED", "USER_SIGNED_UP:" + res.username);
            sendJson(exchange, 201, "{\"token\": \"" + token + "\", \"role\": \"" + res.role + "\", \"username\": \"" + escapeJson(res.username) + "\", \"expiresInSeconds\": 900}", true);
        });

        // Developer Sign In: POST JSON {username, password} -> issues 15m USER token
        server.createContext("/auth/login", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", true);
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/auth/login", clientIp, threatDetector, telemetry, true)) return;

            if (!rateLimiter.isAllowed(clientIp)) {
                telemetry.record("/auth/login", "BLOCKED", "RATE_LIMIT_EXCEEDED");
                handleStrike(threatDetector, telemetry, "/auth/login", clientIp, "RATE_LIMIT_EXCEEDED");
                sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}", true);
                return;
            }

            byte[] rawBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
            if (rawBody == null) {
                telemetry.record("/auth/login", "BLOCKED", "PAYLOAD_TOO_LARGE");
                handleStrike(threatDetector, telemetry, "/auth/login", clientIp, "PAYLOAD_TOO_LARGE");
                sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}", true);
                return;
            }

            String body = new String(rawBody, StandardCharsets.UTF_8);
            String username = extractJsonField(body, "username");
            String password = extractJsonField(body, "password");

            UserStore.AuthResult res = userStore.login(username, password);
            if (!res.success) {
                telemetry.record("/auth/login", "BLOCKED", res.errorReason);
                handleStrike(threatDetector, telemetry, "/auth/login", clientIp, res.errorReason);
                sendJson(exchange, 401, "{\"status\": \"BLOCKED\", \"reason\": \"" + res.errorReason + "\"}", true);
                return;
            }

            String token = vault.issueUserToken(900, res.role, res.username);
            telemetry.record("/auth/login", "ALLOWED", "USER_LOGIN:" + res.username);
            sendJson(exchange, 200, "{\"token\": \"" + token + "\", \"role\": \"" + res.role + "\", \"username\": \"" + escapeJson(res.username) + "\", \"expiresInSeconds\": 900}", true);
        });

        // Private Admin Login: Requires POST + X-Admin-Key header
        server.createContext("/admin/login", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", false);
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/admin/login", clientIp, threatDetector, telemetry, false)) return;

            if (!rateLimiter.isAllowed(clientIp)) {
                telemetry.record("/admin/login", "BLOCKED", "RATE_LIMIT_EXCEEDED");
                handleStrike(threatDetector, telemetry, "/admin/login", clientIp, "RATE_LIMIT_EXCEEDED");
                sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}", false);
                return;
            }

            String providedKey = exchange.getRequestHeaders().getFirst("X-Admin-Key");
            if (!isValidAdminKey(providedKey)) {
                telemetry.record("/admin/login", "BLOCKED", "INVALID_ADMIN_KEY");
                handleStrike(threatDetector, telemetry, "/admin/login", clientIp, "INVALID_ADMIN_KEY");
                sendJson(exchange, 401, "{\"status\": \"BLOCKED\", \"reason\": \"INVALID_ADMIN_KEY\"}", false);
                return;
            }

            String bindingHash = guard.getClientBindingHash(exchange);
            String adminToken = vault.issueBoundToken(300, "ADMIN", bindingHash, System.currentTimeMillis(), "admin");
            long absoluteMaxSeconds = TokenVault.ADMIN_ABSOLUTE_MAX_MS / 1000L;
            telemetry.record("/admin/login", "ALLOWED", "ADMIN_LOGIN_SUCCESS");
            sendJson(exchange, 200, "{\"token\": \"" + adminToken + "\", \"role\": \"ADMIN\", \"expiresInSeconds\": 300, \"absoluteRemainingSeconds\": " + absoluteMaxSeconds + "}", false);
        });

        // Silent Admin Token Rotation: Requires POST + valid bound ADMIN token
        server.createContext("/admin/refresh", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", false);
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/admin/refresh", clientIp, threatDetector, telemetry, false)) return;

            String currentToken = guard.extractToken(exchange);
            String bindingHash = guard.getClientBindingHash(exchange);
            TokenVault.RotationResult rot = vault.rotateAdminToken(currentToken, 300, bindingHash);

            if (!rot.success) {
                telemetry.record("/admin/refresh", "BLOCKED", rot.errorReason);
                handleStrike(threatDetector, telemetry, "/admin/refresh", clientIp, rot.errorReason);
                int code = "TOKEN_BINDING_MISMATCH".equals(rot.errorReason) ? 403 : 401;
                sendJson(exchange, code, "{\"status\": \"BLOCKED\", \"reason\": \"" + rot.errorReason + "\"}", false);
                return;
            }

            telemetry.record("/admin/refresh", "ALLOWED", "ADMIN_TOKEN_ROTATED");
            sendJson(exchange, 200, "{\"token\": \"" + rot.token + "\", \"role\": \"ADMIN\", \"expiresInSeconds\": " + rot.expiresInSeconds + ", \"absoluteRemainingSeconds\": " + rot.absoluteRemainingSeconds + "}", false);
        });

        // Scoped list of active apps: COMPANY APIs + only apps owned by the signed-in USER
        server.createContext("/apps", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;

            String currentUser = null;
            String token = guard.extractToken(exchange);
            if (token != null && !token.isBlank()) {
                String role = vault.getRole(token);
                if ("USER".equalsIgnoreCase(role)) {
                    currentUser = vault.getSubject(token);
                }
            }

            sendJson(exchange, 200, appRegistry.toJsonForOwner(false, currentUser), true);
        });

        // Register a User App ("Shield My App"): Requires signed-in USER or ADMIN role (GUEST blocked)
        server.createContext("/apps/register", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", true);
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/apps/register", clientIp, threatDetector, telemetry, true)) return;

            if (!rateLimiter.isAllowed(clientIp)) {
                telemetry.record("/apps/register", "BLOCKED", "RATE_LIMIT_EXCEEDED");
                handleStrike(threatDetector, telemetry, "/apps/register", clientIp, "RATE_LIMIT_EXCEEDED");
                sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}", true);
                return;
            }

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "GUEST");
            if (!decision.allowed) {
                telemetry.record("/apps/register", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/apps/register", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", true);
                return;
            }

            String token = guard.extractToken(exchange);
            String role = vault.getRole(token);
            if ("GUEST".equalsIgnoreCase(role)) {
                telemetry.record("/apps/register", "BLOCKED", "GUEST_REGISTRATION_FORBIDDEN");
                sendJson(exchange, 403, "{\"status\": \"BLOCKED\", \"reason\": \"SIGN_IN_REQUIRED_TO_REGISTER\"}", true);
                return;
            }

            byte[] rawBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
            if (rawBody == null) {
                telemetry.record("/apps/register", "BLOCKED", "PAYLOAD_TOO_LARGE");
                handleStrike(threatDetector, telemetry, "/apps/register", clientIp, "PAYLOAD_TOO_LARGE");
                sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}", true);
                return;
            }

            String body = new String(rawBody, StandardCharsets.UTF_8);
            String query = exchange.getRequestURI().getRawQuery();
            String name = extractJsonField(body, "name");
            if (name == null) name = extractQueryParam(query, "name");
            String targetUrl = extractJsonField(body, "targetUrl");
            if (targetUrl == null) targetUrl = extractQueryParam(query, "targetUrl");

            String ownerUsername = vault.getSubject(token);
            AppRegistry.RegisterResult result = appRegistry.registerApp(name, targetUrl, ownerUsername);
            if (!result.success) {
                telemetry.record("/apps/register", "BLOCKED", result.error);
                handleStrike(threatDetector, telemetry, "/apps/register", clientIp, result.error);
                int code = result.error.startsWith("SSRF_") ? 403 : 400;
                sendJson(exchange, code, "{\"status\": \"BLOCKED\", \"reason\": \"" + result.error + "\"}", true);
                return;
            }

            telemetry.record("/apps/register", "ALLOWED", "REGISTERED:" + result.app.id);
            sendJson(exchange, 201, "{\"status\": \"REGISTERED\", \"app\": " + appRegistry.entryToJson(result.app) + "}", true);
        });

        // Owner App Delete: POST + signed-in USER token matching app owner
        server.createContext("/apps/delete", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", true);
                return;
            }

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/apps/delete", clientIp, threatDetector, telemetry, true)) return;

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "GUEST");
            if (!decision.allowed) {
                telemetry.record("/apps/delete", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/apps/delete", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", true);
                return;
            }

            String token = guard.extractToken(exchange);
            String role = vault.getRole(token);
            String username = vault.getSubject(token);
            if ("GUEST".equalsIgnoreCase(role) || username == null || username.isBlank()) {
                telemetry.record("/apps/delete", "BLOCKED", "NOT_APP_OWNER");
                sendJson(exchange, 403, "{\"status\": \"BLOCKED\", \"reason\": \"NOT_APP_OWNER\"}", true);
                return;
            }

            String id = extractQueryParam(exchange.getRequestURI().getRawQuery(), "id");
            if (id == null || id.isBlank()) {
                byte[] rawBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
                if (rawBody != null) {
                    id = extractJsonField(new String(rawBody, StandardCharsets.UTF_8), "id");
                }
            }

            boolean deleted = appRegistry.deleteAppByOwner(id, username);
            if (!deleted) {
                telemetry.record("/apps/delete", "BLOCKED", "FORBIDDEN_OR_NOT_FOUND");
                sendJson(exchange, 403, "{\"status\": \"BLOCKED\", \"reason\": \"NOT_APP_OWNER_OR_NOT_FOUND\"}", true);
                return;
            }

            telemetry.record("/apps/delete", "ALLOWED", "OWNER_DELETED:" + id + " by " + username);
            sendJson(exchange, 200, "{\"status\": \"DELETED\", \"id\": \"" + escapeJson(id) + "\"}", true);
        });

        // Admin App Management (GET list, POST toggle/delete)
        server.createContext("/admin/apps", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;

            String path = exchange.getRequestURI().getPath();
            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, path, clientIp, threatDetector, telemetry, false)) return;

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record(path, decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, path, clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", false);
                return;
            }

            String id = extractQueryParam(exchange.getRequestURI().getRawQuery(), "id");

            if (path.endsWith("/toggle")) {
                if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                    sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", false);
                    return;
                }
                AppRegistry.AppEntry updated = appRegistry.toggleApp(id);
                if (updated == null) {
                    sendJson(exchange, 404, "{\"error\": \"APP_NOT_FOUND\"}", false);
                    return;
                }
                telemetry.record("/admin/apps/toggle", "ALLOWED", updated.id + ":" + (updated.enabled ? "ENABLED" : "DISABLED"));
                sendJson(exchange, 200, "{\"status\": \"UPDATED\", \"app\": " + appRegistry.entryToJson(updated) + "}", false);
            } else if (path.endsWith("/delete")) {
                if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                    sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", false);
                    return;
                }
                boolean deleted = appRegistry.deleteApp(id);
                if (!deleted) {
                    sendJson(exchange, 400, "{\"error\": \"CANNOT_DELETE_OR_NOT_FOUND\"}", false);
                    return;
                }
                telemetry.record("/admin/apps/delete", "ALLOWED", "DELETED:" + id);
                sendJson(exchange, 200, "{\"status\": \"DELETED\", \"id\": \"" + escapeJson(id) + "\"}", false);
            } else {
                sendJson(exchange, 200, appRegistry.toJson(true), false);
            }
        });

        // Admin Ban List: View auto-banned IPs
        server.createContext("/admin/bans", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/admin/bans", clientIp, threatDetector, telemetry, false)) return;

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/admin/bans", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/admin/bans", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", false);
                return;
            }

            sendJson(exchange, 200, threatDetector.toJson(), false);
        });

        // Admin Unban: POST only
        server.createContext("/admin/unban", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/admin/unban", clientIp, threatDetector, telemetry, false)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", false);
                return;
            }

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/admin/unban", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/admin/unban", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", false);
                return;
            }

            String ip = extractQueryParam(exchange.getRequestURI().getRawQuery(), "ip");
            if (ip == null || ip.isBlank()) {
                byte[] rawBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
                if (rawBody == null) {
                    telemetry.record("/admin/unban", "BLOCKED", "PAYLOAD_TOO_LARGE");
                    handleStrike(threatDetector, telemetry, "/admin/unban", clientIp, "PAYLOAD_TOO_LARGE");
                    sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}", false);
                    return;
                }
                String body = new String(rawBody, StandardCharsets.UTF_8);
                ip = extractJsonField(body, "ip");
            }

            if (ip == null || ip.isBlank()) {
                sendJson(exchange, 400, "{\"unbanned\": false, \"error\": \"MISSING_IP\"}", false);
                return;
            }

            boolean unbanned = threatDetector.unban(ip);
            if (unbanned) {
                telemetry.record("/admin/unban", "ALLOWED", "IP_UNBANNED:" + ip);
                sendJson(exchange, 200, "{\"unbanned\": true, \"ip\": \"" + escapeJson(ip) + "\"}", false);
            } else {
                sendJson(exchange, 404, "{\"unbanned\": false, \"error\": \"IP_NOT_FOUND\"}", false);
            }
        });

        // Real Reverse Proxy: /proxy/<appId>[/sub/path] (GUEST, USER, or ADMIN allowed)
        server.createContext("/proxy/", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;

            String reqPath = exchange.getRequestURI().getPath();
            String clientIp = getClientIp(exchange);

            if (blockIfBanned(exchange, reqPath, clientIp, threatDetector, telemetry, true)) return;

            if (!rateLimiter.isAllowed(clientIp)) {
                telemetry.record(reqPath, "BLOCKED", "RATE_LIMIT_EXCEEDED");
                handleStrike(threatDetector, telemetry, reqPath, clientIp, "RATE_LIMIT_EXCEEDED");
                sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}", true);
                return;
            }

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "GUEST");
            if (!decision.allowed) {
                telemetry.record(reqPath, decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, reqPath, clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", true);
                return;
            }

String rawPath = exchange.getRequestURI().getRawPath();
            String rawQuery = exchange.getRequestURI().getRawQuery();
            if (rawPath == null || !rawPath.startsWith("/proxy/")) {
                telemetry.record(reqPath, "BLOCKED", "INVALID_PROXY_PATH");
                handleStrike(threatDetector, telemetry, reqPath, clientIp, "INVALID_PROXY_PATH");
                sendJson(exchange, 400, "{\"status\": \"BLOCKED\", \"reason\": \"INVALID_PROXY_PATH\"}", true);
                return;
            }

            String remainder = rawPath.substring("/proxy/".length());
            if (remainder.isBlank()) {
                sendJson(exchange, 400, "{\"status\": \"BLOCKED\", \"reason\": \"MISSING_APP_ID\"}", true);
                return;
            }

            int slashIdx = remainder.indexOf('/');
            String appId = (slashIdx == -1) ? remainder : remainder.substring(0, slashIdx);
            String subPath = (slashIdx == -1) ? "" : remainder.substring(slashIdx);

            if (!ProxyRouter.isSafeProxyPath(subPath) || !ProxyRouter.isSafeQueryString(rawQuery)) {
                telemetry.record(reqPath, "BLOCKED", "INVALID_PROXY_PATH");
                handleStrike(threatDetector, telemetry, reqPath, clientIp, "INVALID_PROXY_PATH");
                sendJson(exchange, 400, "{\"status\": \"BLOCKED\", \"reason\": \"INVALID_PROXY_PATH\"}", true);
                return;
            }

            AppRegistry.AppEntry app = appRegistry.getApp(appId);
            if (app == null) {
                telemetry.record(reqPath, "BLOCKED", "APP_NOT_FOUND");
                sendJson(exchange, 404, "{\"status\": \"BLOCKED\", \"reason\": \"APP_NOT_FOUND\"}", true);
                return;
            }
            if (!app.enabled) {
                telemetry.record(reqPath, "BLOCKED", "APP_DISABLED_BY_ADMIN");
                sendJson(exchange, 503, "{\"status\": \"BLOCKED\", \"reason\": \"APP_DISABLED_BY_ADMIN\"}", true);
                return;
            }

            String targetUrl = buildUpstreamUrl(app.targetUrl, subPath, rawQuery);
            byte[] reqBody = new byte[0];
            if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                reqBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
                if (reqBody == null) {
                    telemetry.record(reqPath, "BLOCKED", "PAYLOAD_TOO_LARGE");
                    handleStrike(threatDetector, telemetry, reqPath, clientIp, "PAYLOAD_TOO_LARGE");
                    sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}", true);
                    return;
                }
            }
            String reqContentType = exchange.getRequestHeaders().getFirst("Content-Type");

           String token = guard.extractToken(exchange);
String callerRole = vault.getRole(token);
String callerUser = vault.getSubject(token);
if (callerUser == null || callerUser.isBlank()) {
    callerUser = "GUEST".equalsIgnoreCase(callerRole) ? "guest" : "unknown";
}

ProxyRouter.ProxyResult proxyResult = proxyRouter.forward(
        exchange.getRequestMethod(), targetUrl, reqBody, reqContentType, callerUser, callerRole
);

            if (!proxyResult.success) {
                telemetry.record(reqPath, "BLOCKED", proxyResult.errorReason, proxyResult.latencyMs);
                handleStrike(threatDetector, telemetry, reqPath, clientIp, proxyResult.errorReason);
                sendJson(exchange, proxyResult.statusCode,
                        "{\"status\": \"BLOCKED\", \"reason\": \"" + proxyResult.errorReason + "\", \"latencyMs\": " + proxyResult.latencyMs + "}", true);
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

        // Protected Kill Switch: POST + ADMIN token required
        server.createContext("/token/revoke", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/token/revoke", clientIp, threatDetector, telemetry, false)) return;

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\": \"BLOCKED\", \"reason\": \"METHOD_NOT_ALLOWED\"}", false);
                return;
            }

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/token/revoke", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/token/revoke", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", false);
                return;
            }

            byte[] rawBody = readBodyLimited(exchange, MAX_REQUEST_BODY_BYTES);
            if (rawBody == null) {
                telemetry.record("/token/revoke", "BLOCKED", "PAYLOAD_TOO_LARGE");
                handleStrike(threatDetector, telemetry, "/token/revoke", clientIp, "PAYLOAD_TOO_LARGE");
                sendJson(exchange, 413, "{\"status\": \"BLOCKED\", \"reason\": \"PAYLOAD_TOO_LARGE\"}", false);
                return;
            }

            String token = extractJsonField(new String(rawBody, StandardCharsets.UTF_8), "token");
            if (token == null || token.isBlank()) {
                token = extractQueryParam(exchange.getRequestURI().getRawQuery(), "token");
            }

            boolean revoked = vault.revokeToken(token);
            if (revoked) {
                telemetry.record("/token/revoke", "ALLOWED", "TOKEN_REVOKED_BY_ADMIN");
                sendJson(exchange, 200, "{\"revoked\": true}", false);
            } else {
                sendJson(exchange, 400, "{\"revoked\": false, \"error\": \"Token not found or invalid\"}", false);
            }
        });

        // Protected Audit Log Export: ?format=csv or ?format=json (ADMIN token required)
        server.createContext("/telemetry/export", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/telemetry/export", clientIp, threatDetector, telemetry, false)) return;

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/telemetry/export", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/telemetry/export", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", false);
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
            if (handleCorsPreflight(exchange, false)) return;

            String clientIp = getClientIp(exchange);
            if (blockIfBanned(exchange, "/telemetry", clientIp, threatDetector, telemetry, false)) return;

            GatewayGuard.Decision decision = guard.checkRequest(exchange, "ADMIN");
            if (!decision.allowed) {
                telemetry.record("/telemetry", decision.status, decision.reason);
                handleStrike(threatDetector, telemetry, "/telemetry", clientIp, decision.reason);
                sendJson(exchange, decision.statusCode,
                        "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}", false);
                return;
            }

            sendJson(exchange, 200, telemetry.toJson(), false);
        });

        server.createContext("/api/data", exchange -> {
            if (handleCorsPreflight(exchange, true)) return;
            handleProtectedRoute(exchange, "/api/data", "GUEST", true, rateLimiter, threatDetector, guard, telemetry,
                "{\"status\": \"ALLOWED\", \"message\": \"Standard data endpoint reached!\", \"protected\": true}");
        });

        server.createContext("/api/admin", exchange -> {
            if (handleCorsPreflight(exchange, false)) return;
            handleProtectedRoute(exchange, "/api/admin", "ADMIN", false, rateLimiter, threatDetector, guard, telemetry,
                "{\"status\": \"ALLOWED\", \"message\": \"Top-secret ADMIN vault reached!\", \"role\": \"ADMIN\"}");
        });

        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        System.out.println("=====================================================================");
        System.out.println(" Zero-Trust Gateway (Stage 7: Branded + Hardened) on " + port);
        System.out.println(" User Portal:   http://localhost:" + port + "/");
        System.out.println(" Admin Console: http://localhost:" + port + "/admin");
        System.out.println("=====================================================================");
    }

    private static void serveStaticFile(HttpExchange exchange, Path filePath, String contentType) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod()) && !"HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(405, -1);
            exchange.close();
            return;
        }
        if (!Files.exists(filePath)) {
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
            return;
        }
        byte[] bytes = Files.readAllBytes(filePath);
        addSecurityHeaders(exchange);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Cache-Control", "public, max-age=86400");
        if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(200, -1);
        } else {
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        }
        exchange.close();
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
            ThreatDetector threatDetector, TelemetryLogger telemetry,
            boolean publicCors) throws IOException {
        if (threatDetector.isBanned(clientIp)) {
            telemetry.record(path, "BLOCKED", "IP_BANNED:" + clientIp);
            sendJson(exchange, 403, "{\"status\": \"BLOCKED\", \"reason\": \"IP_BANNED\"}", publicCors);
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
                || reason.equals("INVALID_CREDENTIALS")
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
    private static UpstreamSigner loadOptionalUpstreamSigner(byte[] adminKey, byte[] gatewaySecret) {
        String rawSecret = System.getenv("UPSTREAM_AUTH_SECRET");
        String rawHosts = System.getenv("UPSTREAM_SIGNED_HOSTS");
        boolean hasSecret = rawSecret != null && !rawSecret.isBlank();
        boolean hasHosts = rawHosts != null && !rawHosts.isBlank();

        if (!hasSecret && !hasHosts) {
            return null;
        }
        if (!hasSecret) {
            throw new IllegalStateException(
                "UPSTREAM_SIGNED_HOSTS is set, so UPSTREAM_AUTH_SECRET (min " + MIN_SECRET_LENGTH + " chars) is required."
            );
        }

        String trimmedSecret = rawSecret.trim();
        if (trimmedSecret.length() < MIN_SECRET_LENGTH) {
            throw new IllegalStateException(
                "UPSTREAM_AUTH_SECRET is too short. Minimum length is " + MIN_SECRET_LENGTH + " characters."
            );
        }
        byte[] upstreamBytes = trimmedSecret.getBytes(StandardCharsets.UTF_8);
        if (MessageDigest.isEqual(upstreamBytes, adminKey) || MessageDigest.isEqual(upstreamBytes, gatewaySecret)) {
            throw new IllegalStateException(
                "UPSTREAM_AUTH_SECRET must be distinct from ADMIN_KEY and GATEWAY_SECRET."
            );
        }

        Set<String> hosts = new HashSet<>();
        if (hasHosts) {
            for (String part : rawHosts.split(",")) {
                String host = part.trim();
                if (!host.isEmpty()) hosts.add(host);
            }
        }
        return new UpstreamSigner(trimmedSecret, hosts);
    }

    private static byte[] loadRequiredSecret(String envName, int minLength) {
        String value = System.getenv(envName);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(
                "Missing required " + envName + " environment variable (min " + minLength + " chars)."
            );
        }
        String trimmed = value.trim();
        if (trimmed.length() < minLength) {
            throw new IllegalStateException(
                envName + " is too short. Minimum length is " + minLength + " characters."
            );
        }
        return trimmed.getBytes(StandardCharsets.UTF_8);
    }

    private static boolean isValidAdminKey(String providedKey) {
        if (providedKey == null || providedKey.isBlank() || adminKeyBytes == null) return false;
        return MessageDigest.isEqual(
                providedKey.getBytes(StandardCharsets.UTF_8),
                adminKeyBytes
        );
    }

    private static void handleProtectedRoute(
            HttpExchange exchange, String path, String requiredRole, boolean publicCors,
            RateLimiter rateLimiter, ThreatDetector threatDetector,
            GatewayGuard guard, TelemetryLogger telemetry,
            String successJson) throws IOException {

        String clientIp = getClientIp(exchange);
        if (blockIfBanned(exchange, path, clientIp, threatDetector, telemetry, publicCors)) return;

        if (!rateLimiter.isAllowed(clientIp)) {
            telemetry.record(path, "BLOCKED", "RATE_LIMIT_EXCEEDED");
            handleStrike(threatDetector, telemetry, path, clientIp, "RATE_LIMIT_EXCEEDED");
            sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}", publicCors);
            return;
        }

        GatewayGuard.Decision decision = guard.checkRequest(exchange, requiredRole);
        telemetry.record(path, decision.status, decision.reason);

        if (!decision.allowed) {
            handleStrike(threatDetector, telemetry, path, clientIp, decision.reason);
            String blockedJson = "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}";
            sendJson(exchange, decision.statusCode, blockedJson, publicCors);
            return;
        }

        sendJson(exchange, 200, successJson, publicCors);
    }

    private static String getClientIp(HttpExchange exchange) {
        return GatewayGuard.resolveClientIp(exchange);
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
        exchange.getResponseHeaders().set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        exchange.getResponseHeaders().set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
        exchange.getResponseHeaders().set("Cross-Origin-Opener-Policy", "same-origin");
        exchange.getResponseHeaders().set(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; font-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        );
    }

    private static boolean handleCorsPreflight(HttpExchange exchange, boolean publicCors) throws IOException {
        if (publicCors) addCorsHeaders(exchange);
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
            sendJson(exchange, 404, "{\"error\": \"" + notFoundMessage + "\"}", false);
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

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static void sendDownload(
            HttpExchange exchange, String contentType, String filename, String content) throws IOException {
        addSecurityHeaders(exchange);
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + filename + "\"");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void sendJson(HttpExchange exchange, int statusCode, String jsonBody, boolean publicCors) throws IOException {
        if (publicCors) addCorsHeaders(exchange);
        addSecurityHeaders(exchange);
        byte[] bytes = jsonBody.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}