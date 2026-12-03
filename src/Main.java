import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import gateway.GatewayGuard;
import gateway.RateLimiter;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import telemetry.TelemetryLogger;
import vault.TokenVault;

public class Main {
    public static void main(String[] args) throws IOException {
        String portEnv = System.getenv("PORT");
        int port = (portEnv != null && !portEnv.isBlank()) ? Integer.parseInt(portEnv) : 8080;
        TokenVault vault = new TokenVault();
        GatewayGuard guard = new GatewayGuard(vault);
        TelemetryLogger telemetry = new TelemetryLogger();
        RateLimiter rateLimiter = new RateLimiter(5, 10);

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

        server.createContext("/", exchange -> {
            Path htmlPath = Path.of("web", "index.html");
            if (Files.exists(htmlPath)) {
                byte[] bytes = Files.readAllBytes(htmlPath);
                exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
                exchange.sendResponseHeaders(200, bytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
            } else {
                sendJson(exchange, 404, "{\"error\": \"web/index.html not found\"}");
            }
        });

        server.createContext("/health", exchange -> {
            sendJson(exchange, 200, "{\"status\": \"UP\", \"service\": \"Zero-Trust API Gateway\"}");
        });

        // Supports /token/issue?role=USER or /token/issue?role=ADMIN
        server.createContext("/token/issue", exchange -> {
            String roleParam = extractQueryParam(exchange.getRequestURI().getRawQuery(), "role");
            String role = "ADMIN".equalsIgnoreCase(roleParam) ? "ADMIN" : "USER";
            String token = vault.issueToken(60, role);
            sendJson(exchange, 200, "{\"token\": \"" + token + "\", \"role\": \"" + role + "\", \"expiresInSeconds\": 60}");
        });

        server.createContext("/token/revoke", exchange -> {
            String token = extractQueryParam(exchange.getRequestURI().getRawQuery(), "token");
            boolean revoked = vault.revokeToken(token);
            if (revoked) {
                sendJson(exchange, 200, "{\"revoked\": true, \"token\": \"" + token + "\"}");
            } else {
                sendJson(exchange, 400, "{\"revoked\": false, \"error\": \"Token not found\"}");
            }
        });

        server.createContext("/api/data", exchange -> {
            handleProtectedRoute(exchange, "/api/data", "USER", rateLimiter, guard, telemetry,
                "{\"status\": \"ALLOWED\", \"message\": \"Standard user data reached!\", \"protected\": true}");
        });

        server.createContext("/api/admin", exchange -> {
            handleProtectedRoute(exchange, "/api/admin", "ADMIN", rateLimiter, guard, telemetry,
                "{\"status\": \"ALLOWED\", \"message\": \"Top-secret ADMIN vault reached!\", \"role\": \"ADMIN\"}");
        });

        server.createContext("/telemetry", exchange -> {
            sendJson(exchange, 200, telemetry.toJson());
        });

        server.setExecutor(null);
        server.start();
        System.out.println("====================================================");
        System.out.println(" Zero-Trust Gateway (Stage 2: Rate Limit + RBAC) on " + port);
        System.out.println(" Open Dashboard: http://localhost:" + port + "/");
        System.out.println("====================================================");
    }

    private static void handleProtectedRoute(
            HttpExchange exchange, String path, String requiredRole,
            RateLimiter rateLimiter, GatewayGuard guard, TelemetryLogger telemetry,
            String successJson) throws IOException {

        String clientIp = exchange.getRemoteAddress().getAddress().getHostAddress();
        if (!rateLimiter.isAllowed(clientIp)) {
            telemetry.record(path, "BLOCKED", "RATE_LIMIT_EXCEEDED");
            sendJson(exchange, 429, "{\"status\": \"BLOCKED\", \"reason\": \"RATE_LIMIT_EXCEEDED\"}");
            return;
        }

        GatewayGuard.Decision decision = guard.checkRequest(exchange, requiredRole);
        telemetry.record(path, decision.status, decision.reason);

        if (!decision.allowed) {
            String blockedJson = "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}";
            sendJson(exchange, decision.statusCode, blockedJson);
            return;
        }

        sendJson(exchange, 200, successJson);
    }

    private static String extractQueryParam(String query, String key) {
        if (query == null) return null;
        String prefix = key + "=";
        for (String part : query.split("&")) {
            if (part.startsWith(prefix)) {
                return part.substring(prefix.length());
            }
        }
        return null;
    }

    private static void sendJson(HttpExchange exchange, int statusCode, String jsonBody) throws IOException {
        byte[] bytes = jsonBody.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}