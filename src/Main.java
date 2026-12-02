import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import gateway.GatewayGuard;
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
        int port = 8080;
        TokenVault vault = new TokenVault();
        GatewayGuard guard = new GatewayGuard(vault);
        TelemetryLogger telemetry = new TelemetryLogger();

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

        // Serve the Web Dashboard at http://localhost:8080/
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

        server.createContext("/token/issue", exchange -> {
            String token = vault.issueToken(60);
            sendJson(exchange, 200, "{\"token\": \"" + token + "\", \"expiresInSeconds\": 60}");
        });

        server.createContext("/token/revoke", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            String token = extractTokenParam(query);
            boolean revoked = vault.revokeToken(token);

            if (revoked) {
                sendJson(exchange, 200, "{\"revoked\": true, \"token\": \"" + token + "\"}");
            } else {
                sendJson(exchange, 400, "{\"revoked\": false, \"error\": \"Token not found\"}");
            }
        });

        server.createContext("/api/data", exchange -> {
            GatewayGuard.Decision decision = guard.checkRequest(exchange);
            telemetry.record("/api/data", decision.status, decision.reason);

            if (!decision.allowed) {
                String blockedJson = "{\"status\": \"" + decision.status + "\", \"reason\": \"" + decision.reason + "\"}";
                sendJson(exchange, decision.statusCode, blockedJson);
                return;
            }

            String response = "{\"status\": \"ALLOWED\", \"message\": \"Protected backend data reached!\", \"protected\": true}";
            sendJson(exchange, 200, response);
        });

        server.createContext("/telemetry", exchange -> {
            sendJson(exchange, 200, telemetry.toJson());
        });

        server.setExecutor(null);
        server.start();
        System.out.println("====================================================");
        System.out.println(" Zero-Trust Gateway running on port " + port);
        System.out.println(" Open Dashboard: http://localhost:" + port + "/");
        System.out.println("====================================================");
    }

    private static String extractTokenParam(String query) {
        if (query == null) return null;
        for (String part : query.split("&")) {
            if (part.startsWith("token=")) {
                return part.substring("token=".length());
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