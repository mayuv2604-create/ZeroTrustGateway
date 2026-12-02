package gateway;

import com.sun.net.httpserver.HttpExchange;
import vault.TokenVault;

public class GatewayGuard {

    private final TokenVault vault;

    public GatewayGuard(TokenVault vault) {
        this.vault = vault;
    }

    // Extracts token from "Authorization: Bearer <token>" header OR "?token=<token>" query param
    public String extractToken(HttpExchange exchange) {
        String authHeader = exchange.getRequestHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring("Bearer ".length()).trim();
        }

        String query = exchange.getRequestURI().getRawQuery();
        if (query != null) {
            for (String part : query.split("&")) {
                if (part.startsWith("token=")) {
                    return part.substring("token=".length()).trim();
                }
            }
        }
        return null;
    }

    // Evaluates whether the request is allowed under Zero-Trust rules
    public Decision checkRequest(HttpExchange exchange) {
        String token = extractToken(exchange);
        if (vault.isValid(token)) {
            return new Decision(true, 200, "ALLOWED", "VALID");
        }
        String reason = vault.getFailureReason(token);
        return new Decision(false, 401, "BLOCKED", reason);
    }

    public static class Decision {
        public final boolean allowed;
        public final int statusCode;
        public final String status;
        public final String reason;

        public Decision(boolean allowed, int statusCode, String status, String reason) {
            this.allowed = allowed;
            this.statusCode = statusCode;
            this.status = status;
            this.reason = reason;
        }
    }
}