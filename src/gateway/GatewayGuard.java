package gateway;

import com.sun.net.httpserver.HttpExchange;
import vault.TokenVault;

public class GatewayGuard {

    private final TokenVault vault;

    public GatewayGuard(TokenVault vault) {
        this.vault = vault;
    }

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

    public Decision checkRequest(HttpExchange exchange, String requiredRole) {
        String token = extractToken(exchange);
        if (!vault.isValid(token)) {
            String reason = vault.getFailureReason(token);
            return new Decision(false, 401, "BLOCKED", reason);
        }

        String actualRole = vault.getRole(token);
        if ("ADMIN".equalsIgnoreCase(requiredRole) && !"ADMIN".equalsIgnoreCase(actualRole)) {
            return new Decision(false, 403, "BLOCKED", "INSUFFICIENT_ROLE");
        }

        return new Decision(true, 200, "ALLOWED", "VALID (" + actualRole + ")");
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