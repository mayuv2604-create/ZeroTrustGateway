package gateway;

import com.sun.net.httpserver.HttpExchange;
import vault.TokenVault;

public class GatewayGuard {

    private static final boolean TRUST_PROXY =
            (System.getenv("RENDER") != null && !System.getenv("RENDER").isBlank())
            || "true".equalsIgnoreCase(System.getenv("TRUST_PROXY"));

    private final TokenVault vault;

    public GatewayGuard(TokenVault vault) {
        this.vault = vault;
    }

    public static String resolveClientIp(HttpExchange exchange) {
        if (TRUST_PROXY) {
            String cfIp = exchange.getRequestHeaders().getFirst("CF-Connecting-IP");
            if (cfIp != null && !cfIp.isBlank()) {
                return cfIp.trim();
            }
            String forwarded = exchange.getRequestHeaders().getFirst("X-Forwarded-For");
            if (forwarded != null && !forwarded.isBlank()) {
                String[] parts = forwarded.split(",");
                for (int i = parts.length - 1; i >= 0; i--) {
                    String candidate = parts[i].trim();
                    if (!candidate.isBlank()) {
                        return candidate;
                    }
                }
            }
        }
        return exchange.getRemoteAddress().getAddress().getHostAddress();
    }

    public String extractToken(HttpExchange exchange) {
        String authHeader = exchange.getRequestHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring("Bearer ".length()).trim();
        }
        return null;
    }

    public String getClientBindingHash(HttpExchange exchange) {
        String ip = resolveClientIp(exchange);
        String userAgent = exchange.getRequestHeaders().getFirst("User-Agent");
        return vault.computeBindingHash(ip, userAgent);
    }

    public Decision checkRequest(HttpExchange exchange, String requiredRole) {
        String token = extractToken(exchange);
        String bindingHash = getClientBindingHash(exchange);

        String reason = vault.getFailureReason(token, bindingHash);
        if (!"VALID".equals(reason)) {
            int statusCode = "TOKEN_BINDING_MISMATCH".equals(reason) ? 403 : 401;
            return new Decision(false, statusCode, "BLOCKED", reason);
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