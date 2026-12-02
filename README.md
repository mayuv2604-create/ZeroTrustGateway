# Zero-Trust API Gateway & Token Vault (Java)

A lightweight, pure-Java Zero-Trust API Gateway and Token Vault with a live click-based telemetry dashboard.

## Current Features (Stage 1 MVP)
- **Token Vault (`src/vault/TokenVault.java`):** Issues short-lived temporary tokens (60s TTL), validates expiry, and supports instant revocation (kill switch).
- **Zero-Trust Guard (`src/gateway/GatewayGuard.java`):** Intercepts protected routes (`/api/data`), verifies every request, and blocks missing, invalid, expired, or revoked tokens.
- **Telemetry Logger (`src/telemetry/TelemetryLogger.java`):** Tracks real-time allow/block counts and recent audit events.
- **Web Dashboard (`web/index.html`):** High-contrast control panel to issue tokens, test valid traffic, simulate attacks, and revoke tokens with one click.

## How to Run
1. Open the project in VS Code.
2. Run `src/Main.java`.
3. Open `http://localhost:8080/` in your browser.