# Zero-Trust API Gateway & Token Vault (Java)

A lightweight, pure-Java Zero-Trust API Gateway and Token Vault with cryptographic token signing, persistent audit logging, and a live click-based telemetry dashboard—containerized with Docker and deployed on Render.

**Live Demo:** [https://zerotrustgateway.onrender.com](https://zerotrustgateway.onrender.com)  
*(Note: Hosted on Render's free tier—if the server is asleep, the first load may take ~30–50 seconds to wake up.)*

## Features

### Stage 1: Core Gateway & Telemetry
* **Token Vault (`src/vault/TokenVault.java`):** Issues short-lived temporary tokens (60s TTL), validates expiry, and supports instant revocation (Kill Switch).
* **Gateway Guard (`src/gateway/GatewayGuard.java`):** Intercepts protected API requests and blocks missing, invalid, expired, or revoked tokens.
* **Live Telemetry (`src/telemetry/TelemetryLogger.java`):** Tracks real-time allowed/blocked counters and displays the latest 30 audit events.

### Stage 2: Security & UI Upgrades
* **Rate Limiting (`src/gateway/RateLimiter.java`):** Sliding-window rate limiter allowing up to **5 requests per 10 seconds** per IP before returning `HTTP 429 (RATE_LIMIT_EXCEEDED)`.
* **Role-Based Access Control (RBAC):** Enforces `USER` vs `ADMIN` roles across `/api/data` and `/api/admin` (blocks unauthorized access with `HTTP 403 INSUFFICIENT_ROLE`).
* **Interactive Web Dashboard (`web/index.html`):** One-click `USER`/`ADMIN` token issuance, live 60-second countdown timer, hacker attack simulation, Kill Switch, and a **High-Contrast / Colorblind Mode** toggle.

### Stage 3: Production Hardening
* **HMAC-SHA256 Signed Tokens (`src/vault/TokenSigner.java`):** Upgraded tokens to a tamper-proof Mini-JWT format (`base64Payload.hmacSignature`) with constant-time signature verification. Tampered or forged tokens are immediately rejected with `INVALID_SIGNATURE`.
* **Environment-Based Secrets:** Reads the signing key securely from the `GATEWAY_SECRET` environment variable in production (with a local dev fallback).
* **Persistent Audit Logging:** Appends every gateway decision to `audit.log` in JSON Lines format and automatically restores counters and recent events on server startup.

## Tech Stack
* **Backend:** Pure Java 21 (`com.sun.net.httpserver.HttpServer`, `javax.crypto.Mac`, zero external frameworks)
* **Frontend:** HTML, CSS, Vanilla JavaScript
* **Deployment:** Docker (`eclipse-temurin:21-jdk-alpine`) + Render

## Run Locally
1. Compile and run `src/Main.java` (JDK 21+).
2. *(Optional)* Set environment variables `PORT` (default `8080`) and `GATEWAY_SECRET`.
3. Open `http://localhost:8080/` in your browser.