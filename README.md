# Zero-Trust API Gateway & Token Vault

A hardened, Java 21 Zero-Trust reverse-proxy API gateway and HMAC token vault with an interactive User Portal (`/`), Admin Console (`/admin`), real-time threat telemetry, and a 25-point automated Red-Team verification suite.

Live deployment: [https://zerotrustgateway.onrender.com](https://zerotrustgateway.onrender.com)

---

## Security Architecture

* **Fail-Closed Secret Validation (`ZTG-01`):** No hardcoded or default fallback secrets. The gateway refuses to start unless `ADMIN_KEY` and `GATEWAY_SECRET` (minimum 32 characters each) are provided via environment variables.
* **HMAC-SHA256 Token Vault & Binding:** Issues short-lived signed tokens (`USER`, `GUEST`, `ADMIN`) with constant-time signature and client-binding verification, admin shift caps, token rotation, and automatic expiry-based revocation pruning.
* **Allowlisted Upstream Request Signing (`ZTG-02`):** Signs outbound proxy requests to allowlisted backend hosts (`UPSTREAM_SIGNED_HOSTS`) with per-request HMAC-SHA256 headers so upstream services can authenticate gateway traffic and reject direct bypasses.
* **IP-Pinned SSRF & Path-Traversal Defense (`ZTG-03` / `ZTG-10`):** Validates resolved DNS records against private, loopback, link-local, metadata, NAT64, and 6to4 IPv4/IPv6 ranges, restricts outbound ports to `80`/`443`, re-validates every redirect hop, pins outbound sockets directly to the validated IP (preventing DNS rebinding), and blocks encoded traversal/control-character smuggling on `/proxy/` routes.
* **Auth & Anti-DoS Memory Hardening (`ZTG-04`):** Uses PBKDF2-HMAC-SHA256 (`100,000` iterations) with a 128-character password cap to block CPU-burn DoS, dummy-hash timing equalization for unknown usernames, and bounded/pruned in-memory structures across `RateLimiter`, `ThreatDetector` (strikes + bans), and `TokenVault`.
* **Hardened Multi-Stage Container (`ZTG-05`):** Builds in `eclipse-temurin:21-jdk-alpine` and runs in a minimal `eclipse-temurin:21-jre-alpine` image as non-root user `ztg` (`UID/GID 10001`) with `-XX:+UseContainerSupport`, `-XX:MaxRAMPercentage=75.0`, `.dockerignore`, and a container `HEALTHCHECK`.

---

## Environment Variables

See `.env.example` for reference. All secrets are injected at runtime:

| Variable | Required | Description |
| :--- | :---: | :--- |
| `ADMIN_KEY` | Yes | Admin Console & management API secret (**min 32 chars**) |
| `GATEWAY_SECRET` | Yes | HMAC-SHA256 signing key for token issuance/verification (**min 32 chars**) |
| `DATABASE_URL` | No | PostgreSQL / Neon connection string. Falls back automatically to local files (`apps.db`, `users.db`, `audit.log`) when unset or unreachable |
| `UPSTREAM_SIGNED_HOSTS` | No | Comma-separated allowlist of upstream hostnames to receive HMAC-signed proxy headers |
| `UPSTREAM_AUTH_SECRET` | Conditional | Required (**min 32 chars**) when `UPSTREAM_SIGNED_HOSTS` is configured |
| `PORT` | No | HTTP listen port (defaults to `8080`) |

---

## Running Locally (JDK 21)

### 1. Compile
**Windows (PowerShell):**
```powershell
javac -cp "lib/*" -d out (Get-ChildItem -Path src -Filter *.java -Recurse | ForEach-Object { $_.FullName })