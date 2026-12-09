import concurrent.futures
import http.client
import json
import os
import sys
import time
import urllib.parse

HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "8080"))
ADMIN_KEY = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("ADMIN_KEY", "").strip()
if not ADMIN_KEY:
    print("ERROR: Provide ADMIN_KEY via CLI argument or ADMIN_KEY environment variable.")
    sys.exit(1)
results = []


def send_req(method, path, headers=None, body=None, src_ip="127.0.0.2", timeout=10):
    conn = http.client.HTTPConnection(HOST, PORT, timeout=timeout, source_address=(src_ip, 0))
    req_headers = {"User-Agent": "RedTeamRunner/2.0"}
    if headers:
        req_headers.update(headers)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, raw.decode("utf-8", errors="replace"), resp_headers
    except (ConnectionResetError, BrokenPipeError) as e:
        return -1, f"CONNECTION_RESET ({e})", {}
    except Exception as e:
        return -2, f"ERROR ({e})", {}
    finally:
        conn.close()


def parse_json(text):
    try:
        return json.loads(text)
    except Exception:
        return {}


def log_result(hacker, test_name, status, detail):
    results.append((hacker, test_name, status, detail))
    tag = {
        "DEFENDED": "[DEFENDED ]",
        "VULN":     "[VULN FOUND]",
        "WARN":     "[WARNING  ]",
    }[status]
    print(f"  {tag} {test_name} -> {detail}")


def check_server_up():
    code, body, _ = send_req("GET", "/health", src_ip="127.0.0.2")
    if code != 200:
        print(f"ERROR: Gateway not reachable at http://{HOST}:{PORT}/health ({code}: {body})")
        sys.exit(1)
    print(f"Target online: http://{HOST}:{PORT} | {body.strip()}")


def setup_legit_tokens():
    creds = json.dumps({"username": "redteam_user", "password": "RedTeam_Pass_2026!"}).encode("utf-8")
    code, body, _ = send_req(
        "POST", "/auth/signup",
        headers={"Content-Type": "application/json"},
        body=creds,
        src_ip="127.0.0.2",
    )
    if code == 409:
        code, body, _ = send_req(
            "POST", "/auth/login",
            headers={"Content-Type": "application/json"},
            body=creds,
            src_ip="127.0.0.2",
        )
    if code not in (200, 201):
        print(f"ERROR: Could not mint baseline USER token (HTTP {code}: {body}).")
        sys.exit(1)
    user_token = parse_json(body).get("token", "")

    admin_headers = {
        "User-Agent": "LegitAdminBrowser/1.0",
        "X-Admin-Key": ADMIN_KEY,
    }
    code, body, _ = send_req("POST", "/admin/login", headers=admin_headers, src_ip="127.0.0.2")
    if code != 200:
        print(f"ERROR: Could not mint baseline ADMIN token (HTTP {code}: {body}).")
        sys.exit(1)
    admin_token = parse_json(body).get("token", "")
    return user_token, admin_token

# ==============================================================================
# HACKER 1: THE INFILTRATOR (Auth, HMAC Integrity, RBAC, Token Binding)
# ==============================================================================
def run_hacker_1(user_token, admin_token):
    print("\n=== HACKER 1: THE INFILTRATOR (Auth, Forgery, RBAC & Hijack) ===")
    h = "H1:Infiltrator"

    code, body, _ = send_req("GET", "/api/data", src_ip="127.0.0.11")
    if code == 401:
        log_result(h, "No-token access to /api/data", "DEFENDED", f"HTTP {code} ({parse_json(body).get('reason')})")
    else:
        log_result(h, "No-token access to /api/data", "VULN", f"Expected 401, got HTTP {code}")

    forged = user_token[:-1] + ("A" if user_token[-1] != "A" else "B")
    code, body, _ = send_req("GET", "/api/data", headers={"Authorization": f"Bearer {forged}"}, src_ip="127.0.0.12")
    if code == 401 and "INVALID_SIGNATURE" in body:
        log_result(h, "1-char HMAC signature tamper", "DEFENDED", "HTTP 401 (INVALID_SIGNATURE)")
    else:
        log_result(h, "1-char HMAC signature tamper", "VULN", f"HTTP {code}: {body}")

    code1, _, _ = send_req("GET", "/api/admin", headers={"Authorization": f"Bearer {user_token}"}, src_ip="127.0.0.13")
    code2, _, _ = send_req("GET", "/telemetry", headers={"Authorization": f"Bearer {user_token}"}, src_ip="127.0.0.14")
    if code1 == 403 and code2 == 403:
        log_result(h, "USER -> ADMIN privilege escalation", "DEFENDED", "HTTP 403 INSUFFICIENT_ROLE on /api/admin & /telemetry")
    else:
        log_result(h, "USER -> ADMIN privilege escalation", "VULN", f"/api/admin={code1}, /telemetry={code2}")

    # Stolen ADMIN token: same IP (127.0.0.2), different User-Agent
    code, body, _ = send_req(
        "GET", "/telemetry",
        headers={"User-Agent": "StolenTokenCurl/9.9", "Authorization": f"Bearer {admin_token}"},
        src_ip="127.0.0.2",
    )
    if code == 403 and "TOKEN_BINDING_MISMATCH" in body:
        log_result(h, "Stolen ADMIN token (User-Agent mismatch)", "DEFENDED", "HTTP 403 TOKEN_BINDING_MISMATCH")
    else:
        log_result(h, "Stolen ADMIN token (User-Agent mismatch)", "VULN", f"HTTP {code}: {body}")

    # Stolen ADMIN token: different real IP (127.0.0.99), same User-Agent
    code, body, _ = send_req(
        "GET", "/telemetry",
        headers={"User-Agent": "LegitAdminBrowser/1.0", "Authorization": f"Bearer {admin_token}"},
        src_ip="127.0.0.99",
    )
    if code == 403 and "TOKEN_BINDING_MISMATCH" in body:
        log_result(h, "Stolen ADMIN token (IP mismatch)", "DEFENDED", "HTTP 403 TOKEN_BINDING_MISMATCH")
    else:
        log_result(h, "Stolen ADMIN token (IP mismatch)", "VULN", f"HTTP {code}: {body}")

    # Revoke disposable USER token via POST JSON body, then replay it
    _, tb, _ = send_req("GET", "/token/issue", src_ip="127.0.0.15")
    victim_token = parse_json(tb).get("token", "")
    send_req(
        "POST", "/token/revoke",
        headers={
            "User-Agent": "LegitAdminBrowser/1.0",
            "Authorization": f"Bearer {admin_token}",
            "Content-Type": "application/json",
        },
        body=json.dumps({"token": victim_token}).encode("utf-8"),
        src_ip="127.0.0.2",
    )
    code, body, _ = send_req("GET", "/api/data", headers={"Authorization": f"Bearer {victim_token}"}, src_ip="127.0.0.16")
    if code == 401 and "TOKEN_REVOKED" in body:
        log_result(h, "Revoked token replay", "DEFENDED", "HTTP 401 TOKEN_REVOKED")
    else:
        log_result(h, "Revoked token replay", "VULN", f"HTTP {code}: {body}")


# ==============================================================================
# HACKER 2: THE TUNNEL RAT (SSRF, IP Obfuscation, Redirect Cap)
# ==============================================================================
def run_hacker_2(user_token, admin_token):
    print("\n=== HACKER 2: THE TUNNEL RAT (SSRF & Proxy Breakouts) ===")
    h = "H2:TunnelRat"

    ssrf_vectors = [
        ("Loopback IPv4",        "http://127.0.0.1:8080/health",             "127.0.0.21"),
        ("Cloud Metadata IP",    "http://169.254.169.254/latest/meta-data/", "127.0.0.22"),
        ("IPv6 Loopback",        "http://[::1]:8080/health",                 "127.0.0.23"),
        ("Decimal IP bypass",    "http://2130706433:8080/health",            "127.0.0.24"),
        ("Userinfo smuggling",   "https://google.com@127.0.0.1/health",      "127.0.0.25"),
        ("Local file:// scheme", "file:///C:/Windows/win.ini",               "127.0.0.26"),
        ("Private LAN 10.x",     "http://10.0.0.1/admin",                    "127.0.0.27"),
    ]

    for label, target_url, ip in ssrf_vectors:
        payload = json.dumps({"name": f"ssrf_{label}", "targetUrl": target_url})
        code, body, _ = send_req(
            "POST", "/apps/register",
            headers={"Authorization": f"Bearer {user_token}", "Content-Type": "application/json"},
            body=payload.encode("utf-8"),
            src_ip=ip,
        )
        reason = parse_json(body).get("reason", body[:60])
        if code in (400, 403):
            log_result(h, f"SSRF Register ({label})", "DEFENDED", f"HTTP {code} ({reason})")
        else:
            log_result(h, f"SSRF Register ({label})", "VULN", f"ALLOWED! HTTP {code}: {body}")

    # 2.8 Live redirect-loop cap test (5 redirects exceeds MAX_REDIRECTS=3)
    reg_payload = json.dumps({"name": "RedTeamRedirectLoop", "targetUrl": "https://httpbin.org/redirect/5"})
    code, body, _ = send_req(
        "POST", "/apps/register",
        headers={"Authorization": f"Bearer {user_token}", "Content-Type": "application/json"},
        body=reg_payload.encode("utf-8"),
        src_ip="127.0.0.28",
    )
    if code == 201:
        app_id = parse_json(body).get("app", {}).get("id")
        p_code, p_body, _ = send_req(
            "GET", f"/proxy/{app_id}",
            headers={"Authorization": f"Bearer {user_token}"},
            src_ip="127.0.0.29",
            timeout=15,
        )
        send_req(
            "POST", f"/admin/apps/delete?id={urllib.parse.quote(app_id)}",
            headers={"User-Agent": "LegitAdminBrowser/1.0", "Authorization": f"Bearer {admin_token}"},
            src_ip="127.0.0.2",
        )
        p_reason = parse_json(p_body).get("reason", p_body[:80])
        if p_code == 502 and "TOO_MANY_REDIRECTS" in p_reason:
            log_result(h, "Redirect hop cap (5 hops -> max 3)", "DEFENDED", "HTTP 502 TOO_MANY_REDIRECTS")
        elif p_code in (502, 504):
            log_result(h, "Redirect hop cap (5 hops -> max 3)", "WARN", f"httpbin unreachable (HTTP {p_code}: {p_reason})")
        else:
            log_result(h, "Redirect hop cap (5 hops -> max 3)", "VULN", f"HTTP {p_code}: {p_body[:100]}")


# ==============================================================================
# HACKER 3: THE WRECKER (OOM Body Bomb, Fuzzing, Virtual Thread Concurrency)
# ==============================================================================
def run_hacker_3(user_token):
    print("\n=== HACKER 3: THE WRECKER (OOM Payload, Fuzzing & Concurrency) ===")
    h = "H3:Wrecker"

    big_body = b'{"name":"bomb","targetUrl":"https://example.com","pad":"' + (b"X" * 1_200_000) + b'"}'
    code, body, _ = send_req(
        "POST", "/apps/register",
        headers={"Authorization": f"Bearer {user_token}", "Content-Type": "application/json"},
        body=big_body,
        src_ip="127.0.0.31",
    )
    if code == 413 and "PAYLOAD_TOO_LARGE" in body:
        log_result(h, "1.2 MB OOM payload bomb", "DEFENDED", "HTTP 413 PAYLOAD_TOO_LARGE")
    elif code == -1:
        h_code, _, _ = send_req("GET", "/health", src_ip="127.0.0.2")
        if h_code == 200:
            log_result(h, "1.2 MB OOM payload bomb", "DEFENDED", "Server dropped oversized stream early and stayed UP")
        else:
            log_result(h, "1.2 MB OOM payload bomb", "VULN", "Server crashed after 1.2 MB payload!")
    else:
        log_result(h, "1.2 MB OOM payload bomb", "VULN", f"Expected 413, got HTTP {code}: {body[:80]}")

    fuzz_body = b'{"name": "\\\\\\"\\u0000\x00", "targetUrl": "http://exa\\mple.com'
    code, body, _ = send_req(
        "POST", "/apps/register",
        headers={"Authorization": f"Bearer {user_token}", "Content-Type": "application/json"},
        body=fuzz_body,
        src_ip="127.0.0.32",
    )
    if code in (400, 403):
        log_result(h, "Malformed JSON / null-byte fuzz", "DEFENDED", f"Handled cleanly with HTTP {code}")
    else:
        log_result(h, "Malformed JSON / null-byte fuzz", "VULN", f"Unexpected HTTP {code}: {body[:80]}")

    def hit_health(i):
        t0 = time.perf_counter()
        c, _, _ = send_req("GET", "/health", src_ip=f"127.0.0.{100 + i}")
        return c, (time.perf_counter() - t0) * 1000

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        outcomes = list(pool.map(hit_health, range(20)))

    ok_count = sum(1 for c, _ in outcomes if c == 200)
    max_ms = max(ms for _, ms in outcomes)
    if ok_count == 20:
        log_result(h, "20-thread Virtual Thread concurrency burst", "DEFENDED", f"20/20 succeeded (max {max_ms:.0f} ms)")
    else:
        log_result(h, "20-thread Virtual Thread concurrency burst", "VULN", f"Only {ok_count}/20 succeeded")


# ==============================================================================
# HACKER 4: THE BRUTE (Rate Limit + 5-Strike Auto-Ban Across ALL Routes)
# ==============================================================================
def run_hacker_4():
    print("\n=== HACKER 4: THE BRUTE (Brute Force, Rate Limit & Auto-Ban) ===")
    h = "H4:Brute"
    brute_ip = "127.0.0.40"

    codes = []
    banned_triggered = False

    for i in range(1, 9):
        code, body, _ = send_req("POST", "/admin/login", headers={"X-Admin-Key": f"WrongPass_{i}"}, src_ip=brute_ip)
        reason = parse_json(body).get("reason", "")
        codes.append(f"{code}:{reason}")
        if code == 403 and reason == "IP_BANNED":
            banned_triggered = True
            break

    if banned_triggered:
        log_result(h, "5-strike brute-force auto-ban", "DEFENDED", f"Auto-banned cleanly -> {' | '.join(codes)}")
    else:
        log_result(h, "5-strike brute-force auto-ban", "VULN", f"Never triggered IP_BANNED -> {' | '.join(codes)}")

    code, body, _ = send_req("GET", "/token/issue", src_ip=brute_ip)
    if code == 403 and "IP_BANNED" in body:
        log_result(h, "Cross-route ban enforcement (/token/issue)", "DEFENDED", "HTTP 403 IP_BANNED")
    else:
        log_result(h, "Cross-route ban enforcement (/token/issue)", "VULN", f"HTTP {code}: {body}")

    code, body, _ = send_req("GET", "/telemetry", src_ip=brute_ip)
    if code == 403 and "IP_BANNED" in body:
        log_result(h, "Early ban enforcement on /telemetry", "DEFENDED", "HTTP 403 IP_BANNED")
    else:
        log_result(h, "Early ban enforcement on /telemetry", "VULN", f"Got HTTP {code}: {body}")


# ==============================================================================
# HACKER 5: THE GHOST (Header Spoofing, CORS, Query Tokens, Method Enforcement)
# ==============================================================================
def run_hacker_5(user_token, admin_token):
    print("\n=== HACKER 5: THE GHOST (Evasion & Architectural Blind Spots) ===")
    h = "H5:Ghost"

    # 5.1 Rotate fake X-Forwarded-For headers from a single real TCP IP (127.0.0.50)
    blocked_spoof = False
    spoof_trace = []
    for i in range(1, 9):
        code, body, _ = send_req(
            "POST", "/admin/login",
            headers={"X-Forwarded-For": f"203.0.113.{i}", "X-Admin-Key": f"SpoofGuess_{i}"},
            src_ip="127.0.0.50",
        )
        reason = parse_json(body).get("reason", "")
        spoof_trace.append(f"{code}:{reason}")
        if code == 403 and reason == "IP_BANNED":
            blocked_spoof = True
            break

    if blocked_spoof:
        log_result(h, "X-Forwarded-For spoof (rate-limit & ban bypass)", "DEFENDED", f"Spoof ignored, real IP banned -> {' | '.join(spoof_trace)}")
    else:
        log_result(h, "X-Forwarded-For spoof (rate-limit & ban bypass)", "VULN", f"Bypassed protection -> {' | '.join(spoof_trace)}")

    # 5.2 Security headers & restricted CORS on /telemetry
    _, _, headers = send_req(
        "GET", "/telemetry",
        headers={"User-Agent": "LegitAdminBrowser/1.0", "Authorization": f"Bearer {admin_token}"},
        src_ip="127.0.0.2",
    )
    sec_ok = (
        headers.get("x-content-type-options") == "nosniff"
        and headers.get("x-frame-options") == "DENY"
        and headers.get("referrer-policy") == "no-referrer"
    )
    if sec_ok:
        log_result(h, "Baseline HTTP security headers", "DEFENDED", "nosniff + X-Frame-Options:DENY + no-referrer present")
    else:
        log_result(h, "Baseline HTTP security headers", "VULN", f"Missing security headers: {headers}")

    if "access-control-allow-origin" not in headers:
        log_result(h, "CORS policy on private /telemetry", "DEFENDED", "No wildcard CORS on admin endpoint")
    else:
        log_result(h, "CORS policy on private /telemetry", "WARN", f"CORS header exposed: {headers.get('access-control-allow-origin')}")

    # 5.3 Query-string token rejection (?token=...)
    code, body, _ = send_req("GET", f"/api/data?token={urllib.parse.quote(user_token)}", src_ip="127.0.0.55")
    if code == 401 and "MISSING_TOKEN" in body:
        log_result(h, "URL query-string token rejection (?token=)", "DEFENDED", "HTTP 401 MISSING_TOKEN (Header-only enforced)")
    else:
        log_result(h, "URL query-string token rejection (?token=)", "VULN", f"Expected 401, got HTTP {code}: {body}")

    # 5.4 POST-only enforcement on state-changing admin routes
    code, body, _ = send_req(
        "GET", "/admin/apps/toggle?id=nonexistent_test_id",
        headers={"User-Agent": "LegitAdminBrowser/1.0", "Authorization": f"Bearer {admin_token}"},
        src_ip="127.0.0.2",
    )
    if code == 405:
        log_result(h, "POST-only enforcement on /admin/apps/toggle", "DEFENDED", "HTTP 405 METHOD_NOT_ALLOWED")
    else:
        log_result(h, "POST-only enforcement on /admin/apps/toggle", "VULN", f"Expected 405, got HTTP {code}: {body}")


def print_summary():
    defended = sum(1 for r in results if r[2] == "DEFENDED")
    vulns = [r for r in results if r[2] == "VULN"]
    warns = [r for r in results if r[2] == "WARN"]

    print("\n" + "=" * 72)
    print(f" RED-TEAM FINAL SCORECARD: {defended} DEFENDED | {len(vulns)} VULNERABILITIES | {len(warns)} WARNINGS")
    print("=" * 72)

    if vulns:
        print("\n[CRITICAL FINDINGS TO FIX]:")
        for h, name, _, detail in vulns:
            print(f"  - ({h}) {name}: {detail}")

    if warns:
        print("\n[HARDENING OPPORTUNITIES]:")
        for h, name, _, detail in warns:
            print(f"  - ({h}) {name}: {detail}")

    print("=" * 72)


if __name__ == "__main__":
    check_server_up()
    u_tok, a_tok = setup_legit_tokens()
    run_hacker_1(u_tok, a_tok)
    run_hacker_2(u_tok, a_tok)
    run_hacker_3(u_tok)
    run_hacker_4()
    run_hacker_5(u_tok, a_tok)
    print_summary()