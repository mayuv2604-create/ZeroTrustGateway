const IDLE_LIMIT_MS = 15 * 60 * 1000; // 15 minutes idle timeout

let adminToken = "";
let adminExpiresAt = 0;
let adminAbsoluteExpiresAt = 0;
let lastActivityAt = Date.now();
let isRotating = false;
let pollInterval = null;
let timerInterval = null;

function $(id) { return document.getElementById(id); }

function recordActivity() {
  if (adminToken) lastActivityAt = Date.now();
}

function formatDuration(sec) {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${String(s).padStart(2, "0")}s`;
}

function toggleContrast() {
  document.body.classList.toggle("high-contrast");
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function setStatus(id, msg, type) {
  const el = $(id);
  if (!el) return;
  el.textContent = msg;
  el.className = "status-line show " + (type || "");
}

async function adminLogin() {
  const key = $("adminKeyInput").value.trim();
  if (!key) {
    setStatus("loginStatus", "Please enter the ADMIN_KEY.", "bad");
    return;
  }

  try {
    const res = await fetch("/admin/login", {
      method: "POST",
      headers: { "X-Admin-Key": key }
    });
    const data = await res.json();
    if (!res.ok) {
      setStatus("loginStatus", `Access Denied (HTTP ${res.status}): ${data.reason || "INVALID_ADMIN_KEY"}`, "bad");
      return;
    }

    const now = Date.now();
    adminToken = data.token;
    adminExpiresAt = now + (data.expiresInSeconds * 1000);
    adminAbsoluteExpiresAt = now + ((data.absoluteRemainingSeconds || 14400) * 1000);
    lastActivityAt = now;

    $("adminKeyInput").value = "";
    $("adminTokenDisplay").textContent = adminToken;
    $("lockScreen").classList.add("hidden");
    $("dashboard").classList.remove("hidden");
    $("logoutBtn").classList.remove("hidden");

    startTimers();
    await refreshAll();
  } catch (e) {
    setStatus("loginStatus", "Connection error: " + e.message, "bad");
  }
}

async function rotateAdminToken() {
  if (!adminToken || isRotating) return;
  isRotating = true;
  try {
    const res = await fetch("/admin/refresh", {
      method: "POST",
      headers: { "Authorization": "Bearer " + adminToken }
    });
    if (!res.ok) {
      logout("Session could not be renewed (expired or device mismatch). Re-enter ADMIN_KEY.");
      return;
    }
    const data = await res.json();
    const now = Date.now();
    adminToken = data.token;
    adminExpiresAt = now + (data.expiresInSeconds * 1000);
    adminAbsoluteExpiresAt = now + (data.absoluteRemainingSeconds * 1000);
    $("adminTokenDisplay").textContent = adminToken;
  } catch (_) {
  } finally {
    isRotating = false;
  }
}

function logout(reasonMsg) {
  adminToken = "";
  isRotating = false;
  if (pollInterval) clearInterval(pollInterval);
  if (timerInterval) clearInterval(timerInterval);
  $("dashboard").classList.add("hidden");
  $("logoutBtn").classList.add("hidden");
  $("lockScreen").classList.remove("hidden");
  if (reasonMsg) {
    setStatus("loginStatus", reasonMsg, "bad");
  } else {
    $("loginStatus").className = "status-line";
  }
}

function startTimers() {
  if (timerInterval) clearInterval(timerInterval);
  if (pollInterval) clearInterval(pollInterval);

  const tick = () => {
    const now = Date.now();
    const idleLeft = Math.max(0, Math.ceil((lastActivityAt + IDLE_LIMIT_MS - now) / 1000));
    const absLeft = Math.max(0, Math.ceil((adminAbsoluteExpiresAt - now) / 1000));
    const tokenLeft = Math.max(0, Math.ceil((adminExpiresAt - now) / 1000));

    if (idleLeft === 0) {
      logout("Console locked after 15 minutes of inactivity. Re-enter ADMIN_KEY.");
      return;
    }
    if (absLeft === 0) {
      logout("4-hour admin shift limit reached. Please re-authenticate.");
      return;
    }

    $("adminTimer").textContent = formatDuration(Math.min(idleLeft, absLeft));

    if (tokenLeft <= 60 && !isRotating) {
      rotateAdminToken();
    }
  };

  tick();
  timerInterval = setInterval(tick, 1000);
  pollInterval = setInterval(() => {
    fetchTelemetry();
    fetchBans();
  }, 3000);
}

async function refreshAll() {
  await Promise.all([fetchTelemetry(), fetchAdminApps(), fetchBans()]);
}

async function fetchTelemetry() {
  if (!adminToken) return;
  try {
    const res = await fetch("/telemetry", {
      headers: { "Authorization": "Bearer " + adminToken }
    });
    if (res.status === 401 || res.status === 403) {
      logout("Session revoked, expired, or device mismatch. Re-enter ADMIN_KEY.");
      return;
    }
    const data = await res.json();
    $("mTotal").textContent = data.total ?? 0;
    $("mAllowed").textContent = data.allowed ?? 0;
    $("mBlocked").textContent = data.blocked ?? 0;

    const tbody = $("auditBody");
    const events = data.events || [];
    if (!events.length) {
      tbody.innerHTML = '<tr><td colspan="5">No audit events recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = events.map(ev => {
      const isOk = ev.status === "ALLOWED";
      const badge = isOk
        ? '<span class="badge badge-ok">✓ ALLOWED</span>'
        : '<span class="badge badge-bad">✕ BLOCKED</span>';
      const lat = (typeof ev.latencyMs === "number" && ev.latencyMs >= 0) ? `${ev.latencyMs} ms` : "—";
      return `
        <tr>
          <td>${escapeHtml(ev.time)}</td>
          <td><code>${escapeHtml(ev.path)}</code></td>
          <td>${badge}</td>
          <td>${escapeHtml(lat)}</td>
          <td>${escapeHtml(ev.reason)}</td>
        </tr>
      `;
    }).join("");
  } catch (_) {}
}

async function fetchBans() {
  if (!adminToken) return;
  try {
    const res = await fetch("/admin/bans", {
      headers: { "Authorization": "Bearer " + adminToken }
    });
    if (!res.ok) return;
    const data = await res.json();
    const bans = data.bans || [];
    $("banThreshold").textContent = data.threshold ?? 5;
    $("mBanned").textContent = bans.length;

    const tbody = $("bansBody");
    if (!bans.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="color:var(--muted);">No banned IPs — all clear.</td></tr>';
      return;
    }
    tbody.innerHTML = bans.map(b => `
      <tr>
        <td><code>${escapeHtml(b.ip)}</code></td>
        <td><span class="badge badge-bad">⚠ ${escapeHtml(b.reason)}</span></td>
        <td><span class="badge badge-warn">${escapeHtml(b.strikes)} strikes</span></td>
        <td style="color:var(--muted);">${escapeHtml(b.bannedAt)}</td>
        <td>
          <button type="button" class="btn btn-ok" style="padding:4px 10px; font-size:0.78rem;" data-unban-ip="${escapeHtml(b.ip)}">Unban IP</button>
        </td>
      </tr>
    `).join("");
  } catch (_) {}
}

async function unbanIp(ip) {
  if (!adminToken || !ip) return;
  try {
    const res = await fetch(`/admin/unban?ip=${encodeURIComponent(ip)}`, {
      method: "POST",
      headers: { "Authorization": "Bearer " + adminToken }
    });
    const data = await res.json();
    if (res.ok && data.unbanned) {
      setStatus("banStatus", `Unbanned ${ip} successfully.`, "ok");
      await refreshAll();
    } else {
      setStatus("banStatus", `Failed to unban ${ip}: ${data.error || data.reason}`, "bad");
    }
  } catch (e) {
    setStatus("banStatus", "Unban error: " + e.message, "bad");
  }
}

async function exportAudit(format) {
  if (!adminToken) return;
  try {
    const res = await fetch(`/telemetry/export?format=${encodeURIComponent(format)}`, {
      headers: { "Authorization": "Bearer " + adminToken }
    });
    if (res.status === 401 || res.status === 403) {
      logout("Session revoked or expired. Re-enter ADMIN_KEY to unlock.");
      return;
    }
    if (!res.ok) {
      setStatus("exportStatus", `Export failed (HTTP ${res.status}).`, "bad");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = format === "csv" ? "audit_logs.csv" : "audit_logs.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setStatus("exportStatus", `Downloaded audit_logs.${format} successfully.`, "ok");
    await fetchTelemetry();
  } catch (e) {
    setStatus("exportStatus", "Export error: " + e.message, "bad");
  }
}

async function fetchAdminApps() {
  if (!adminToken) return;
  try {
    const res = await fetch("/admin/apps", {
      headers: { "Authorization": "Bearer " + adminToken }
    });
    if (!res.ok) return;
    const data = await res.json();
    const apps = data.apps || [];
    const tbody = $("adminAppsBody");
    tbody.innerHTML = apps.map(app => {
      const statusBadge = app.enabled
        ? '<span class="badge badge-ok">ENABLED</span>'
        : '<span class="badge badge-bad">DISABLED</span>';
      const toggleLabel = app.enabled ? "Disable" : "Enable";
      const delBtn = app.type === "USER"
        ? `<button type="button" class="btn btn-danger" style="padding:4px 9px; font-size:0.78rem;" data-delete-id="${escapeHtml(app.id)}">Delete</button>`
        : `<span class="badge badge-muted">Built-in</span>`;
      return `
        <tr>
          <td><strong>${escapeHtml(app.name)}</strong></td>
          <td>${escapeHtml(app.type)}</td>
          <td><code>${escapeHtml(app.proxyPath)}</code></td>
          <td style="max-width:240px; word-break:break-all; color:var(--muted);">${escapeHtml(app.targetUrl)}</td>
          <td>${statusBadge}</td>
          <td>
            <div class="btn-row">
              <button type="button" class="btn btn-secondary" style="padding:4px 9px; font-size:0.78rem;" data-toggle-id="${escapeHtml(app.id)}">${toggleLabel}</button>
              ${delBtn}
            </div>
          </td>
        </tr>
      `;
    }).join("");
  } catch (_) {}
}

async function toggleApp(id) {
  await fetch(`/admin/apps/toggle?id=${encodeURIComponent(id)}`, {
    method: "POST",
    headers: { "Authorization": "Bearer " + adminToken }
  });
  await refreshAll();
}

async function deleteApp(id) {
  await fetch(`/admin/apps/delete?id=${encodeURIComponent(id)}`, {
    method: "POST",
    headers: { "Authorization": "Bearer " + adminToken }
  });
  await refreshAll();
}

async function testAdminVault() {
  const res = await fetch("/api/admin", {
    headers: { "Authorization": "Bearer " + adminToken }
  });
  const data = await res.json();
  setStatus("vaultStatus", `HTTP ${res.status}: ${data.message || data.reason}`, res.ok ? "ok" : "bad");
  await fetchTelemetry();
}

async function copyAdminToken() {
  await navigator.clipboard.writeText(adminToken);
  setStatus("vaultStatus", "Admin token copied to clipboard.", "ok");
}

async function revokeToken(target) {
  const tok = target || $("revokeInput").value.trim();
  if (!tok) {
    setStatus("revokeStatus", "Paste a token first.", "bad");
    return;
  }
  const res = await fetch("/token/revoke", {
    method: "POST",
    headers: {
      "Authorization": "Bearer " + adminToken,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ token: tok })
  });
  const data = await res.json();
  if (res.ok) {
    if (tok === adminToken) {
      logout("Your admin token was revoked. Re-enter ADMIN_KEY to unlock.");
      return;
    }
    setStatus("revokeStatus", "Token revoked and blacklisted.", "ok");
    $("revokeInput").value = "";
    await fetchTelemetry();
  } else {
    setStatus("revokeStatus", `Error: ${data.error || data.reason}`, "bad");
  }
}

async function revokeOwnToken() {
  await revokeToken(adminToken);
}

document.addEventListener("DOMContentLoaded", () => {
  ["click", "keydown", "mousemove", "scroll"].forEach(evt =>
    window.addEventListener(evt, recordActivity, { passive: true })
  );

  $("contrastBtn")?.addEventListener("click", toggleContrast);
  $("logoutBtn")?.addEventListener("click", () => logout());
  $("adminKeyInput")?.addEventListener("keydown", e => { if (e.key === "Enter") adminLogin(); });
  $("unlockBtn")?.addEventListener("click", adminLogin);

  $("testVaultBtn")?.addEventListener("click", testAdminVault);
  $("copyAdminTokenBtn")?.addEventListener("click", copyAdminToken);
  $("revokeBtn")?.addEventListener("click", () => revokeToken());
  $("revokeOwnBtn")?.addEventListener("click", revokeOwnToken);

  $("refreshBansBtn")?.addEventListener("click", fetchBans);
  $("refreshAllBtn")?.addEventListener("click", refreshAll);
  $("exportCsvBtn")?.addEventListener("click", () => exportAudit("csv"));
  $("exportJsonBtn")?.addEventListener("click", () => exportAudit("json"));

  $("bansBody")?.addEventListener("click", e => {
    const btn = e.target.closest("[data-unban-ip]");
    if (btn) unbanIp(btn.dataset.unbanIp);
  });

  $("adminAppsBody")?.addEventListener("click", e => {
    const toggleBtn = e.target.closest("[data-toggle-id]");
    if (toggleBtn) { toggleApp(toggleBtn.dataset.toggleId); return; }
    const delBtn = e.target.closest("[data-delete-id]");
    if (delBtn) deleteApp(delBtn.dataset.deleteId);
  });
});