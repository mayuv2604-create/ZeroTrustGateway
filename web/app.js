const STAGE_LABELS = {
  playground: "1. API Playground",
  shield: "2. Shield My App",
  lab: "3. Security Lab"
};

const state = {
  token: "",
  role: "",
  username: "",
  expiresAt: 0,
  apps: [],
  selectedAppId: "",
  activeTab: "playground",
  responseMode: "body",
  snippetLang: "curl",
  lastResponse: null,
  history: [],
  labHistory: [],
  strikes: 0,
  authMode: "login",
  steps: {
    1: { status: "todo", detail: "Send a verified GET or POST request below." },
    2: { status: "todo", detail: "Sign in and register an upstream URL to get a /proxy/ route." },
    3: { status: "todo", detail: "Run any attack check and confirm the gateway blocks it." }
  }
};

let countdownTimer = null;

function $(id) { return document.getElementById(id); }

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showAlert(id, msg, kind = "") {
  const el = $(id);
  if (!el) return;
  el.textContent = msg;
  el.className = "alert show " + kind;
}

function hideAlert(id) {
  const el = $(id);
  if (el) el.className = "alert";
}

function toggleContrast() {
  document.body.classList.toggle("high-contrast");
  syncContrastLabel();
}

function syncContrastLabel() {
  const on = document.body.classList.contains("high-contrast");
  const badge = $("menuContrastBadge");
  if (!badge) return;
  badge.textContent = on ? "ON" : "OFF";
  badge.className = "badge " + (on ? "badge-ok" : "badge-muted");
}

function toggleStageMenu(e) {
  if (e) e.stopPropagation();
  const dd = $("stageDropdown");
  const backdrop = $("menuBackdrop");
  const open = dd.classList.toggle("hidden") === false;
  backdrop.classList.toggle("hidden", !open);
  $("stageMenuBtn").setAttribute("aria-expanded", String(open));
  syncGuideMenuLabel();
  syncContrastLabel();
}

function closeStageMenu() {
  const dd = $("stageDropdown");
  const backdrop = $("menuBackdrop");
  if (dd && !dd.classList.contains("hidden")) {
    dd.classList.add("hidden");
    backdrop?.classList.add("hidden");
    $("stageMenuBtn").setAttribute("aria-expanded", "false");
  }
}

function selectStageFromMenu(tabName) {
  switchTab(tabName);
  closeStageMenu();
}

function syncGuideMenuLabel() {
  const hidden = $("quickStartCard")?.classList.contains("hidden");
  const el = $("menuGuideToggleText");
  if (el) el.textContent = hidden ? "Show Quick Start Tracker" : "Hide Quick Start Tracker";
}

function dismissGuide() {
  $("quickStartCard")?.classList.add("hidden");
  try { localStorage.setItem("zt_hide_guide", "1"); } catch (_) {}
  syncGuideMenuLabel();
}

function toggleGuideFromMenu() {
  const card = $("quickStartCard");
  if (!card) return;
  const nowHidden = card.classList.toggle("hidden");
  try {
    if (nowHidden) localStorage.setItem("zt_hide_guide", "1");
    else localStorage.removeItem("zt_hide_guide");
  } catch (_) {}
  syncGuideMenuLabel();
  closeStageMenu();
}

function updateStepStatus(stepNum, status, detail) {
  state.steps[stepNum] = { status, detail };
  renderStepStatuses();
}

function resetStepStatuses() {
  state.steps = {
    1: { status: "todo", detail: "Send a verified GET or POST request below." },
    2: { status: "todo", detail: "Sign in and register an upstream URL to get a /proxy/ route." },
    3: { status: "todo", detail: "Run any attack check and confirm the gateway blocks it." }
  };
  renderStepStatuses();
}

function renderStepStatuses() {
  let passedCount = 0;
  const activeNum = state.activeTab === "playground" ? 1 : (state.activeTab === "shield" ? 2 : 3);

  [1, 2, 3].forEach(num => {
    const s = state.steps[num];
    if (s.status === "ok") passedCount++;

    const badgeClass = s.status === "ok" ? "badge-ok" : (s.status === "bad" ? "badge-bad" : "badge-muted");
    const badgeText = s.status === "ok" ? "✓ PASS" : (s.status === "bad" ? "✕ FAIL" : "○ TODO");

    const stepBadge = $("stepBadge-" + num);
    const menuBadge = $("menu-badge-" + num);
    const stepCard = $("stepCard-" + num);
    const stepDetail = $("stepDetail-" + num);
    const footerStatus = $("footerStatus-" + num);

    if (stepBadge) { stepBadge.className = "badge " + badgeClass; stepBadge.textContent = badgeText; }
    if (menuBadge) { menuBadge.className = "badge " + badgeClass; menuBadge.textContent = badgeText; }
    if (stepDetail) stepDetail.textContent = s.detail;
    if (footerStatus) footerStatus.textContent = `${badgeText} — ${s.detail}`;

    if (stepCard) {
      stepCard.className = "step-card";
      if (num === activeNum) stepCard.classList.add("current");
      if (s.status === "ok") stepCard.classList.add("step-ok");
      if (s.status === "bad") stepCard.classList.add("step-bad");
    }
  });

  const countEl = $("progressCountLabel");
  if (countEl) countEl.textContent = `${passedCount} / 3`;
}

async function checkHealth() {
  const pill = $("healthPill");
  try {
    const res = await fetch("/health");
    const data = await res.json();
    if (res.ok) {
      pill.className = "health-pill up";
      pill.innerHTML = `<span class="dot"></span> ${escapeHtml(data.status)}<span class="health-text-extra"> • ${escapeHtml(data.storage)}</span>`;
    }
  } catch (_) {
    pill.className = "health-pill";
    pill.innerHTML = `<span class="dot"></span> Offline`;
  }
}

function setAuthMode(mode) {
  state.authMode = mode;
  $("authModeLogin").classList.toggle("active", mode === "login");
  $("authModeSignup").classList.toggle("active", mode === "signup");
  $("authSubmitBtn").textContent = mode === "login"
    ? "Sign In & Open Workspace"
    : "Create Account & Open Workspace";
  hideAlert("authAlert");
}

function applySession(data) {
  state.token = data.token || "";
  state.role = data.role || "GUEST";
  state.username = data.username || (state.role === "GUEST" ? "guest" : "user");
  const ttl = Number(data.expiresInSeconds || 60);
  state.expiresAt = Date.now() + (ttl * 1000);

  document.body.classList.add("in-workspace");
  $("entryView").classList.add("hidden");
  $("workspaceView").classList.remove("hidden");
  $("stageMenuWrap").classList.remove("hidden");
  $("sessionBar").classList.remove("hidden");

  const roleClass = "badge " + (state.role === "USER" ? "badge-ok" : "badge-accent");
  $("sessionRoleBadge").textContent = state.role;
  $("sessionRoleBadge").className = roleClass;
  $("sessionUserLabel").textContent = state.username;
  $("sessionTokenChip").textContent = state.token ? state.token.slice(0, 26) + "..." : "No token";

  $("menuAccountUser").textContent = state.username;
  $("menuAccountRole").textContent = state.role;
  $("menuAccountRole").className = roleClass;

  if (state.role === "USER") {
    $("refreshSessionBtn").textContent = "Re-Sign In";
    $("menuSignInBtn").classList.add("hidden");
  } else {
    $("refreshSessionBtn").textContent = "New Guest Token";
    $("menuSignInBtn").classList.remove("hidden");
  }

  updateGuestShieldUI();
  startSessionCountdown();
  renderCodeSnippet();
  renderAppsDirectory();
  renderStepStatuses();
  syncGuideMenuLabel();
  syncContrastLabel();
}

function signOutToEntry() {
  state.token = "";
  state.role = "";
  state.username = "";
  state.expiresAt = 0;
  if (countdownTimer) clearInterval(countdownTimer);

  closeStageMenu();
  resetStepStatuses();
  document.body.classList.remove("in-workspace");
  $("workspaceView").classList.add("hidden");
  $("stageMenuWrap").classList.add("hidden");
  $("sessionBar").classList.add("hidden");
  $("entryView").classList.remove("hidden");
  setAuthMode("login");
}

function openAuthModal() {
  signOutToEntry();
  setAuthMode("login");
  showAlert("authAlert", "Sign in or create an account to register and manage your own shielded APIs.", "warn");
}

function startSessionCountdown() {
  if (countdownTimer) clearInterval(countdownTimer);
  const update = () => {
    const left = Math.max(0, Math.ceil((state.expiresAt - Date.now()) / 1000));
    $("sessionTimerLabel").textContent = left > 0 ? `TTL: ${left}s` : "TTL: EXPIRED";
    if (left === 0) {
      clearInterval(countdownTimer);
      if (state.role === "GUEST") continueAsGuest(true);
    }
  };
  update();
  countdownTimer = setInterval(update, 1000);
}

async function continueAsGuest(silent = false) {
  try {
    const res = await fetch("/token/issue");
    const data = await res.json();
    if (!res.ok) {
      showAlert("guestAlert", `Blocked (HTTP ${res.status}): ${data.reason || "Error"}`, "bad");
      return;
    }
    applySession(data);
    await loadApps();
    if (!silent) {
      showAlert("globalAlert", "Guest sandbox active (60s token). You can call protected routes and run Security Lab checks.", "ok");
    }
  } catch (e) {
    showAlert("guestAlert", "Network error: " + e.message, "bad");
  }
}

async function refreshOrMintSession() {
  if (state.role === "GUEST") await continueAsGuest(false);
  else openAuthModal();
}

async function submitAuthForm() {
  const username = $("authUsername").value.trim();
  const password = $("authPassword").value;
  const endpoint = state.authMode === "login" ? "/auth/login" : "/auth/signup";

  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (!res.ok) {
      showAlert("authAlert", `HTTP ${res.status}: ${data.reason || "Authentication failed"}`, "bad");
      return;
    }
    $("authPassword").value = "";
    applySession(data);
    await loadApps();
    showAlert("globalAlert", `Signed in as ${data.username} (${data.role} • ${data.expiresInSeconds}s token).`, "ok");
  } catch (e) {
    showAlert("authAlert", "Request failed: " + e.message, "bad");
  }
}

async function copyCurrentToken() {
  if (!state.token) {
    showAlert("globalAlert", "No active token to copy.", "bad");
    return;
  }
  await navigator.clipboard.writeText(state.token);
  showAlert("globalAlert", "Active token copied to clipboard.", "ok");
}

function switchTab(tabName) {
  state.activeTab = tabName;
  $("activeStageLabel").textContent = STAGE_LABELS[tabName] || STAGE_LABELS.playground;
  ["playground", "shield", "lab"].forEach(t => {
    $("menu-" + t)?.classList.toggle("active", t === tabName);
    $("tab-" + t)?.classList.toggle("hidden", t !== tabName);
  });
  if (tabName === "shield") {
    updateGuestShieldUI();
    updateRoutePreview();
    renderAppsDirectory();
  }
  renderStepStatuses();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function updateGuestShieldUI() {
  const isUser = state.role === "USER";
  $("guestShieldNotice").classList.toggle("hidden", isUser);
  $("registerAppBtn").disabled = !isUser;
}

async function loadApps() {
  try {
    const headers = state.token ? { "Authorization": "Bearer " + state.token } : {};
    const res = await fetch("/apps", { headers });
    const data = await res.json();
    const allApps = data.apps || [];

    state.apps = allApps.filter(app =>
      app.type === "COMPANY" ||
      (state.role === "USER" && app.owner && app.owner.toLowerCase() === state.username.toLowerCase())
    );

    if (!state.selectedAppId || !state.apps.some(a => a.id === state.selectedAppId)) {
      state.selectedAppId = state.apps[0]?.id || "";
    }
    renderPlaygroundPicker();
    renderAppsDirectory();
    renderCodeSnippet();
  } catch (_) {
    $("playgroundAppPicker").textContent = "Failed to load endpoints.";
  }
}

function getSelectedApp() {
  return state.apps.find(a => a.id === state.selectedAppId) || null;
}

function selectApp(id) {
  state.selectedAppId = id;
  renderPlaygroundPicker();
  renderAppsDirectory();
  renderCodeSnippet();
}

function renderPlaygroundPicker() {
  const box = $("playgroundAppPicker");
  if (!state.apps.length) {
    box.textContent = "No active endpoints.";
    return;
  }
  box.innerHTML = state.apps.map(app => {
    const active = app.id === state.selectedAppId;
    const badgeClass = app.type === "COMPANY" ? "badge-accent" : "badge-warn";
    return `
      <button type="button" class="picker-item ${active ? "active" : ""}" data-app-id="${escapeHtml(app.id)}">
        <span style="min-width: 0;">
          <strong style="font-size: 0.85rem; display: block;">${escapeHtml(app.name)}</strong>
          <span class="mono" style="font-size: 0.73rem; color: var(--muted); word-break: break-all;">${escapeHtml(app.proxyPath)}</span>
        </span>
        <span class="badge ${badgeClass}">${escapeHtml(app.type)}</span>
      </button>
    `;
  }).join("");
}

function toggleBodyEditor() {
  const method = $("pgMethod").value;
  $("pgBodyWrap").classList.toggle("hidden", method !== "POST");
}

function setResponseMode(mode) {
  state.responseMode = mode;
  $("respModeBody").classList.toggle("active", mode === "body");
  $("respModeHeaders").classList.toggle("active", mode === "headers");
  renderLastResponse();
}

function renderLastResponse() {
  if (!state.lastResponse) return;
  const r = state.lastResponse;
  $("pgResponsePre").textContent = state.responseMode === "headers"
    ? JSON.stringify(r.headers, null, 2)
    : r.formattedBody;
}

function updatePipelineGates(status, reason, isProxy) {
  const banned = status === 403 && reason === "IP_BANNED";
  const rateLimited = status === 429;
  const authFailed = (status === 401 || (status === 403 && reason === "TOKEN_BINDING_MISMATCH"));
  const ssrfOrSizeBlocked = status === 413 || (typeof reason === "string" && reason.startsWith("SSRF_"));

  const gate = (label, stateKind, text) =>
    `<div class="gate-row"><span>${label}</span><span class="badge ${stateKind}">${text}</span></div>`;

  $("pipelineGates").innerHTML = [
    gate("1. IP Ban Guard", banned ? "badge-bad" : "badge-ok", banned ? "✕ BANNED (403)" : "✓ PASS"),
    gate("2. Rate Limiter", rateLimited ? "badge-bad" : "badge-ok", rateLimited ? "✕ THROTTLED (429)" : "✓ PASS"),
    gate("3. HMAC & Binding Guard", authFailed ? "badge-bad" : "badge-ok", authFailed ? `✕ FAIL (${escapeHtml(reason)})` : "✓ PASS"),
    gate("4. SSRF & Payload Guard", ssrfOrSizeBlocked ? "badge-bad" : "badge-ok",
      !isProxy ? "N/A" : (ssrfOrSizeBlocked ? `✕ BLOCKED (${escapeHtml(reason)})` : "✓ PASS"))
  ].join("");
}

async function executeRequest(method, url, extraHeaders = {}, bodyText = null, isProxy = false) {
  toggleBodyEditor();
  const headers = { ...extraHeaders };
  if (state.token && !("Authorization" in headers)) {
    headers["Authorization"] = "Bearer " + state.token;
  }
  if (method === "POST" && bodyText !== null && !("Content-Type" in headers)) {
    headers["Content-Type"] = "application/json";
  }

  const t0 = performance.now();
  const res = await fetch(url, {
    method,
    headers,
    body: method === "POST" ? bodyText : undefined
  });
  const elapsed = Math.round(performance.now() - t0);
  const gwLatency = res.headers.get("X-Gateway-Latency-Ms");
  const rawText = await res.text();

  let formattedBody = rawText;
  let parsedReason = "";
  try {
    const parsed = JSON.parse(rawText);
    formattedBody = JSON.stringify(parsed, null, 2);
    parsedReason = parsed.reason || "";
  } catch (_) {}

  const respHeaders = {};
  for (const [k, v] of res.headers.entries()) {
    if (["content-type", "x-proxied-by", "x-gateway-latency-ms", "x-content-type-options", "x-frame-options", "referrer-policy", "strict-transport-security", "content-security-policy", "permissions-policy"].includes(k)) {
      respHeaders[k] = v;
    }
  }

  state.lastResponse = {
    status: res.status,
    url,
    latency: gwLatency ? `${gwLatency} ms` : `${elapsed} ms`,
    formattedBody,
    headers: respHeaders
  };

  $("pgMetaLine").textContent = `${method} ${url} • HTTP ${res.status} • ${state.lastResponse.latency}`;
  renderLastResponse();
  updatePipelineGates(res.status, parsedReason, isProxy);

  const timeStr = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  state.history.unshift({
    time: timeStr,
    endpoint: `${method} ${url}`,
    status: res.status,
    latency: state.lastResponse.latency,
    metaLine: $("pgMetaLine").textContent,
    formattedBody,
    headers: respHeaders
  });
  if (state.history.length > 8) state.history.pop();
  renderHistory();

  return { status: res.status, parsedReason, rawText };
}

async function sendPlaygroundRequest() {
  const app = getSelectedApp();
  if (!app) {
    showAlert("pgAlert", "Select an endpoint first.", "bad");
    updateStepStatus(1, "bad", "No endpoint selected.");
    return;
  }
  const method = $("pgMethod").value;
  const sub = $("pgSubPath").value.trim();
  const url = `${app.proxyPath}${sub}`;
  const body = method === "POST" ? $("pgJsonBody").value : null;

  try {
    const out = await executeRequest(method, url, {}, body, true);
    if (out.status >= 200 && out.status < 300) {
      showAlert("pgAlert", `HTTP ${out.status} ALLOWED via ${url}`, "ok");
      updateStepStatus(1, "ok", `Verified ${method} ${url} (HTTP ${out.status}).`);
    } else {
      showAlert("pgAlert", `HTTP ${out.status} (${out.parsedReason || "BLOCKED"})`, "bad");
      updateStepStatus(1, "bad", `Request blocked: HTTP ${out.status} (${out.parsedReason || "Check token/path"}).`);
    }
  } catch (e) {
    showAlert("pgAlert", "Request failed: " + e.message, "bad");
    updateStepStatus(1, "bad", "Network error while calling gateway.");
  }
}

async function callDirectProtectedData() {
  try {
    const out = await executeRequest("GET", "/api/data", {}, null, false);
    const ok = out.status === 200;
    showAlert("pgAlert", `HTTP ${out.status} on /api/data (${out.parsedReason || "ALLOWED"})`, ok ? "ok" : "bad");
    if (ok) updateStepStatus(1, "ok", "Verified GET /api/data (HTTP 200).");
    else updateStepStatus(1, "bad", `/api/data blocked: HTTP ${out.status} (${out.parsedReason || "Check token"}).`);
  } catch (e) {
    showAlert("pgAlert", "Request failed: " + e.message, "bad");
    updateStepStatus(1, "bad", "Network error while calling /api/data.");
  }
}

function renderHistory() {
  const tbody = $("pgHistoryBody");
  if (!state.history.length) {
    tbody.innerHTML = `<tr><td colspan="4" style="color: var(--muted);">No requests recorded yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = state.history.map((item, idx) => {
    const ok = item.status >= 200 && item.status < 300;
    return `
      <tr>
        <td class="mono">${escapeHtml(item.time)}</td>
        <td class="mono"><button type="button" class="history-btn" data-history-idx="${idx}">${escapeHtml(item.endpoint)}</button></td>
        <td><span class="badge ${ok ? "badge-ok" : "badge-bad"}">${ok ? "✓ " : "✕ "}${item.status}</span></td>
        <td class="mono">${escapeHtml(item.latency)}</td>
      </tr>
    `;
  }).join("");
}

function loadHistoryItem(idx) {
  const item = state.history[idx];
  if (!item) return;
  state.lastResponse = item;
  $("pgMetaLine").textContent = item.metaLine;
  renderLastResponse();
  switchTab("playground");
}

function clearHistory() {
  state.history = [];
  renderHistory();
}

function setSnippetLang(lang) {
  state.snippetLang = lang;
  ["curl", "js", "py"].forEach(l => $("snip-" + l).classList.toggle("active", l === lang));
  renderCodeSnippet();
}

function renderCodeSnippet() {
  toggleBodyEditor();
  const app = getSelectedApp();
  const origin = window.location.origin;
  const proxyPath = app ? app.proxyPath : "/proxy/company-posts";
  const sub = $("pgSubPath") ? $("pgSubPath").value.trim() : "/1";
  const method = $("pgMethod") ? $("pgMethod").value : "GET";
  const fullUrl = `${origin}${proxyPath}${sub}`;
  const tok = state.token || "YOUR_BEARER_TOKEN";

  if (state.snippetLang === "curl") {
    const dataFlag = method === "POST" ? ` \\\n  -H "Content-Type: application/json" \\\n  -d '{"title":"test"}'` : "";
    $("codeSnippetPre").textContent = `curl -s -X ${method} "${fullUrl}" \\\n  -H "Authorization: Bearer ${tok}"${dataFlag}`;
  } else if (state.snippetLang === "js") {
    $("codeSnippetPre").textContent = `const res = await fetch("${fullUrl}", {\n  method: "${method}",\n  headers: { "Authorization": \`Bearer ${tok}\` }\n});\nconst data = await res.json();\nconsole.log(res.status, data);`;
  } else {
    $("codeSnippetPre").textContent = `import requests\n\nres = requests.${method.toLowerCase()}(\n    "${fullUrl}",\n    headers={"Authorization": f"Bearer {tok}"}\n)\nprint(res.status_code, res.json())`;
  }
}

async function copySnippet() {
  await navigator.clipboard.writeText($("codeSnippetPre").textContent);
  showAlert("globalAlert", "Integration snippet copied.", "ok");
}

function fillSampleApp(name, url) {
  $("regAppName").value = name;
  $("regTargetUrl").value = url;
  updateRoutePreview();
}

function updateRoutePreview() {
  const rawName = ($("regAppName").value || "my-api").trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "my-api";
  const slug = rawName.slice(0, 16);
  const target = ($("regTargetUrl").value || "https://example.com/api").trim();
  $("routePreviewPre").textContent = `Proxy Route: ${window.location.origin}/proxy/${slug}-<id>\nUpstream:    ${target}`;
}

async function registerCustomApp() {
  if (state.role !== "USER") {
    showAlert("regAlert", "Sign in with a developer account first to register custom apps.", "warn");
    updateStepStatus(2, "bad", "Guest mode cannot register apps — sign in first.");
    return;
  }
  const name = $("regAppName").value.trim();
  const targetUrl = $("regTargetUrl").value.trim();

  try {
    const res = await fetch("/apps/register", {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + state.token,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ name, targetUrl })
    });
    const data = await res.json();
    if (!res.ok) {
      showAlert("regAlert", `Blocked (HTTP ${res.status}): ${data.reason || "Invalid input"}`, "bad");
      updateStepStatus(2, "bad", `Registration blocked: ${data.reason || "Invalid URL"}.`);
      return;
    }
    showAlert("regAlert", `Registered ${data.app.proxyPath}`, "ok");
    updateStepStatus(2, "ok", `Shielded ${data.app.name} at ${data.app.proxyPath}.`);
    $("regAppName").value = "";
    $("regTargetUrl").value = "";
    updateRoutePreview();
    await loadApps();
    selectApp(data.app.id);
  } catch (e) {
    showAlert("regAlert", "Error: " + e.message, "bad");
    updateStepStatus(2, "bad", "Network error while registering app.");
  }
}

async function deleteOwnedApp(id) {
  try {
    const res = await fetch("/apps/delete", {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + state.token,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ id })
    });
    const data = await res.json();
    if (!res.ok) {
      showAlert("globalAlert", `Delete blocked (HTTP ${res.status}): ${data.reason || "Not allowed"}`, "bad");
      return;
    }
    showAlert("globalAlert", `Deleted app ${id}.`, "ok");
    await loadApps();
  } catch (e) {
    showAlert("globalAlert", "Delete failed: " + e.message, "bad");
  }
}

function renderAppsDirectory() {
  const tbody = $("appsTableBody");
  if (!state.apps.length) {
    tbody.innerHTML = `<tr><td colspan="4" style="color: var(--muted);">No apps available.</td></tr>`;
    return;
  }

  tbody.innerHTML = state.apps.map(app => {
    const isOwner = state.role === "USER" && app.type === "USER" && app.owner
      && app.owner.toLowerCase() === state.username.toLowerCase();
    const ownerLabel = app.type === "COMPANY"
      ? "COMPANY"
      : (app.owner ? `USER • ${app.owner}` : "USER");

    return `
      <tr>
        <td>
          <strong>${escapeHtml(app.name)}</strong>
          <div class="mono" style="font-size: 0.72rem; color: var(--muted); word-break: break-all;">${escapeHtml(app.targetUrl)}</div>
        </td>
        <td><span class="badge ${app.type === "COMPANY" ? "badge-accent" : "badge-warn"}">${escapeHtml(ownerLabel)}</span></td>
        <td class="mono">${escapeHtml(app.proxyPath)}</td>
        <td>
          <div class="btn-row">
            <button type="button" class="btn btn-secondary btn-sm" data-test-app="${escapeHtml(app.id)}">Test</button>
            ${isOwner ? `<button type="button" class="btn btn-danger btn-sm" data-delete-app="${escapeHtml(app.id)}">Delete</button>` : ""}
          </div>
        </td>
      </tr>
    `;
  }).join("");
}

function updateStrikeMeter(inc = 0) {
  state.strikes = Math.min(5, state.strikes + inc);
  $("strikeCounterLabel").textContent = `${state.strikes} / 5 Strikes`;
  const segs = $("strikeSegments").children;
  for (let i = 0; i < segs.length; i++) {
    segs[i].className = "strike-seg";
    if (i < state.strikes) segs[i].classList.add(state.strikes >= 5 ? "banned" : "filled");
  }
}

async function runLabTest(kind) {
  let label = kind;
  let res;
  let bodyText = "";
  let status = 0;
  let strikeDelta = 0;

  try {
    if (kind === "missing-token") {
      label = "Missing Token (/api/data)";
      res = await fetch("/api/data");
      status = res.status;
      bodyText = await res.text();
    } else if (kind === "tampered-sig") {
      label = "Tampered HMAC Signature";
      const base = state.token || "eyJ0ZXN0Ig.aW52YWxpZA";
      const forged = base.slice(0, -1) + (base.slice(-1) === "X" ? "Y" : "X");
      res = await fetch("/api/data", { headers: { "Authorization": "Bearer " + forged } });
      status = res.status;
      bodyText = await res.text();
      strikeDelta = 1;
    } else if (kind === "rbac-admin") {
      label = "RBAC Escalation (/api/admin)";
      res = await fetch("/api/admin", { headers: state.token ? { "Authorization": "Bearer " + state.token } : {} });
      status = res.status;
      bodyText = await res.text();
    } else if (kind === "query-token") {
      label = "Query-String Token (?token=)";
      res = await fetch("/api/data?token=" + encodeURIComponent(state.token || "abc"));
      status = res.status;
      bodyText = await res.text();
    } else if (kind === "ssrf-loopback") {
      label = "SSRF Loopback Block (127.0.0.1)";
      res = await fetch("/apps/register", {
        method: "POST",
        headers: { "Authorization": "Bearer " + state.token, "Content-Type": "application/json" },
        body: JSON.stringify({ name: "LoopbackProbe", targetUrl: "http://127.0.0.1:8080/health" })
      });
      status = res.status;
      bodyText = await res.text();
      strikeDelta = 1;
    } else if (kind === "guest-register") {
      label = "Guest Register Guard";
      res = await fetch("/apps/register", {
        method: "POST",
        headers: { "Authorization": "Bearer " + state.token, "Content-Type": "application/json" },
        body: JSON.stringify({ name: "GuestApp", targetUrl: "https://jsonplaceholder.typicode.com/posts" })
      });
      status = res.status;
      bodyText = await res.text();
    }

    let formatted = bodyText;
    try { formatted = JSON.stringify(JSON.parse(bodyText), null, 2); } catch (_) {}

    const secHeaders = {
      "x-content-type-options": res.headers.get("x-content-type-options"),
      "x-frame-options": res.headers.get("x-frame-options"),
      "referrer-policy": res.headers.get("referrer-policy"),
      "strict-transport-security": res.headers.get("strict-transport-security"),
      "content-security-policy": res.headers.get("content-security-policy")
    };

    const blocked = status === 401 || status === 403 || status === 413;
    $("labVerdictBadge").textContent = blocked ? `✓ DEFENDED (${status})` : `✕ CHECK (${status})`;
    $("labVerdictBadge").className = "badge " + (blocked ? "badge-ok" : "badge-bad");
    $("labVerdictMeta").textContent = `${label} • HTTP ${status}`;
    $("labVerdictPre").textContent = `Response Body:\n${formatted}\n\nSecurity Headers:\n${JSON.stringify(secHeaders, null, 2)}`;

    if (blocked) updateStepStatus(3, "ok", `Defended "${label}" with HTTP ${status}.`);
    else updateStepStatus(3, "bad", `"${label}" returned HTTP ${status} instead of blocking.`);

    if (strikeDelta > 0) updateStrikeMeter(strikeDelta);

    state.labHistory.unshift({ label, status, blocked });
    if (state.labHistory.length > 8) state.labHistory.pop();
    $("labHistoryBody").innerHTML = state.labHistory.map(h =>
      `<tr><td>${escapeHtml(h.label)}</td><td class="mono">${h.status}</td><td><span class="badge ${h.blocked ? "badge-ok" : "badge-bad"}">${h.blocked ? "✓ DEFENDED" : "✕ CHECK"}</span></td></tr>`
    ).join("");
  } catch (e) {
    $("labVerdictPre").textContent = "Simulation error: " + e.message;
    updateStepStatus(3, "bad", "Simulation error: " + e.message);
  }
}

/* Wire all event listeners (Strict CSP compliant — zero inline handlers) */
document.addEventListener("DOMContentLoaded", () => {
  try {
    if (localStorage.getItem("zt_hide_guide") === "1") {
      $("quickStartCard")?.classList.add("hidden");
    }
  } catch (_) {}

  $("menuBackdrop")?.addEventListener("click", closeStageMenu);
  $("stageMenuBtn")?.addEventListener("click", toggleStageMenu);
  $("menuGuideToggleBtn")?.addEventListener("click", toggleGuideFromMenu);
  $("menuContrastBtn")?.addEventListener("click", toggleContrast);
  $("menuSignInBtn")?.addEventListener("click", openAuthModal);
  $("menuLogoutBtn")?.addEventListener("click", signOutToEntry);
  $("desktopContrastBtn")?.addEventListener("click", toggleContrast);

  document.querySelectorAll("[data-stage]").forEach(btn => {
    btn.addEventListener("click", () => selectStageFromMenu(btn.dataset.stage));
  });
  document.querySelectorAll("[data-goto]").forEach(btn => {
    btn.addEventListener("click", () => switchTab(btn.dataset.goto));
  });

  $("copyTokenBtn")?.addEventListener("click", copyCurrentToken);
  $("refreshSessionBtn")?.addEventListener("click", refreshOrMintSession);

  $("authModeLogin")?.addEventListener("click", () => setAuthMode("login"));
  $("authModeSignup")?.addEventListener("click", () => setAuthMode("signup"));
  $("authSubmitBtn")?.addEventListener("click", submitAuthForm);
  $("authPassword")?.addEventListener("keydown", e => { if (e.key === "Enter") submitAuthForm(); });
  $("continueGuestBtn")?.addEventListener("click", () => continueAsGuest(false));
  $("dismissGuideBtn")?.addEventListener("click", dismissGuide);

  $("refreshAppsBtn")?.addEventListener("click", loadApps);
  $("pgMethod")?.addEventListener("change", renderCodeSnippet);
  $("pgSubPath")?.addEventListener("input", renderCodeSnippet);
  $("sendPgReqBtn")?.addEventListener("click", sendPlaygroundRequest);
  $("callDataBtn")?.addEventListener("click", callDirectProtectedData);
  $("respModeBody")?.addEventListener("click", () => setResponseMode("body"));
  $("respModeHeaders")?.addEventListener("click", () => setResponseMode("headers"));

  document.querySelectorAll("[data-lang]").forEach(btn => {
    btn.addEventListener("click", () => setSnippetLang(btn.dataset.lang));
  });
  $("copySnippetBtn")?.addEventListener("click", copySnippet);
  $("clearHistoryBtn")?.addEventListener("click", clearHistory);

  $("guestSignInBtn")?.addEventListener("click", openAuthModal);
  $("regAppName")?.addEventListener("input", updateRoutePreview);
  $("regTargetUrl")?.addEventListener("input", updateRoutePreview);
  document.querySelectorAll("[data-sample-url]").forEach(btn => {
    btn.addEventListener("click", () => fillSampleApp(btn.dataset.sampleName, btn.dataset.sampleUrl));
  });
  $("registerAppBtn")?.addEventListener("click", registerCustomApp);
  $("refreshDirBtn")?.addEventListener("click", loadApps);

  document.querySelectorAll("[data-lab]").forEach(btn => {
    btn.addEventListener("click", () => runLabTest(btn.dataset.lab));
  });

  // Event delegation for dynamically rendered lists/tables
  $("playgroundAppPicker")?.addEventListener("click", e => {
    const btn = e.target.closest("[data-app-id]");
    if (btn) selectApp(btn.dataset.appId);
  });
  $("pgHistoryBody")?.addEventListener("click", e => {
    const btn = e.target.closest("[data-history-idx]");
    if (btn) loadHistoryItem(Number(btn.dataset.historyIdx));
  });
  $("appsTableBody")?.addEventListener("click", e => {
    const testBtn = e.target.closest("[data-test-app]");
    if (testBtn) { selectApp(testBtn.dataset.testApp); switchTab("playground"); return; }
    const delBtn = e.target.closest("[data-delete-app]");
    if (delBtn) deleteOwnedApp(delBtn.dataset.deleteApp);
  });

  document.addEventListener("click", e => {
    const wrap = $("stageMenuWrap");
    if (wrap && !wrap.contains(e.target)) closeStageMenu();
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") closeStageMenu();
  });

  checkHealth();
  updateRoutePreview();
  renderCodeSnippet();
  renderStepStatuses();
  syncContrastLabel();
});