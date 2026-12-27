/* SweepRoute Cloud Admin UI — strictly in-memory Bearer token, zero web storage, zero XSS sinks. */
(function () {
  "use strict";

  let adminToken = "";

  // Theme: follows the operating system until toggled; the choice lives
  // only in this tab's DOM, never in web storage (C23.E2 zero storage).
  const themeBtn = document.getElementById("theme-toggle-btn");
  function effectiveTheme() {
    const chosen = document.documentElement.getAttribute("data-theme");
    if (chosen === "light" || chosen === "dark") return chosen;
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  function syncThemeButton() {
    const dark = effectiveTheme() === "dark";
    themeBtn.textContent = dark ? "Light theme" : "Dark theme";
    themeBtn.setAttribute("aria-pressed", String(dark));
    themeBtn.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
  }
  themeBtn.addEventListener("click", () => {
    document.documentElement.setAttribute("data-theme", effectiveTheme() === "dark" ? "light" : "dark");
    syncThemeButton();
  });
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", syncThemeButton);
  syncThemeButton();

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v);
        else node.setAttribute(k, String(v));
      }
    }
    if (children) {
      for (const c of children) {
        if (c === undefined || c === null) continue;
        node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      }
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  async function api(path, opts) {
    const options = opts || {};
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    if (adminToken) headers.Authorization = `Bearer ${adminToken}`;
    const resp = await fetch(path, { ...options, headers });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    return data;
  }

  function setUnlocked(unlocked) {
    document.getElementById("auth-gate").classList.toggle("hidden", unlocked);
    document.getElementById("admin-panel").classList.toggle("hidden", !unlocked);
    document.getElementById("signout-btn").classList.toggle("hidden", !unlocked);
  }

  function renderOperators(list) {
    const box = document.getElementById("operators-list");
    clear(box);
    document.getElementById("st-operators").textContent = String(list.length);
    const revSelect = document.getElementById("rev-operator");
    const keep = revSelect.value;
    clear(revSelect);
    for (const op of list) {
      revSelect.appendChild(el("option", {
        value: op.id || op.operatorCollector,
        text: `${op.name} (${op.operatorCollector})`,
      }));
    }
    if (keep) revSelect.value = keep;
    if (!list.length) { box.textContent = "No operators yet."; return; }
    for (const op of list) {
      box.appendChild(el("div", { class: "list-row" }, [
        el("div", {}, [
          el("strong", { text: op.name }),
          el("div", { class: "muted small mono wrap", text: `${op.operatorCollector} · epoch ${op.policyEpoch}` }),
        ]),
        el("span", { class: "badge", text: op.status }),
      ]));
    }
  }

  function renderDeployments(list) {
    const box = document.getElementById("deployments-list");
    clear(box);
    if (!list.length) { box.textContent = "No deployments recorded."; return; }
    for (const d of list) {
      box.appendChild(el("div", { class: "list-row" }, [
        el("div", {}, [
          el("strong", { text: `Chain ${d.chainId}` }),
          el("div", { class: "muted small mono wrap", text: d.factoryAddress }),
          el("div", { class: "muted small mono wrap", text: `init: ${String(d.initCodeHash || "").slice(0, 18)}...` }),
        ]),
        el("span", { class: "badge", text: "Pinned" }),
      ]));
    }
  }

  function renderAuditLogs(list) {
    const box = document.getElementById("audit-list");
    clear(box);
    if (!list.length) { box.textContent = "No audit entries yet."; return; }
    for (const a of list) {
      const detail = `Chain ${a.chainId} · flat ${a.newFlatUsdMicros} · plat ${a.newPlatformBps} bps · op ${a.newOperatorBps} bps · actor ${a.actor}` + (a.reason ? ` · ${a.reason}` : "");
      box.appendChild(el("div", { class: "list-row" }, [
        el("div", {}, [
          el("strong", { class: "mono small", text: a.operatorCollector }),
          el("div", { class: "muted small wrap", text: detail }),
        ]),
        el("span", { class: "muted small", text: `#${a.id}` }),
      ]));
    }
  }

  async function refreshHealth() {
    const pill = document.getElementById("health-pill");
    try {
      const h = await api("/health");
      pill.textContent = `API ${h.status}`;
      pill.className = "pill pill-ok";
      document.getElementById("st-mode").textContent = "none";
      document.getElementById("st-keys").textContent = "0";
    } catch {
      pill.textContent = "API unavailable";
      pill.className = "pill pill-warn";
    }
  }

  async function loadAll() {
    const [ops, deps, logs] = await Promise.all([
      api("/admin/operators"),
      api("/admin/deployments"),
      api("/admin/audit-log?limit=50"),
    ]);
    renderOperators(ops.operators || []);
    renderDeployments(deps.deployments || []);
    renderAuditLogs(logs.auditLogs || []);
  }

  document.getElementById("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const err = document.getElementById("auth-err");
    err.textContent = "";
    adminToken = document.getElementById("admin-token-input").value.trim();
    try {
      await loadAll();
      setUnlocked(true);
      loadRevPolicy();
      document.getElementById("admin-token-input").value = "";
    } catch (ex) {
      adminToken = "";
      err.textContent = `Unlock failed: ${ex.message}`;
    }
  });

  document.getElementById("signout-btn").addEventListener("click", () => {
    adminToken = "";
    setUnlocked(false);
  });

  document.getElementById("refresh-btn").addEventListener("click", () => {
    loadAll().catch(() => {});
  });

  document.getElementById("operator-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("op-msg");
    const fd = Object.fromEntries(new FormData(e.target).entries());
    try {
      const rec = await api("/admin/operators", { method: "POST", body: JSON.stringify(fd) });
      msg.textContent = `Added operator ${rec.name} (${rec.operatorCollector}).`;
      e.target.reset();
      await loadAll();
    } catch (ex) {
      msg.textContent = ex.message;
    }
  });

  document.getElementById("policy-load-btn").addEventListener("click", async () => {
    const form = document.getElementById("policy-form");
    const msg = document.getElementById("policy-msg");
    const fd = Object.fromEntries(new FormData(form).entries());
    try {
      const q = new URLSearchParams({
        chainId: fd.chainId,
        operatorCollector: fd.operatorCollector,
        recipient: fd.recipient || "",
      });
      const res = await api(`/admin/policies?${q.toString()}`);
      const p = res.policy;
      form.elements.flatFeeUsdMicros.value = p.flatFeeUsdMicros;
      form.elements.platformFeeBps.value = p.platformFeeBps;
      form.elements.operatorFeeBps.value = p.operatorFeeBps;
      form.elements.epoch.value = Number(p.epoch || 0) + 1;
      msg.textContent = `Loaded epoch ${p.epoch}; next update set to epoch ${Number(p.epoch || 0) + 1}.`;
    } catch (ex) {
      msg.textContent = ex.message;
    }
  });

  document.getElementById("policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("policy-msg");
    const fd = Object.fromEntries(new FormData(e.target).entries());
    try {
      const body = {
        policy: {
          chainId: Number(fd.chainId),
          operatorCollector: fd.operatorCollector,
          recipient: fd.recipient || "0x0000000000000000000000000000000000000000",
          flatFeeUsdMicros: Number(fd.flatFeeUsdMicros),
          platformFeeBps: Number(fd.platformFeeBps),
          operatorFeeBps: Number(fd.operatorFeeBps),
          epoch: Number(fd.epoch),
        },
        reason: fd.reason || null,
      };
      const res = await api("/admin/policies", { method: "PUT", body: JSON.stringify(body) });
      msg.textContent = `Saved policy at epoch ${res.policy.epoch}.`;
      await loadAll();
    } catch (ex) {
      msg.textContent = ex.message;
    }
  });

  // --- Operator revocation policy (SR-GAP-09 follow-up) ---
  // Contract (Lane B signed-config design; backend may not be deployed yet):
  //   GET  /admin/revocation-policy?operatorId=...
  //   POST /admin/revocation-policy {operatorId, mode, graceDays, reasonCode, effectiveAt}
  //   POST /admin/revocation-policy/approve {operatorId, signedConfigVersion}
  //        with X-Second-Approver-Token header for immediate mode
  //   POST /admin/revocation-policy/reactivate {operatorId, reasonCode}
  // Responses carry {policy:{state,mode,graceDays,reasonCode,effectiveAt,
  // signedConfigVersion}, auditTrail:[...]}. The server signs the config and
  // assigns the version; this UI only requests. Revocation pauses new
  // invoices only: no control here can trap funds, rewrite old terms,
  // enable a compiled-out module, or read a secret.
  let revPolicy = null;

  function revMsg(text) { document.getElementById("rev-msg").textContent = text; }

  function renderRevAudit(list) {
    const box = document.getElementById("rev-audit-list");
    clear(box);
    if (!list || !list.length) { box.textContent = "No revocation entries yet."; return; }
    for (const a of list) {
      box.appendChild(el("div", { class: "list-row" }, [
        el("div", {}, [
          el("strong", { text: `${a.action} · ${a.mode || ""}`.trim() }),
          el("div", {
            class: "muted small wrap",
            text: `reason ${a.reasonCode || "-"} · effective ${a.effectiveAt || "-"} · signed config v${a.signedConfigVersion ?? "-"} · actor ${a.actor || "-"}`,
          }),
        ]),
        el("span", { class: "muted small", text: a.at || "" }),
      ]));
    }
  }

  function revPreview() {
    const mode = document.getElementById("rev-mode").value;
    const days = Number(document.getElementById("rev-grace-days").value || 0);
    const eff = document.getElementById("rev-effective").value;
    document.getElementById("rev-grace-days").disabled = mode === "immediate";
    document.getElementById("rev-preview").textContent = mode === "immediate"
      ? "Immediate mode pauses new invoices at the effective time, only after a second approver confirms. Existing invoices still settle."
      : `Grace mode keeps new invoices running for ${days} day(s), then pauses new invoices only${eff ? ` from ${eff}` : ""}. Existing invoices still settle.`;
  }

  function applyRevPolicy(data) {
    revPolicy = (data && data.policy) || null;
    document.getElementById("rev-api-note").classList.add("hidden");
    if (revPolicy) {
      document.getElementById("rev-state").value = revPolicy.state || "unknown";
      if (revPolicy.mode) document.getElementById("rev-mode").value = revPolicy.mode;
      if (revPolicy.graceDays != null) document.getElementById("rev-grace-days").value = revPolicy.graceDays;
      if (revPolicy.reasonCode) document.getElementById("rev-reason").value = revPolicy.reasonCode;
      document.getElementById("rev-version").value =
        revPolicy.signedConfigVersion != null ? `v${revPolicy.signedConfigVersion}` : "—";
      const pending = revPolicy.state === "pending_second_approval";
      document.getElementById("rev-approve-form").classList.toggle("hidden", !pending);
    }
    renderRevAudit(data && data.auditTrail);
    revPreview();
  }

  async function loadRevPolicy() {
    const operatorId = document.getElementById("rev-operator").value;
    if (!operatorId) { revMsg("No operator to load yet."); return; }
    try {
      applyRevPolicy(await api(`/admin/revocation-policy?operatorId=${encodeURIComponent(operatorId)}`));
      revMsg("Revocation policy loaded.");
    } catch (ex) {
      // Backend not deployed yet: say so plainly, keep the rest of the
      // console working, and never claim the panel is proven live.
      document.getElementById("rev-api-note").classList.remove("hidden");
      revMsg(`Revocation policy unavailable: ${ex.message}`);
    }
  }

  document.getElementById("rev-mode").addEventListener("change", revPreview);
  document.getElementById("rev-grace-days").addEventListener("input", revPreview);
  document.getElementById("rev-effective").addEventListener("input", revPreview);
  document.getElementById("rev-operator").addEventListener("change", loadRevPolicy);
  document.getElementById("rev-load-btn").addEventListener("click", loadRevPolicy);

  document.getElementById("revocation-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const mode = document.getElementById("rev-mode").value;
    const eff = document.getElementById("rev-effective").value;
    const body = {
      operatorId: document.getElementById("rev-operator").value,
      mode,
      graceDays: mode === "grace" ? Number(document.getElementById("rev-grace-days").value) : 0,
      reasonCode: document.getElementById("rev-reason").value,
      effectiveAt: eff ? new Date(eff).toISOString() : null,
    };
    if (mode === "grace" && !(body.graceDays >= 1 && body.graceDays <= 90)) {
      revMsg("Grace days must be between 1 and 90.");
      return;
    }
    try {
      const data = await api("/admin/revocation-policy", { method: "POST", body: JSON.stringify(body) });
      applyRevPolicy(data);
      revMsg(revPolicy && revPolicy.state === "pending_second_approval"
        ? "Immediate revocation requested. A second approver must confirm below before it takes effect."
        : `Revocation policy saved at signed config v${revPolicy ? revPolicy.signedConfigVersion : "?"}.`);
    } catch (ex) {
      document.getElementById("rev-api-note").classList.remove("hidden");
      revMsg(`Revocation request failed: ${ex.message}`);
    }
  });

  document.getElementById("rev-approve-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("rev-approve-msg");
    const secondToken = document.getElementById("rev-second-token").value.trim();
    if (!secondToken) { msg.textContent = "Enter the second approver token."; return; }
    if (!document.getElementById("rev-confirm").checked) {
      msg.textContent = "Tick the confirmation first.";
      return;
    }
    try {
      const data = await api("/admin/revocation-policy/approve", {
        method: "POST",
        headers: { "X-Second-Approver-Token": secondToken },
        body: JSON.stringify({
          operatorId: document.getElementById("rev-operator").value,
          signedConfigVersion: revPolicy ? revPolicy.signedConfigVersion : null,
        }),
      });
      document.getElementById("rev-second-token").value = "";
      document.getElementById("rev-confirm").checked = false;
      applyRevPolicy(data);
      msg.textContent = "Immediate revocation approved. New invoices pause at the effective time; existing invoices still settle.";
    } catch (ex) {
      msg.textContent = `Approval failed: ${ex.message}`;
    }
  });

  document.getElementById("rev-reactivate-btn").addEventListener("click", async () => {
    try {
      const data = await api("/admin/revocation-policy/reactivate", {
        method: "POST",
        body: JSON.stringify({
          operatorId: document.getElementById("rev-operator").value,
          reasonCode: document.getElementById("rev-reason").value,
        }),
      });
      applyRevPolicy(data);
      revMsg(`Operator reactivated at signed config v${revPolicy ? revPolicy.signedConfigVersion : "?"}. New invoices are allowed again.`);
    } catch (ex) {
      document.getElementById("rev-api-note").classList.remove("hidden");
      revMsg(`Reactivation failed: ${ex.message}`);
    }
  });

  revPreview();
  refreshHealth();
})();
