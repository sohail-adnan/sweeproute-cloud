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
    for (const selectId of ["rev-operator", "fee-operator"]) {
      const select = document.getElementById(selectId);
      const keep = select.value;
      clear(select);
      for (const op of list) {
        select.appendChild(el("option", {
          value: op.id || op.operatorCollector,
          text: `${op.name} (${op.operatorCollector})`,
        }));
      }
      if (keep) select.value = keep;
    }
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

  // --- Fee policy: default, tiers, overrides, draft/preview, approval ---
  // Platform default USD 1.00 + 1% (1000000 micros, 100 bps), caps enforced
  // server-side. The rate locks at invoice creation; old deposits are never
  // repriced. Draft/preview math is local; publish needs a distinct second
  // approver. Shadow contract (unproven until the backend lands):
  //   POST /shadow/fee-policy/draft   POST /shadow/fee-policy/publish
  //   POST /shadow/fee-policy/approve (X-Second-Approver-Token header)
  let feeDraft = null;

  function feePayload() {
    const form = document.getElementById("policy-form");
    const fd = Object.fromEntries(new FormData(form).entries());
    const tiers = [1, 2, 3].map((n) => ({
      weeklyVolumeFromUsd: Number(fd[`tier${n}Threshold`]),
      flatFeeUsdMicros: Number(fd[`tier${n}Flat`]),
      platformFeeBps: Number(fd[`tier${n}Bps`]),
    }));
    return {
      scope: fd.scope,
      operatorId: fd.scope === "global" ? null : fd.feeOperatorId,
      merchantId: fd.scope === "merchant" ? fd.merchantId : null,
      chainId: Number(fd.chainId),
      operatorCollector: fd.operatorCollector,
      recipient: fd.recipient || "0x0000000000000000000000000000000000000000",
      flatFeeUsdMicros: Number(fd.flatFeeUsdMicros),
      platformFeeBps: Number(fd.platformFeeBps),
      operatorFeeBps: Number(fd.operatorFeeBps),
      epoch: Number(fd.epoch),
      weeklyVolumeTiers: tiers,
      reason: fd.reason || null,
      requestedBy: document.getElementById("fee-requested-by").value.trim(),
    };
  }

  function feePreview() {
    const payload = feePayload();
    const amount = Number(document.getElementById("fee-preview-amount").value || 0);
    const volume = Number(document.getElementById("fee-weekly-volume").value || 0);
    let source = "global default";
    let flat = payload.flatFeeUsdMicros;
    let bps = payload.platformFeeBps;
    if (payload.scope === "operator") source = "per-operator override";
    else if (payload.scope === "merchant") source = "per-merchant override";
    else {
      const tier = [...payload.weeklyVolumeTiers]
        .filter((t) => volume >= t.weeklyVolumeFromUsd)
        .sort((a, b) => b.weeklyVolumeFromUsd - a.weeklyVolumeFromUsd)[0];
      if (tier) {
        source = `weekly-volume tier from USD ${tier.weeklyVolumeFromUsd}/week`;
        flat = tier.flatFeeUsdMicros;
        bps = tier.platformFeeBps;
      }
    }
    const usd = (n) => `USD ${n.toFixed(2)}`;
    const platformFee = flat / 1000000 + (amount * bps) / 10000;
    const operatorMarkup = (amount * payload.operatorFeeBps) / 10000;
    const merchantNet = amount - platformFee - operatorMarkup;
    const box = document.getElementById("fee-preview");
    clear(box);
    const rows = [
      ["Rate source", source],
      ["Invoice amount", usd(amount)],
      ["Platform fee", `${usd(platformFee)} (flat ${usd(flat / 1000000)} + ${bps} bps)`],
      ["Operator markup (separate)", `${usd(operatorMarkup)} (${payload.operatorFeeBps} bps)`],
      ["Merchant receives", usd(merchantNet)],
    ];
    for (const [k, v] of rows) {
      box.appendChild(el("div", { class: "list-row" }, [
        el("span", { text: k }),
        el("strong", { text: v }),
      ]));
    }
    box.appendChild(el("p", {
      class: "muted small wrap",
      text: merchantNet < 0
        ? "Warning: fees exceed this invoice amount. The server caps still apply."
        : "This rate locks at invoice creation. Old deposits are never repriced.",
    }));
    return { payload, platformFee, operatorMarkup, merchantNet, source };
  }

  function renderFeeAudit(list) {
    const box = document.getElementById("fee-audit-list");
    clear(box);
    if (!list || !list.length) { box.textContent = "No fee policy entries yet."; return; }
    for (const a of list) {
      box.appendChild(el("div", { class: "list-row" }, [
        el("div", {}, [
          el("strong", { text: `${a.action} · ${a.scope || "global"}` }),
          el("div", {
            class: "muted small wrap",
            text: `epoch ${a.epoch ?? "-"} · requested by ${a.requestedBy || "-"} · second approver ${a.secondApprover || "-"}`,
          }),
        ]),
        el("span", { class: "muted small", text: a.at || "" }),
      ]));
    }
  }

  document.getElementById("fee-preview-btn").addEventListener("click", feePreview);
  for (const id of ["fee-scope", "fee-weekly-volume", "fee-preview-amount"]) {
    document.getElementById(id).addEventListener("input", feePreview);
    document.getElementById(id).addEventListener("change", feePreview);
  }

  document.getElementById("fee-draft-btn").addEventListener("click", async () => {
    const msg = document.getElementById("policy-msg");
    feeDraft = feePreview().payload;
    try {
      const res = await api("/shadow/fee-policy/draft", { method: "POST", body: JSON.stringify(feeDraft) });
      renderFeeAudit(res.auditTrail);
      msg.textContent = "Draft saved. Nothing is live until publish is approved.";
    } catch (ex) {
      document.getElementById("fee-api-note").classList.remove("hidden");
      msg.textContent = `Draft kept locally only (API unavailable: ${ex.message}). Preview math above is local and unproven against a live backend.`;
    }
  });

  document.getElementById("policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("policy-msg");
    const payload = feePreview().payload;
    if (!payload.requestedBy) { msg.textContent = "Enter who requested this (requested-by)."; return; }
    if (payload.scope === "merchant" && !payload.merchantId) {
      msg.textContent = "Enter the merchant ID for a per-merchant override.";
      return;
    }
    try {
      const res = await api("/shadow/fee-policy/publish", { method: "POST", body: JSON.stringify(payload) });
      renderFeeAudit(res.auditTrail);
      if (res.state === "pending_second_approval") {
        document.getElementById("fee-approve-form").classList.remove("hidden");
        msg.textContent = "Publish requested. A distinct second approver must confirm below.";
      } else {
        msg.textContent = `Fee policy published at epoch ${res.policy ? res.policy.epoch : payload.epoch}. New invoices only; old deposits are never repriced.`;
      }
    } catch (ex) {
      document.getElementById("fee-api-note").classList.remove("hidden");
      msg.textContent = `Publish failed: ${ex.message}. Nothing was changed.`;
    }
  });

  document.getElementById("fee-approve-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("fee-approve-msg");
    const secondApprover = document.getElementById("fee-second-approver").value.trim();
    const secondToken = document.getElementById("fee-second-token").value.trim();
    if (!secondApprover || !secondToken) { msg.textContent = "Enter the second approver identity and token."; return; }
    if (secondApprover === document.getElementById("fee-requested-by").value.trim()) {
      msg.textContent = "Second approver must be distinct from the requester.";
      return;
    }
    if (!document.getElementById("fee-confirm").checked) { msg.textContent = "Tick the confirmation first."; return; }
    try {
      const res = await api("/shadow/fee-policy/approve", {
        method: "POST",
        headers: { "X-Second-Approver-Token": secondToken },
        body: JSON.stringify({ secondApprover, epoch: feePayload().epoch }),
      });
      document.getElementById("fee-second-token").value = "";
      document.getElementById("fee-confirm").checked = false;
      document.getElementById("fee-approve-form").classList.add("hidden");
      renderFeeAudit(res.auditTrail);
      msg.textContent = "Fee policy approved and published for new invoices only. Old deposits are never repriced.";
    } catch (ex) {
      msg.textContent = `Approval failed: ${ex.message}`;
    }
  });

  feePreview();

  // --- Operator revocation policy (SR-GAP-09 follow-up) ---
  // Contract (Lane J shadow cloud, CORE-15; backend may not be deployed yet):
  //   GET  /shadow/operators/{id}/config
  //   POST /shadow/operators/{id}/revocation {mode, graceDays, reasonCode,
  //        requestedBy, secondApprover} — immediate needs a distinct second
  //        approver before signing; the approve call below carries that
  //        approver's token in the X-Second-Approver-Token header
  //   POST /shadow/operators/{id}/revocation/approve {signedConfigVersion, secondApprover}
  //   POST /shadow/operators/{id}/reactivation {reasonCode, requestedBy}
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
      ? "Immediate mode: new invoices pause as soon as the operator receives the signed revocation, after a distinct second approver confirms. Old paid deposits always sweep. Funds cannot be trapped."
      : `Grace mode: new invoices keep working with a warning for ${days} day(s)${eff ? `, until the exact effective time ${eff}` : ""}, then only new invoices pause. Old paid deposits always sweep. Funds cannot be trapped.`;
  }

  function applyRevPolicy(data) {
    revPolicy = (data && (data.policy || data.config)) || null;
    document.getElementById("rev-api-note").classList.add("hidden");
    if (revPolicy) {
      document.getElementById("rev-state").value = revPolicy.state || revPolicy.licenceState || "unknown";
      if (revPolicy.mode) document.getElementById("rev-mode").value = revPolicy.mode;
      if (revPolicy.graceDays != null) document.getElementById("rev-grace-days").value = revPolicy.graceDays;
      if (revPolicy.reasonCode) document.getElementById("rev-reason").value = revPolicy.reasonCode;
      document.getElementById("rev-version").value =
        (revPolicy.signedConfigVersion ?? revPolicy.epoch) != null ? `v${revPolicy.signedConfigVersion ?? revPolicy.epoch}` : "—";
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
      applyRevPolicy(await api(`/shadow/operators/${encodeURIComponent(operatorId)}/config`));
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
      mode,
      graceDays: mode === "grace" ? Number(document.getElementById("rev-grace-days").value) : 0,
      reasonCode: document.getElementById("rev-reason").value,
      effectiveAt: eff ? new Date(eff).toISOString() : null,
      requestedBy: document.getElementById("rev-requested-by").value.trim(),
    };
    if (!body.requestedBy) { revMsg("Enter who requested this (requested-by)."); return; }
    if (mode === "grace" && !(body.graceDays >= 1 && body.graceDays <= 90)) {
      revMsg("Grace days must be between 1 and 90.");
      return;
    }
    try {
      const data = await api(`/shadow/operators/${encodeURIComponent(document.getElementById("rev-operator").value)}/revocation`, { method: "POST", body: JSON.stringify(body) });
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
    const secondApprover = document.getElementById("rev-second-approver").value.trim();
    if (!secondApprover) { msg.textContent = "Enter the second approver identity."; return; }
    if (secondApprover === document.getElementById("rev-requested-by").value.trim()) {
      msg.textContent = "Second approver must be distinct from the requester.";
      return;
    }
    if (!secondToken) { msg.textContent = "Enter the second approver token."; return; }
    if (!document.getElementById("rev-confirm").checked) {
      msg.textContent = "Tick the confirmation first.";
      return;
    }
    try {
      const data = await api(`/shadow/operators/${encodeURIComponent(document.getElementById("rev-operator").value)}/revocation/approve`, {
        method: "POST",
        headers: { "X-Second-Approver-Token": secondToken },
        body: JSON.stringify({
          signedConfigVersion: revPolicy ? revPolicy.signedConfigVersion : null,
          secondApprover,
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
      const data = await api(`/shadow/operators/${encodeURIComponent(document.getElementById("rev-operator").value)}/reactivation`, {
        method: "POST",
        body: JSON.stringify({
          reasonCode: document.getElementById("rev-reason").value,
          requestedBy: document.getElementById("rev-requested-by").value.trim(),
        }),
      });
      applyRevPolicy(data);
      revMsg(`Operator reactivated at signed config v${revPolicy ? revPolicy.signedConfigVersion : "?"}. New invoices are allowed again.`);
    } catch (ex) {
      document.getElementById("rev-api-note").classList.remove("hidden");
      revMsg(`Reactivation failed: ${ex.message}`);
    }
  });

  // --- Licence and signed config view (read-only) ---
  async function loadLicence() {
    const box = document.getElementById("licence-list");
    const operatorId = document.getElementById("rev-operator").value;
    if (!operatorId) { box.textContent = "No operator to load yet."; return; }
    try {
      const data = await api(`/shadow/operators/${encodeURIComponent(operatorId)}/config`);
      const c = data.config || data.policy || data;
      document.getElementById("licence-api-note").classList.add("hidden");
      clear(box);
      const rows = [
        ["Licence state", c.licenceState || c.state || "unknown"],
        ["Signed config version", `v${c.signedConfigVersion ?? c.epoch ?? "-"}`],
        ["Issued", c.issuedAt || "-"],
        ["Expires", c.expiresAt || "-"],
        ["Licence grace days", String(c.licenceGraceDays ?? "-")],
        ["Revocation mode", c.mode || "none"],
        ["Module flags reported by node", (c.moduleFlags || []).join(", ") || "none reported"],
        ["Last heartbeat", c.lastHeartbeatAt || "not reported"],
      ];
      for (const [k, v] of rows) {
        box.appendChild(el("div", { class: "list-row" }, [
          el("span", { text: k }),
          el("strong", { class: "wrap", text: v }),
        ]));
      }
    } catch (ex) {
      document.getElementById("licence-api-note").classList.remove("hidden");
      box.textContent = `Licence data unavailable: ${ex.message}`;
    }
  }
  document.getElementById("licence-load-btn").addEventListener("click", loadLicence);


  revPreview();
  refreshHealth();
})();
