/* SweepRoute Cloud Admin UI — strictly in-memory Bearer token, zero web storage, zero XSS sinks. */
(function () {
  "use strict";

  let adminToken = "";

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
      pill.textContent = `API ok · custody: ${h.custody}`;
      pill.className = "pill pill-ok";
      document.getElementById("st-custody").textContent = String(h.custody || "none");
      document.getElementById("st-keys").textContent = String(h.signingKeysHeld ?? 0);
      if (h.caps) {
        document.getElementById("st-caps").textContent =
          `$${(h.caps.maxPlatformFlatUsdMicros / 1000000).toFixed(2)} + ${(h.caps.maxPlatformFeeBps / 100).toFixed(2)}% / ${(h.caps.maxOperatorFeeBps / 100).toFixed(0)}%`;
      }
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

  document.getElementById("preview-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("preview-msg");
    const fd = Object.fromEntries(new FormData(e.target).entries());
    try {
      const body = {
        chainId: Number(fd.chainId),
        amount: fd.amount.trim(),
        hasOperator: Boolean(e.target.elements.hasOperator.checked),
        flatFeeUsdMicros: Number(fd.flatFeeUsdMicros),
        platformFeeBps: Number(fd.platformFeeBps),
        operatorFeeBps: Number(fd.operatorFeeBps),
      };
      const q = await api("/fee-preview", { method: "POST", body: JSON.stringify(body) });
      msg.textContent = `sweepable=${q.sweepable} | platform=${q.platformFee} | operator=${q.operatorFee} | net=${q.netAmount}`;
    } catch (ex) {
      msg.textContent = ex.message;
    }
  });

  refreshHealth();
})();
