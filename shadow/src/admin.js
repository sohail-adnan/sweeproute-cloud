/* SweepRoute Cloud Control. Token in memory only. No web storage.
   Real routes only. Planned features are labelled, never faked. */
(function () {
  "use strict";
  var adminToken = "";
  var tourMode = false;
  var state = { operators: null, policies: null, audit: null, deployments: null, errors: [] };

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = String(text);
    return n;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function money(n) { return n.toFixed(2); }

  async function api(path, opts) {
    var options = opts || {};
    var headers = { "Content-Type": "application/json" };
    if (adminToken) headers.Authorization = "Bearer " + adminToken;
    var resp = await fetch(path, Object.assign({}, options, { headers: headers }));
    var data = await resp.json().catch(function () { return {}; });
    if (!resp.ok) {
      var msg = data.error || (data.fieldErrors && JSON.stringify(data.fieldErrors)) ||
        ("The cloud answered " + resp.status + ". Please check the values and try again.");
      var err = new Error(msg); err.status = resp.status; throw err;
    }
    return data;
  }

  /* ---------- theme and navigation ---------- */
  document.querySelectorAll("[data-theme-choice]").forEach(function (b) {
    b.addEventListener("click", function () {
      var choice = b.getAttribute("data-theme-choice");
      if (choice === "system") document.documentElement.removeAttribute("data-theme");
      else document.documentElement.setAttribute("data-theme", choice);
    });
  });
  var pages = ["dashboard", "operators", "keys", "licence", "revoke", "fees", "safety", "audit", "deployments", "settings"];
  function showPage() {
    var page = (location.hash || "#dashboard").slice(1);
    if (pages.indexOf(page) < 0) page = "dashboard";
    document.querySelectorAll("[data-page]").forEach(function (s) {
      s.hidden = s.getAttribute("data-page") !== page;
    });
    var marked = {};
    document.querySelectorAll("[data-nav]").forEach(function (a) {
      var box = a.closest("nav") ? a.closest("nav").className : "";
      if (a.getAttribute("data-nav") === page && !marked[box]) {
        a.setAttribute("aria-current", "page"); marked[box] = true;
      } else a.removeAttribute("aria-current");
    });
    $("menu-sheet").classList.add("hidden");
  }
  window.addEventListener("hashchange", showPage);
  $("menu-btn").addEventListener("click", function () { $("menu-sheet").classList.remove("hidden"); });
  $("menu-close").addEventListener("click", function () { $("menu-sheet").classList.add("hidden"); });

  function setSignedIn(detail) {
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    $("bottom-nav").classList.remove("hidden");
    $("session-pill").textContent = tourMode ? "Test shadow tour" : "Signed in";
    $("session-detail").textContent = detail;
    showPage();
  }
  function logout() {
    adminToken = ""; tourMode = false;
    $("admin-token-input").value = "";
    $("key-secret").value = "";
    $("login-view").classList.remove("hidden");
    $("app-view").classList.add("hidden");
    $("bottom-nav").classList.add("hidden");
    $("menu-sheet").classList.add("hidden");
    $("session-pill").textContent = "Signed out";
    $("login-err").textContent = "";
  }
  $("logout-btn").addEventListener("click", logout);
  document.querySelectorAll("[data-logout]").forEach(function (b) { b.addEventListener("click", logout); });

  /* ---------- rendering ---------- */
  function ledgerRow(title, detail, right) {
    var row = el("div", "ledger-row");
    var left = el("span"); left.appendChild(el("strong", null, title));
    if (detail) left.appendChild(el("small", null, detail));
    row.appendChild(left);
    row.appendChild(typeof right === "string" ? el("strong", null, right) : right);
    return row;
  }
  function collectorOf(op) { return op.collector || op.operatorCollector || ""; }
  function renderOperators() {
    var box = $("operators-list"); clear(box);
    var list = state.operators;
    ["key-operator", "revoke-operator", "fee-operator"].forEach(function (id) {
      var sel = $(id); var keep = sel.value; clear(sel);
      (list || []).forEach(function (op) {
        var o = el("option", null, op.name + " (" + op.id + ")"); o.value = op.id; sel.appendChild(o);
      });
      if (keep) sel.value = keep;
    });
    if (!list) { box.appendChild(el("p", "muted", "Operators could not be loaded. The count above stays unknown.")); return; }
    var q = $("operator-search").value.trim().toLowerCase();
    var shown = list.filter(function (op) {
      return !q || (op.name + " " + op.id + " " + collectorOf(op)).toLowerCase().indexOf(q) >= 0;
    });
    if (!shown.length) {
      box.appendChild(el("p", "muted", list.length ? "No operator matches that search." :
        "No operators yet. Add the first operator below."));
      return;
    }
    shown.forEach(function (op) {
      box.appendChild(ledgerRow(op.name,
        "Id " + op.id + " · Collector " + collectorOf(op) +
        (op.policyEpoch != null ? " · Fee version " + op.policyEpoch : ""),
        el("span", "badge", op.status || "unknown")));
    });
  }
  function renderPolicies() {
    var box = $("policies-list"); clear(box);
    if (!state.policies) {
      box.appendChild(el("p", "muted", "Fee policies could not be listed here. Use Load current fee in the editor below."));
      return;
    }
    if (!state.policies.length) { box.appendChild(el("p", "muted", "No fee policies saved yet. The default is USD 1.00 + 1.00%.")); return; }
    state.policies.forEach(function (p) {
      box.appendChild(ledgerRow(
        "Chain " + p.chainId + " fee, version " + p.epoch,
        "Collector " + p.operatorCollector + " · Recipient " + p.recipient,
        "USD " + money(p.flatFeeUsdMicros / 1000000) + " + " + money(p.platformFeeBps / 100) + "%"));
    });
  }
  function renderAudit() {
    var box = $("audit-list"); clear(box);
    if (!state.audit) { box.appendChild(el("p", "muted", "Audit log could not be loaded.")); return; }
    if (!state.audit.length) { box.appendChild(el("p", "muted", "No audit rows yet. Admin writes will appear here.")); return; }
    state.audit.forEach(function (a) {
      if (a.action) {
        box.appendChild(ledgerRow(a.action, a.detail + " · By " + a.actor, "#" + a.seq));
      } else {
        box.appendChild(ledgerRow("Fee change on chain " + a.chainId,
          "Collector " + a.operatorCollector + " · Flat " + a.newFlatUsdMicros +
          " · Platform " + a.newPlatformBps + " bps · Operator " + a.newOperatorBps +
          " bps · By " + a.actor + (a.reason ? " · " + a.reason : "") +
          (a.createdAt ? " · " + a.createdAt : ""), "#" + a.id));
      }
    });
  }
  function renderDeployments() {
    var box = $("deployments-list"); clear(box);
    if (!state.deployments) { box.appendChild(el("p", "muted", "Deployments could not be loaded.")); return; }
    if (!state.deployments.length) { box.appendChild(el("p", "muted", "No deployments recorded yet. Save the first one below.")); return; }
    state.deployments.forEach(function (d) {
      if (d.factoryAddress) {
        $("deployment-kind").value = "production";
        box.appendChild(ledgerRow("Chain " + d.chainId + " factory",
          d.factoryAddress + " · Signer " + d.feePolicySigner + " · Collector " + d.platformCollector,
          el("span", "badge", "Pinned")));
      } else {
        $("deployment-kind").value = "shadow";
        box.appendChild(ledgerRow("Chain " + d.chainId + " factory",
          d.factory + " · Token " + d.token, el("span", "badge", "Pinned")));
      }
    });
  }
  function renderCounts() {
    var ops = state.operators;
    $("count-onboarded").textContent = ops ? String(ops.length) : "Unknown";
    $("count-active").textContent = ops ? String(ops.filter(function (o) { return o.status === "active"; }).length) : "Unknown";
    $("count-suspended").textContent = ops ? String(ops.filter(function (o) { return o.status === "suspended"; }).length) : "Unknown";
    var revoked = ops ? ops.filter(function (o) { return o.status === "revoked"; }).length : 0;
    $("count-revoked").textContent = revoked ? String(revoked) : "Unknown";
    $("count-policies").textContent = state.policies ? String(state.policies.length) : "Unknown";
    $("count-audit").textContent = state.audit ? String(state.audit.length) : "Unknown";
    $("count-deployments").textContent = state.deployments ? String(state.deployments.length) : "Unknown";
    var alerts = $("alerts-list"); clear(alerts);
    var rows = [];
    if (ops && ops.some(function (o) { return o.status === "suspended"; }))
      rows.push(["Suspended operators need review", "Open Operators to see who is suspended."]);
    state.errors.forEach(function (e) { rows.push(["A cloud service did not answer", e]); });
    if (!rows.length) rows.push(["No alerts", "Counts loaded from the cloud. Planned items are listed under Safety."]);
    rows.forEach(function (r) { alerts.appendChild(ledgerRow(r[0], r[1], el("span", "badge", "Alert"))); });
    $("dash-note").textContent = tourMode ?
      "Test shadow tour. Token is disabled for this tour on the test shadow only. Production stays locked." :
      "Signed in with the admin token. Counts come from the cloud services below.";
  }
  function renderAll() { renderOperators(); renderPolicies(); renderAudit(); renderDeployments(); renderCounts(); }

  async function refreshHealth() {
    try {
      var h = await api("/health");
      $("health-pill").textContent = h.status === "ok" ? "Cloud connected" : "Cloud answered";
      $("settings-health").textContent = "Cloud connected. Database health is not reported by the health service, so it stays unknown.";
    } catch (e) {
      $("health-pill").textContent = "Cloud not answering";
      $("settings-health").textContent = "Cloud not answering. Check the connection and refresh.";
    }
  }
  async function loadAll() {
    state.errors = [];
    var jobs = [
      ["/admin/operators", function (d) { state.operators = d.operators || []; }],
      ["/admin/policies", function (d) { state.policies = d.policies || null; }],
      ["/admin/audit-log", function (d) { state.audit = d.auditLog || d.auditLogs || []; }],
      ["/admin/deployments", function (d) { state.deployments = d.deployments || []; }]
    ];
    var results = await Promise.allSettled(jobs.map(function (j) { return api(j[0]); }));
    var firstAuthError = null;
    results.forEach(function (r, i) {
      if (r.status === "fulfilled") jobs[i][1](r.value);
      else {
        if (r.reason.status === 401 || r.reason.status === 503) firstAuthError = r.reason;
        else if (i !== 1) state.errors.push(jobs[i][0] + ": " + r.reason.message);
      }
    });
    if (firstAuthError && !state.operators) throw firstAuthError;
    renderAll();
  }
  $("refresh-btn").addEventListener("click", function () { refreshHealth(); loadAll().catch(function () {}); });
  document.querySelectorAll("[data-refresh]").forEach(function (b) {
    b.addEventListener("click", function () { loadAll().catch(function () {}); });
  });
  $("operator-search").addEventListener("input", renderOperators);

  /* ---------- sign in ---------- */
  $("login-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    adminToken = $("admin-token-input").value.trim(); tourMode = false;
    if (!adminToken) { $("login-err").textContent = "Paste the admin token first, or use the test shadow tour on the test shadow."; return; }
    try {
      await loadAll();
      $("admin-token-input").value = "";
      setSignedIn("Admin token, kept in memory in this tab only");
    } catch (ex) {
      adminToken = "";
      $("login-err").textContent = "Sign in failed. " + ex.message + " Check the token and try again.";
    }
  });
  $("tour-btn").addEventListener("click", async function () {
    adminToken = ""; tourMode = true;
    try {
      await loadAll();
      setSignedIn("Test shadow tour, no token. This works on the test shadow only.");
    } catch (ex) {
      tourMode = false;
      $("login-err").textContent = "The tour did not open. This is not the test shadow, or the tour is off. Production stays locked. Sign in with the admin token.";
    }
  });

  /* ---------- operators ---------- */
  $("operator-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    var fd = new FormData(e.target);
    var name = String(fd.get("name")).trim();
    var collector = String(fd.get("collector")).trim();
    var msg = $("operator-msg");
    try {
      try {
        await api("/admin/operators", { method: "POST", body: JSON.stringify({ name: name, operatorCollector: collector }) });
      } catch (ex) {
        if (ex.status !== 400) throw ex;
        var id = String(fd.get("operatorId")).trim();
        if (!id) throw new Error("This is the test shadow. Add an operator id and try again.");
        await api("/admin/operators", { method: "POST", body: JSON.stringify({ id: id, name: name, collector: collector, status: String(fd.get("status")) }) });
      }
      msg.textContent = "Operator added. The list below is refreshed.";
      e.target.reset(); await loadAll();
    } catch (ex) { msg.textContent = "Operator was not added. " + ex.message; }
  });

  /* ---------- keys, licence, revocation ---------- */
  function planned(id, formIds) {
    $(id).classList.remove("hidden");
    formIds.forEach(function (f) {
      $(f).querySelectorAll("input,select,textarea,button").forEach(function (n) { n.disabled = true; });
    });
  }
  $("key-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    var scopes = Array.from(e.target.querySelectorAll("input[name=scope]:checked")).map(function (n) { return n.value; });
    if (!scopes.length) { $("key-msg").textContent = "Pick at least one thing this key can do."; return; }
    try {
      var res = await api("/admin/operators/keys", { method: "POST", body: JSON.stringify({
        keyId: $("key-id").value.trim(), operatorId: $("key-operator").value, scopes: scopes }) });
      $("key-secret").value = res.secretHex || "";
      $("key-secret-wrap").classList.remove("hidden");
      $("key-msg").textContent = "Key created. The secret is shown once below and only its hash is stored.";
      await loadAll();
    } catch (ex) {
      if (ex.status === 404) planned("keys-planned", ["key-form", "key-revoke-form"]);
      $("key-msg").textContent = "Key was not created. " + ex.message;
    }
  });
  $("key-secret-clear").addEventListener("click", function () {
    $("key-secret").value = ""; $("key-secret-wrap").classList.add("hidden");
  });
  $("key-revoke-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    try {
      await api("/admin/operators/keys", { method: "DELETE", body: JSON.stringify({ keyId: $("key-revoke-id").value.trim() }) });
      $("key-revoke-msg").textContent = "Key revoked. It can no longer be used.";
      await loadAll();
    } catch (ex) {
      if (ex.status === 404) planned("keys-planned", ["key-form", "key-revoke-form"]);
      $("key-revoke-msg").textContent = "Key was not revoked. " + ex.message;
    }
  });
  $("signed-config-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    var body;
    try { body = JSON.parse($("signed-config-input").value); }
    catch (ex) { $("signed-config-msg").textContent = "That signed config could not be read. Paste the full signed config and try again."; return; }
    try {
      var res = await api("/admin/signed-config", { method: "POST", body: JSON.stringify(body) });
      $("signed-config-msg").textContent = "Signed config published for operator " + res.operatorId + ", version " + res.epoch + ".";
      $("signed-config-input").value = "";
      await loadAll();
    } catch (ex) {
      if (ex.status === 404) planned("licence-planned", ["signed-config-form"]);
      $("signed-config-msg").textContent = "Signed config was not published. " + ex.message;
    }
  });
  function revokePreview() {
    var mode = $("revoke-mode").value;
    $("revoke-days").disabled = mode === "immediate";
    $("revoke-preview").textContent = mode === "immediate" ?
      "New invoices pause as soon as the operator receives the signed revocation. Old paid deposits always sweep." :
      "New invoices keep working for " + $("revoke-days").value + " grace days, then only new invoices pause. Old paid deposits always sweep.";
  }
  $("revoke-mode").addEventListener("change", revokePreview);
  $("revoke-days").addEventListener("input", revokePreview);
  $("revoke-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    if (!$("revoke-confirm").checked) { $("revoke-msg").textContent = "Tick the confirmation first."; return; }
    var mode = $("revoke-mode").value;
    try {
      var res = await api("/admin/licence/revoke", { method: "POST", body: JSON.stringify({
        operatorId: $("revoke-operator").value,
        revokedAt: Math.floor(Date.now() / 1000),
        revocationMode: mode,
        revocationGraceDays: mode === "grace" ? Number($("revoke-days").value) : 0 }) });
      $("revoke-msg").textContent = "Revocation saved. Mode " + res.revocationMode +
        ". New invoices pause at the effective time. Existing paid deposits still settle.";
      await loadAll();
    } catch (ex) {
      if (ex.status === 404) planned("revoke-planned", ["revoke-form"]);
      $("revoke-msg").textContent = "Revocation was not saved. " + ex.message;
    }
  });

  /* ---------- fees ---------- */
  function feePreview() {
    var amount = Number($("split-preview-amount").value || 0);
    var flat = Number($("fee-flat").value || 0);
    var platform = flat + amount * Number($("fee-platform-pct").value || 0) / 100;
    var operator = amount * Number($("fee-operator-pct").value || 0) / 100;
    var merchant = amount - platform - operator;
    $("rail-merchant").textContent = "Merchant " + money(merchant);
    $("rail-operator").textContent = money(operator);
    $("rail-platform").textContent = money(platform);
    var rail = $("fee-rail");
    rail.style.setProperty("--merchant-pct", Math.max(0, amount ? merchant / amount * 100 : 0) + "%");
    rail.style.setProperty("--operator-pct", Math.max(0, amount ? operator / amount * 100 : 0) + "%");
    $("split-preview-text").textContent = merchant < 0 ?
      "Warning: fees are more than this payment. Pick a bigger payment or lower fees." :
      "On " + money(amount) + ", merchant gets " + money(merchant) + ", operator gets " +
      money(operator) + ", platform gets " + money(platform) + ". This rate locks at invoice creation.";
  }
  ["split-preview-amount", "fee-flat", "fee-platform-pct", "fee-operator-pct"].forEach(function (id) {
    $(id).addEventListener("input", feePreview);
  });
  $("fee-scope").addEventListener("change", function () {
    if ($("fee-scope").value !== "operator") return;
    var op = (state.operators || []).find(function (o) { return o.id === $("fee-operator").value; });
    if (op) $("fee-collector").value = collectorOf(op);
  });
  $("fee-operator").addEventListener("change", function () {
    if ($("fee-scope").value === "operator") $("fee-scope").dispatchEvent(new Event("change"));
  });
  function policyFromForm() {
    return {
      chainId: Number($("fee-chain").value),
      operatorCollector: $("fee-collector").value.trim(),
      recipient: $("fee-recipient").value.trim() || "0x0000000000000000000000000000000000000000",
      flatFeeUsdMicros: Math.round(Number($("fee-flat").value || 0) * 1000000),
      platformFeeBps: Math.round(Number($("fee-platform-pct").value || 0) * 100),
      operatorFeeBps: Math.round(Number($("fee-operator-pct").value || 0) * 100),
      epoch: Number($("fee-epoch").value)
    };
  }
  function fillPolicy(p) {
    $("fee-chain").value = String(p.chainId);
    $("fee-collector").value = p.operatorCollector;
    $("fee-recipient").value = p.recipient;
    $("fee-flat").value = (p.flatFeeUsdMicros / 1000000).toFixed(2);
    $("fee-platform-pct").value = (p.platformFeeBps / 100).toFixed(2);
    $("fee-operator-pct").value = (p.operatorFeeBps / 100).toFixed(2);
    $("fee-epoch").value = Number(p.epoch || 0) + 1;
    feePreview();
  }
  $("policy-load-btn").addEventListener("click", async function () {
    var msg = $("policy-msg");
    try {
      var list = await api("/admin/policies").catch(function () { return null; });
      if (list && list.policies) {
        state.policies = list.policies; renderPolicies(); renderCounts();
        var match = list.policies.find(function (p) {
          return String(p.chainId) === $("fee-chain").value &&
            p.operatorCollector.toLowerCase() === $("fee-collector").value.trim().toLowerCase();
        }) || list.policies[0];
        if (!match) { msg.textContent = "No saved fee policy yet. The editor shows the default."; return; }
        fillPolicy(match);
        msg.textContent = "Loaded fee version " + match.epoch + ". Next save is version " + (Number(match.epoch) + 1) + ".";
        return;
      }
      var q = new URLSearchParams({ chainId: $("fee-chain").value,
        operatorCollector: $("fee-collector").value.trim(), recipient: $("fee-recipient").value.trim() });
      var res = await api("/admin/policies?" + q.toString());
      fillPolicy(res.policy);
      msg.textContent = "Loaded fee version " + res.policy.epoch + ". Next save is version " + (Number(res.policy.epoch) + 1) + ".";
    } catch (ex) { msg.textContent = "Fee could not be loaded. " + ex.message; }
  });
  $("policy-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    var policy = policyFromForm();
    var msg = $("policy-msg");
    try {
      try {
        await api("/admin/policies", { method: "PUT", body: JSON.stringify(policy) });
      } catch (ex) {
        if (ex.status !== 400) throw ex;
        var volume = $("fee-volume").value.trim();
        await api("/admin/policies", { method: "PUT", body: JSON.stringify({
          policy: policy,
          reason: $("fee-reason").value.trim() || null,
          previousDaySettledVolumeUsdMicros: volume ? Math.round(Number(volume) * 1000000) : null }) });
      }
      msg.textContent = "Fee saved for new invoices only. Old deposits are never repriced.";
      await loadAll();
    } catch (ex) { msg.textContent = "Fee was not saved. " + ex.message; }
  });

  /* ---------- deployments ---------- */
  $("deployment-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    var kind = $("deployment-kind").value;
    var body = kind === "shadow" ? {
      chainId: Number($("deployment-chain").value),
      factory: $("deployment-factory").value.trim(),
      token: $("deployment-token").value.trim()
    } : {
      chainId: Number($("deployment-chain").value),
      factoryAddress: $("deployment-factory").value.trim(),
      initCodeHash: $("deployment-hash").value.trim(),
      feePolicySigner: $("deployment-signer").value.trim(),
      platformCollector: $("deployment-collector").value.trim()
    };
    try {
      await api("/admin/deployments", { method: "PUT", body: JSON.stringify(body) });
      $("deployment-msg").textContent = "Deployment saved.";
      await loadAll();
    } catch (ex) { $("deployment-msg").textContent = "Deployment was not saved. " + ex.message; }
  });

  feePreview();
  revokePreview();
  refreshHealth();
  showPage();
})();
