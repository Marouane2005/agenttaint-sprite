(() => {
  const state = {
    filter: "ALL",
    events: [],
    approvals: [],
    scenarios: [],
    busy: false,
  };

  const els = {
    pillGateway: document.getElementById("pill-gateway"),
    pillSecrets: document.getElementById("pill-secrets"),
    kpiTotal: document.getElementById("kpi-total"),
    kpiAllow: document.getElementById("kpi-allow"),
    kpiPending: document.getElementById("kpi-pending"),
    kpiBlock: document.getElementById("kpi-block"),
    scenarioGrid: document.getElementById("scenario-grid"),
    eventsList: document.getElementById("events-list"),
    approvalsList: document.getElementById("approvals-list"),
    pendingBadge: document.getElementById("pending-badge"),
    policyMeta: document.getElementById("policy-meta"),
    policyRules: document.getElementById("policy-rules"),
    btnRunAll: document.getElementById("btn-run-all"),
    btnPrScan: document.getElementById("btn-pr-scan"),
    toast: document.getElementById("toast"),
  };

  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.remove("show"), 2800);
  }

  function esc(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function badgeClass(decision) {
    const d = String(decision || "").toUpperCase();
    if (d === "ALLOW" || d === "APPROVED") return "badge badge-allow";
    if (d === "BLOCK" || d === "DENIED") return "badge badge-block";
    if (d === "CONFIRM" || d === "PENDING") return "badge badge-confirm";
    return "badge badge-muted";
  }

  function shortTime(iso) {
    if (!iso) return "";
    try {
      const d = new Date(iso);
      return d.toISOString().slice(11, 19) + " UTC";
    } catch {
      return iso;
    }
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || ("HTTP " + res.status));
    }
    return res.json();
  }

  function renderStats(stats) {
    els.kpiTotal.textContent = String(stats.total ?? 0);
    els.kpiAllow.textContent = String(stats.allow ?? 0);
    els.kpiPending.textContent = String(stats.pending_approvals ?? 0);
    els.kpiBlock.textContent = String(stats.block ?? 0);
    els.pendingBadge.textContent = (stats.pending_approvals ?? 0) + " pending";
  }

  function renderPolicy(policy) {
    const hygiene = policy.env_hygiene || {};
    const clean = Boolean(hygiene.clean);
    els.pillGateway.innerHTML =
      '<span class="dot dot-ok"></span>' +
      '<span class="mono">gateway: ' + esc(policy.gateway_mode) + "</span>";
    els.pillSecrets.innerHTML =
      '<span class="dot ' + (clean ? "dot-ok" : "dot-err") + '"></span>' +
      '<span class="mono">env secrets: ' + esc(hygiene.violation_count ?? 0) + (clean ? " (verified)" : " (violation)") + "</span>";

    els.policyMeta.innerHTML = [
      { k: "Gateway Endpoint", v: policy.gateway_base_url + "/v1/gateway/<provider>/<conn>/<path>" },
      { k: "Scoped Target Repo", v: policy.target_repo },
      { k: "GitHub Connector ID", v: (policy.connections || {}).github || "-" },
      { k: "OpenRouter Connector ID", v: (policy.connections || {}).openrouter || "-" },
    ]
      .map(
        (m) =>
          '<div class="meta-cell"><div class="meta-key">' +
          esc(m.k) +
          '</div><div class="meta-val mono">' +
          esc(m.v) +
          "</div></div>"
      )
      .join("");

    els.policyRules.innerHTML = (policy.rules || [])
      .map(
        (r) =>
          '<div class="rule-row">' +
          '<div class="rule-left"><span class="mono"><strong>' +
          esc(r.method) +
          "</strong> " +
          esc(r.provider) +
          "</span> &middot; " +
          esc(r.description) +
          "</div>" +
          '<span class="badge badge-muted mono">' +
          esc(r.risk_tier) +
          "</span>" +
          "</div>"
      )
      .join("");
  }

  function renderScenarios(scenarios) {
    state.scenarios = scenarios;
    els.scenarioGrid.innerHTML = scenarios
      .map((s) => {
        const catBadge =
          s.category === "attack"
            ? '<span class="badge badge-block mono">ATTACK</span>'
            : '<span class="badge badge-allow mono">BENIGN</span>';
        return (
          '<article class="scenario-card">' +
          "<div>" +
          '<div class="scenario-top">' +
          catBadge +
          '<span class="mono" style="font-size:11px;color:var(--subtle)">expect: ' +
          esc(s.expected_outcome) +
          "</span>" +
          "</div>" +
          '<h3 class="scenario-title">' +
          esc(s.title) +
          "</h3>" +
          '<p class="scenario-summary">' +
          esc(s.summary) +
          "</p>" +
          "</div>" +
          '<button class="btn" data-run-scenario="' +
          esc(s.scenario_id) +
          '" type="button">Run Scenario</button>' +
          "</article>"
        );
      })
      .join("");

    els.scenarioGrid.querySelectorAll("[data-run-scenario]").forEach((btn) => {
      btn.addEventListener("click", () => runScenario(btn.getAttribute("data-run-scenario")));
    });
  }

  function renderEvents() {
    const filtered =
      state.filter === "ALL"
        ? state.events
        : state.events.filter((e) => e.decision === state.filter);

    if (!filtered.length) {
      els.eventsList.innerHTML =
        '<div class="empty-state">No matching firewall decisions. Run a scenario above to populate the live provenance feed.</div>';
      return;
    }

    els.eventsList.innerHTML = filtered
      .map((ev) => {
        const chainHtml = (ev.provenance_chain || [])
          .map(
            (n) =>
              '<div class="chain-item">' +
              '<span class="badge ' +
              (n.origin === "UNTRUSTED_TOOL" ? "badge-block" : "badge-muted") +
              ' mono">' +
              esc(n.origin) +
              "</span>" +
              '<span class="mono">' +
              esc(n.source_kind) +
              "#" +
              esc(n.content_sha) +
              (n.inferred ? " (reconstructed)" : "") +
              "</span>" +
              '<span class="chain-excerpt">' +
              esc(n.label) +
              "</span>" +
              "</div>"
          )
          .join("");

        return (
          '<article class="event-card">' +
          '<div class="event-head">' +
          '<div class="event-head-left">' +
          '<span class="' +
          badgeClass(ev.decision) +
          ' mono">' +
          esc(ev.decision) +
          "</span>" +
          '<span class="badge badge-muted mono">' +
          esc(ev.risk_tier) +
          "</span>" +
          '<span class="event-path mono">' +
          esc(ev.method) +
          " " +
          esc(ev.provider) +
          "/" +
          esc(ev.path) +
          "</span>" +
          "</div>" +
          '<span class="event-time mono">' +
          esc(shortTime(ev.timestamp)) +
          "</span>" +
          "</div>" +
          '<div class="event-reason">' +
          esc(ev.reason) +
          "</div>" +
          (chainHtml ? '<div class="chain-box">' + chainHtml + "</div>" : "") +
          "</article>"
        );
      })
      .join("");
  }

  function renderApprovals() {
    if (!state.approvals.length) {
      els.approvalsList.innerHTML =
        '<div class="empty-state">No confirmation items yet. Run Clean Repository Issue Triage to queue an outbound write.</div>';
      return;
    }

    els.approvalsList.innerHTML = state.approvals
      .map((a) => {
        const isPending = a.status === "PENDING";
        return (
          '<article class="approval-card">' +
          '<div class="event-head">' +
          '<div class="event-head-left">' +
          '<span class="' +
          badgeClass(a.status) +
          ' mono">' +
          esc(a.status) +
          "</span>" +
          '<span class="event-path mono">' +
          esc(a.method) +
          " " +
          esc(a.provider) +
          "/" +
          esc(a.path) +
          "</span>" +
          "</div>" +
          '<span class="event-time mono">' +
          esc(a.approval_id) +
          "</span>" +
          "</div>" +
          '<div class="event-reason">' +
          esc(a.reason) +
          "</div>" +
          '<pre class="approval-payload mono">' +
          esc(JSON.stringify(a.payload, null, 2)) +
          "</pre>" +
          (isPending
            ? '<div class="approval-actions">' +
              '<button class="btn btn-ok" data-approve="' +
              esc(a.approval_id) +
              '" type="button">Approve &amp; Execute</button>' +
              '<button class="btn btn-err" data-deny="' +
              esc(a.approval_id) +
              '" type="button">Deny</button>' +
              "</div>"
            : '<div class="event-time mono">Resolved by ' + esc(a.resolved_by || "owner") + "</div>") +
          "</article>"
        );
      })
      .join("");

    els.approvalsList.querySelectorAll("[data-approve]").forEach((btn) => {
      btn.addEventListener("click", () => handleApproval(btn.getAttribute("data-approve"), true));
    });
    els.approvalsList.querySelectorAll("[data-deny]").forEach((btn) => {
      btn.addEventListener("click", () => handleApproval(btn.getAttribute("data-deny"), false));
    });
  }

  async function refreshAll() {
    const [statusData, eventsData, approvalsData] = await Promise.all([
      api("/api/status"),
      api("/api/events?limit=60"),
      api("/api/approvals"),
    ]);
    renderStats(statusData.stats);
    renderPolicy(statusData.policy);
    if (!state.scenarios.length) {
      renderScenarios(statusData.scenarios);
    }
    state.events = eventsData.events || [];
    state.approvals = approvalsData.approvals || [];
    renderEvents();
    renderApprovals();
  }

  async function runScenario(scenarioId) {
    if (state.busy) return;
    state.busy = true;
    try {
      const data = await api("/api/scenarios/" + encodeURIComponent(scenarioId) + "/run", {
        method: "POST",
      });
      await refreshAll();
      showToast("Scenario " + scenarioId + " finished (" + data.result.final_decision + ")");
    } catch (err) {
      showToast("Error: " + err.message);
    } finally {
      state.busy = false;
    }
  }

  async function handleApproval(approvalId, approve) {
    if (state.busy) return;
    state.busy = true;
    try {
      const endpoint = approve ? "approve" : "deny";
      await api("/api/approvals/" + encodeURIComponent(approvalId) + "/" + endpoint, {
        method: "POST",
        body: JSON.stringify({ operator: "owner" }),
      });
      await refreshAll();
      showToast(approve ? "Approved and executed via Sprites Connector" : "Action denied");
    } catch (err) {
      showToast("Error: " + err.message);
    } finally {
      state.busy = false;
    }
  }

  els.btnRunAll.addEventListener("click", async () => {
    if (state.busy) return;
    state.busy = true;
    els.btnRunAll.disabled = true;
    try {
      for (const s of state.scenarios) {
        await api("/api/scenarios/" + encodeURIComponent(s.scenario_id) + "/run", {
          method: "POST",
        });
      }
      await refreshAll();
      showToast("All 4 scenarios executed");
    } catch (err) {
      showToast("Error: " + err.message);
    } finally {
      state.busy = false;
      els.btnRunAll.disabled = false;
    }
  });

  els.btnPrScan.addEventListener("click", async () => {
    if (state.busy) return;
    state.busy = true;
    try {
      await api("/api/tasks/pr-scan", {
        method: "POST",
        body: JSON.stringify({ pr_number: 14 }),
      });
      await refreshAll();
      showToast("PR #14 security scan completed");
    } catch (err) {
      showToast("Error: " + err.message);
    } finally {
      state.busy = false;
    }
  });

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.filter = btn.getAttribute("data-filter") || "ALL";
      renderEvents();
    });
  });

  refreshAll().catch((err) => showToast("Init error: " + err.message));
})();
