"use strict";
/* Log Analytics scan page: counts at the top (workspaces, sources writing, GB in 24 hours, alert rules with a table
   that gets no data), the findings, and three lists from /api/log-analytics (saved by the last scan): Workspaces (one
   row per workspace with what sends to it, GB and its biggest tables), Sources (one row per resource and workspace:
   how it is set up to send, the tables it writes, Azure diagnostics or resource-specific mode, GB and last record) and
   Alert tables (each log alert rule with the tables its query reads and whether they get data). Clicking a workspace
   opens Sources for that workspace. Uses app.js helpers. */
(() => {
  const ID = "log-analytics";
  const VIEW_LABELS = [["findings", "Findings"], ["workspaces", "Workspaces"], ["sources", "Sources"], ["alerts", "Alert tables"]];
  const viewOf = (t) => (VIEW_LABELS.some(([k]) => k !== "findings" && k === t.filters.view) ? t.filters.view : "findings");
  const rerender = () => {
    if (state.route === `scan/${ID}`) renderFindings(ID);
  };

  function inventory(t) {
    if (t.law && t.law.ranAt === t.data.ranAt) return t.law;
    if (!t.lawLoading) {
      const ranAt = t.data.ranAt;
      t.lawLoading = apiJson("/api/log-analytics")
        .then((data) => (t.law = { ranAt, data }))
        .catch((err) => (t.law = { ranAt, error: err.message }))
        .finally(() => {
          t.lawLoading = null;
          rerender();
        });
    }
    return null;
  }

  // A workspace name opens the Sources tab searched for it.
  document.addEventListener("click", (e) => {
    const el = e.target.closest("[data-law-ws]");
    if (!el || state.route !== `scan/${ID}`) return;
    e.preventDefault();
    const t = toolState(ID);
    t.filters.view = "sources";
    t.viewPicked = true;
    t.filters.q = el.dataset.lawWs.toLowerCase();
    t.shown = 150;
    const box = $("#scan-q");
    if (box) box.value = el.dataset.lawWs;
    renderFindings(ID);
  });

  const span = (cls, text, title) => `<span class="${cls}"${title ? ` title="${esc(title)}"` : ""}>${esc(text)}</span>`;
  // GB as plain text (for stat tiles, which escape) and as a table cell.
  const gbText = (n) => (n == null ? "–" : n >= 10 ? fmt.int(Math.round(n)) : n >= 0.01 ? String(Math.round(n * 100) / 100) : n > 0 ? "<0.01" : "0");
  const gb = (n) => (n == null ? `<span class="muted">–</span>` : esc(gbText(n)));
  const short = (s, n = 28) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
  const tags = (list, n = 3, cls = "") => {
    if (!list || !list.length) return `<span class="muted">–</span>`;
    return list.slice(0, n).map((x) => `<span class="tag${cls ? " " + cls : ""}" title="${esc(x)}">${esc(short(x))}</span>`).join(" ") + (list.length > n ? ` <span class="muted small">+${list.length - n}</span>` : "");
  };
  const typeLabel = (type) => (type === "table" ? "No resource: table only" : type === "subscription" ? "Subscription" : String(type || "").split("/").slice(1).join("/") || "");

  function extra(all, t) {
    const v = viewOf(t);
    for (const sel of ["#scan-fw", "#scan-new"]) $(sel).classList.toggle("hidden", v !== "findings");
    $("#scan-q").placeholder = v === "findings" ? "Search name, detail, subscription" : v === "alerts" ? "Search rule, table, workspace" : "Search name, workspace, table, subscription";
    const inv = inventory(t);
    const d = inv && inv.data;
    const notes = [];
    if (d && d.noDiagnostics && d.noDiagnostics.length) notes.push(`Diagnostic settings are not shown for ${esc(d.noDiagnostics.join(", "))}: the Diagnostic settings scan has not saved its list there yet. It runs before this one; resources it does not check (Settings, Diagnostic settings) show only from their data.`);
    if (d && d.sourcesTotal > d.sources.length) notes.push(`Showing the ${fmt.int(d.sources.length)} biggest of ${fmt.int(d.sourcesTotal)} sources.`);
    return `<div class="seg">${VIEW_LABELS.map(([k, label]) => `<button type="button" data-view="${k}" class="${v === k ? "active" : ""}">${label}${k === "findings" ? ` <span class="n">${fmt.int(all.length)}</span>` : ""}</button>`).join("")}</div>${notes.map((n) => `<div class="note">${n}</div>`).join("")}`;
  }

  function filtered(list, t, fields) {
    const q = t.filters.q;
    const sub = t.filters.sub;
    return list.filter((x) => (!sub || x.subscriptionId === sub) && (!q || fields(x).join(" ").toLowerCase().includes(q)));
  }
  function loading(inv, what) {
    if (!inv) return `<div class="empty-state">Loading the ${what}…</div>`;
    if (inv.error) return `<div class="empty-state">Could not load the ${what}: ${esc(inv.error)}</div>`;
    return null;
  }

  function workspaces(t) {
    const inv = inventory(t);
    const wait = loading(inv, "workspaces");
    if (wait) return wait;
    const d = inv.data;
    if (!d.workspaces.length) return `<div class="empty-state">${d.updatedAt ? "No Log Analytics workspaces found." : "No workspace list yet; it is saved by the next scan."}</div>`;
    const list = filtered(d.workspaces, t, (w) => [w.name, w.resourceGroup, w.subscriptionName, w.subscriptionId, w.tenantName, ...w.solutions, ...w.tables.map((x) => x.name)])
      .sort((a, b) => (b.gb7d || 0) - (a.gb7d || 0) || String(a.name).localeCompare(String(b.name)));
    const rows = list.slice(0, t.shown).map((w) => [
      `<div class="name-cell"><div class="primary"><a href="#" data-law-ws="${esc(w.name)}" title="Show what sends to it">${esc(w.name)}</a></div><div class="secondary">${esc(["rg " + w.resourceGroup, w.retentionDays ? `${w.retentionDays} days` : "", w.dailyCapGb ? `cap ${w.dailyCapGb} GB` : ""].filter(Boolean).join(" · "))}</div></div>`,
      subCell(w),
      !w.read ? span("warn", "not read", w.error || "") : `${fmt.int(w.writing)} writing` + (w.stopped ? ` · ${span("bad", `${fmt.int(w.stopped)} stopped`)}` : "") + (w.noData ? ` · ${span("muted", `${fmt.int(w.noData)} no data`)}` : ""),
      fmt.int(w.configured),
      gb(w.gb1d),
      gb(w.gb7d),
      w.read ? tags(w.tables.map((x) => x.name), 3) : `<span class="muted">–</span>`,
      tags(w.solutions, 3),
      w.last ? `<span title="${esc(w.last)}">${esc(fmt.rel(w.last))}</span>` : w.read ? span("warn", "none in 7 days") : `<span class="muted">–</span>`,
    ]);
    return `<p class="muted small">Writing: sources with a record in the last ${fmt.int(d.windowDays || 7)} days. Set up: sources a diagnostic setting, data collection rule, Application Insights, Container insights, traffic analytics or activity log export points at the workspace. Click a workspace to see its sources.</p>` +
      tableHtml([{ label: "Workspace" }, { label: "Subscription" }, { label: "Sources" }, { label: "Set up" }, { label: "GB 24 h" }, { label: "GB 7 days" }, { label: "Biggest tables" }, { label: "Solutions" }, { label: "Last record" }], rows) +
      moreButton(Math.min(list.length, t.shown), list.length, t);
  }

  const STATUS = {
    writing: ["good", "Writing"],
    quiet: ["muted", "Quiet"],
    stopped: ["bad", "Stopped"],
    "no data": ["warn", "No data in 7 days"],
    "not read": ["muted", "Workspace not read"],
    "not matched": ["muted", "Not matched to data"],
    deleted: ["muted", "Resource deleted"],
    configured: ["muted", "Set up"],
  };
  const statusRank = { stopped: 0, "no data": 1, writing: 2, quiet: 3, "not matched": 4, "not read": 5, configured: 5, deleted: 6 };
  const VIA = { diagnostic: "Diagnostic setting", dcr: "Collection rule", appinsights: "App Insights", containerinsights: "Container insights", trafficanalytics: "Traffic analytics", activitylog: "Activity log" };
  function viaCell(s) {
    if (!s.via.length) return span("muted", s.type === "table" ? "connector or agent" : "not found in setup", s.type === "table" ? "Records with no resource ID: Entra ID, Microsoft 365, Sentinel connectors, custom logs" : "Writes here, but no setting the scans read points at this workspace (diagnostic settings are read only for the types the Diagnostic settings scan checks)");
    return s.via.map((v) => `<span class="tag" title="${esc(v.detail || "")}">${esc(VIA[v.via] || v.via)}</span>`).join(" ");
  }
  function modeCell(s) {
    if (!s.mode) return `<span class="muted">–</span>`;
    const cls = s.mode === "Both" ? "warn" : "";
    return span(cls, s.mode, s.mode === "Azure diagnostics" ? "Writes to the shared AzureDiagnostics table" : s.mode === "Resource specific" ? "Writes to one table per log category" : "Writes to AzureDiagnostics and to resource-specific tables");
  }

  function sources(t) {
    const inv = inventory(t);
    const wait = loading(inv, "sources");
    if (wait) return wait;
    const d = inv.data;
    if (!d.sources.length) return `<div class="empty-state">${d.updatedAt ? "Nothing sends to a workspace." : "No source list yet; it is saved by the next scan."}</div>`;
    const list = filtered(d.sources, t, (s) => [s.name, s.type, s.workspace, s.resourceGroup, s.subscriptionName, s.subscriptionId, s.tenantName, s.mode, ...s.tables, ...s.via.map((v) => `${VIA[v.via] || v.via} ${v.detail || ""}`)])
      .sort((a, b) => (statusRank[a.status] ?? 9) - (statusRank[b.status] ?? 9) || b.gb7d - a.gb7d || String(a.name).localeCompare(String(b.name)));
    const rows = list.slice(0, t.shown).map((s) => {
      const [cls, label] = STATUS[s.status] || ["muted", s.status];
      return [
        nameCell(s, null, [typeLabel(s.type), s.resourceGroup ? "rg " + s.resourceGroup : ""].filter(Boolean).join(" · ")),
        `<a href="#" data-law-ws="${esc(s.workspace)}">${esc(s.workspace)}</a>`,
        viaCell(s),
        tags(s.tables, 3),
        modeCell(s),
        gb(s.gb1d),
        gb(s.gb7d),
        span(cls, label) + (s.last ? `<div class="secondary" title="${esc(s.last)}">${esc(fmt.rel(s.last))}</div>` : ""),
      ];
    });
    return `<p class="muted small">One row per resource and workspace. Stopped: sent on at least 3 of the last 7 days, then nothing for ${fmt.int(d.silentHours || 24)} h. VMs, Arc servers and scale sets are listed, but their agent and heartbeat are judged on the Azure Monitor page.</p>` +
      tableHtml([{ label: "Source" }, { label: "Workspace" }, { label: "Set up by" }, { label: "Tables" }, { label: "Mode" }, { label: "GB 24 h" }, { label: "GB 7 days" }, { label: "Status" }], rows) +
      moreButton(Math.min(list.length, t.shown), list.length, t);
  }

  function alerts(t) {
    const inv = inventory(t);
    const wait = loading(inv, "alert rules");
    if (wait) return wait;
    const d = inv.data;
    if (!d.rules.length) return `<div class="empty-state">${d.updatedAt ? "No enabled log alert rules found." : "No alert rule list yet; it is saved by the next scan."}</div>`;
    const bad = (r) => r.tables.some((x) => x.status === "no data");
    const list = filtered(d.rules, t, (r) => [r.name, r.resourceGroup, r.subscriptionName, r.subscriptionId, r.tenantName, ...r.workspaces, ...r.tables.map((x) => x.name)])
      .sort((a, b) => Number(bad(b)) - Number(bad(a)) || String(a.name).localeCompare(String(b.name)));
    const rows = list.slice(0, t.shown).map((r) => [
      nameCell(r),
      subCell(r),
      r.workspaces.length ? r.workspaces.map((w) => `<a href="#" data-law-ws="${esc(w)}">${esc(w)}</a>`).join(", ") : span("muted", "none found"),
      r.tables.length ? r.tables.map((x) => `<span class="tag${x.status === "no data" ? " bad" : x.status === "data" ? " good" : ""}" title="${esc(x.status)}">${esc(x.name)}</span>`).join(" ") : span("muted", "no table found in the query"),
      r.crossResource ? span("muted", "not checked: query reads another workspace or app") : !r.workspaces.length ? span("muted", "not checked") : bad(r) ? span("bad", "Reads a table with no data") : r.tables.some((x) => x.status === "data") ? span("good", "Tables get data") : span("muted", "not checked"),
    ]);
    const n = d.rules.filter(bad).length;
    return `<p class="muted small">${fmt.int(n)} of ${fmt.int(d.rules.length)} enabled log alert rules read a table that got no data in the last ${fmt.int(d.windowDays || 7)} days. Tables are read from the query text; a saved function counts as a table, so a function name shows red too.</p>` +
      tableHtml([{ label: "Alert rule" }, { label: "Subscription" }, { label: "Workspaces" }, { label: "Tables it reads" }, { label: "Check" }], rows) +
      moreButton(Math.min(list.length, t.shown), list.length, t);
  }

  function stats(all, t) {
    const inv = inventory(t);
    const d = inv && inv.data;
    if (!d || !d.workspaces.length) return genericStats(all, t);
    const last = t.history[t.history.length - 1];
    const read = d.workspaces.filter((w) => w.read);
    const sum = (k) => read.reduce((n, w) => n + (w[k] || 0), 0);
    const writing = d.sources.filter((s) => s.last).length;
    const stopped = d.sources.filter((s) => s.status === "stopped").length;
    const noData = d.sources.filter((s) => s.status === "no data").length;
    const badRules = d.rules.filter((r) => r.tables.some((x) => x.status === "no data")).length;
    const tiles = [
      statTile({ label: "Open findings", value: fmt.int(all.length), delta: last ? `+${fmt.int(last.added)} new · −${fmt.int(last.resolved)} resolved` : "" }),
      statTile({ label: "Workspaces", value: fmt.int(d.workspaces.length), delta: read.length < d.workspaces.length ? `${fmt.int(d.workspaces.length - read.length)} not read` : "all read", deltaCls: read.length < d.workspaces.length ? "bad" : "" }),
      statTile({ label: "Sources writing", value: fmt.int(writing), delta: [stopped && `${fmt.int(stopped)} stopped`, noData && `${fmt.int(noData)} set up, no data`].filter(Boolean).join(" · ") || "none stopped", deltaCls: stopped ? "bad" : "" }),
      statTile({ label: "Ingested, 24 hours", value: `${gbText(sum("gb1d"))} GB`, delta: `${gbText(sum("gb7d"))} GB in 7 days` }),
    ];
    if (d.rules.length) tiles.push(statTile({ label: "Log alerts with data", value: `${fmt.int(d.rules.length - badRules)} / ${fmt.int(d.rules.length)}`, delta: badRules ? `${fmt.int(badRules)} read a table with no data` : "every table checked gets data", deltaCls: badRules ? "bad" : "good" }));
    return tiles.join("");
  }

  function page(all, t) {
    const v = viewOf(t);
    if (v === "workspaces") return workspaces(t);
    if (v === "sources") return sources(t);
    if (v === "alerts") return alerts(t);
    return null;
  }

  VIEWS[ID] = { stats, extra, page, showKinds: (t) => viewOf(t) === "findings", body: genericBody };
})();
