// Log Analytics: what writes to each workspace, and do the log alerts read the tables the data lands in?
// Per workspace two halves: what is set up to send there (diagnostic settings, as the Diagnostic settings scan saved
// them; data collection rules; workspace-based Application Insights; AKS Container insights; flow log traffic
// analytics; activity log exports) and what really wrote there in the last 7 days (one query per workspace: rows, GB
// and the last record per resource and table). Findings: a resource that wrote steadily and then stopped, a resource
// set up to send that sent nothing in 7 days, a sudden jump in ingestion, a workspace that got no data at all, and a
// log alert rule whose query reads a table that got no data in the workspaces it reads. The last one catches the
// AzureDiagnostics against resource-specific tables mix-up: a diagnostic setting writes either to the shared
// AzureDiagnostics table ("Azure diagnostics" mode) or to one table per log category ("Resource specific", for
// example AZFWNetworkRule); an alert written for the other mode never fires.
// VMs, Arc servers and scale sets are listed but not judged here: the Azure Monitor scan checks their agent and
// heartbeat. Reader is enough for the setup; the data query needs Reader or Log Analytics Reader on the workspaces.
const settings = require("../settings");
const store = require("../findingsStore");
const tenants = require("../tenants");
const tenantContext = require("../tenantContext");
const { resourceGraphQuery, logAnalyticsQuery } = require("../armClient");
const { numberSetting, mapLimit, runChecks, itemErrors, nameOf } = require("./util");

const TOOL_ID = "log-analytics";
const INVENTORY_KEY = "log-analytics/inventory.json";
// Saved by the Diagnostic settings scan (src/tools/diagnosticSettings.js) in the same tenant.
const DIAGNOSTICS_KEY = "diagnostic-settings/workspaces.json";
const WINDOW_DAYS = 7;
const CONCURRENCY = 4;
const MAX_WORKSPACES = 50;
const MAX_SOURCES = 5000; // rows saved for the Sources tab, biggest first
const MIN_STEADY_DAYS = 3; // days with data before "stopped" is judged
const SPIKE_FACTOR = 3;

const silentHours = () => numberSetting("LOG_ANALYTICS_SILENT_HOURS", 24, { min: 1, max: 144 });
const spikeGb = () => numberSetting("LOG_ANALYTICS_SPIKE_GB", 1, { min: 0, max: 100000 });

const low = (s) => String(s || "").toLowerCase();
const arr = (x) => (Array.isArray(x) ? x : x ? [x] : []);
const subOf = (id) => (low(id).match(/^\/subscriptions\/([^/]+)/) || [])[1] || "";
const rgOf = (id) => (String(id || "").match(/\/resourcegroups\/([^/]+)/i) || [])[1] || null;
const typeOf = (id) => {
  const p = low(id).split("/");
  const i = p.indexOf("providers");
  if (i < 0 || p.length < i + 4) return "";
  const out = [p[i + 1], p[i + 2]];
  for (let j = i + 4; j + 1 < p.length; j += 2) out.push(p[j]);
  return out.join("/");
};
const GB = 1e9;
const round = (n, d = 3) => Math.round(n * 10 ** d) / 10 ** d;

// One resource ID for both halves: lower case, no trailing slash, and storage logs (set on blob, file, queue and
// table services) counted on the storage account.
function resourceKey(id) {
  let s = low(id).trim();
  while (s.endsWith("/")) s = s.slice(0, -1);
  return s.replace(/\/(blob|file|queue|table)services\/default$/, "");
}

const MACHINE_TYPES = new Set(["microsoft.compute/virtualmachines", "microsoft.hybridcompute/machines", "microsoft.compute/virtualmachinescalesets"]);
// How a source is set up; only these are judged as "sent nothing" (machines are the Azure Monitor scan's, and flow
// logs and the activity log do not carry the resource on their records).
const JUDGED_VIA = new Set(["diagnostic", "appinsights", "containerinsights"]);
const VIA_LABEL = {
  diagnostic: "Diagnostic setting",
  dcr: "Data collection rule",
  appinsights: "Application Insights",
  containerinsights: "Container insights",
  trafficanalytics: "Traffic analytics",
  activitylog: "Activity log export",
};

/* ---------- KQL: the tables a query reads ---------- */

// Words that start a statement or a union/join argument without naming a table.
const NOT_TABLES = new Set([
  "let", "set", "declare", "alias", "pattern", "restrict", "print", "datatable", "range", "search", "find", "evaluate",
  "externaldata", "external_data", "materialize", "view", "toscalar", "union", "join", "lookup", "kind", "withsource",
  "isfuzzy", "true", "false", "inner", "outer", "leftouter", "rightouter", "fullouter", "leftanti", "rightanti",
  "leftsemi", "rightsemi", "innerunique", "anti", "semi", "hint", "materialized_view", "cluster", "database",
]);
const IDENT = "[A-Za-z_][A-Za-z0-9_]*";

// The tables a log alert query reads, best effort: the first word of each statement, the arguments of union, and
// what join and lookup take. Comments and strings are dropped first; names from let statements are left out (their
// bodies are read). crossResource: the query uses workspace(), app() or resource(), so the tables may live elsewhere.
function queryTables(query) {
  let q = String(query || "");
  const crossResource = /\b(workspace|app|resource|adx|cluster)\s*\(/i.test(q.replace(/"[^"]*"|'[^']*'/g, '""'));
  q = q
    .replace(/\[\s*(?:'([^']*)'|"([^"]*)")\s*\]/g, (_, a, b) => (/^\w+$/.test(a || b || "") ? a || b : " ")) // ['Table']
    .replace(/\/\/[^\n]*/g, " ")
    .replace(/@?"(?:[^"\\\n]|\\.)*"|@?'(?:[^'\\\n]|\\.)*'/g, '""');
  const lets = new Set();
  const found = new Set();
  const take = (name) => {
    if (name && !NOT_TABLES.has(low(name))) found.add(name);
  };
  for (let stmt of q.split(";")) {
    stmt = stmt.trim();
    if (!stmt) continue;
    const let_ = stmt.match(new RegExp(`^let\\s+(${IDENT})\\s*=\\s*([\\s\\S]*)$`, "i"));
    if (let_) {
      lets.add(low(let_[1]));
      stmt = let_[2].trim();
      // A function (let f = (x: int) { ... }) or a scalar: only tables inside braces or after a pipe-free start count.
      if (/^\(/.test(stmt) && /\)\s*\{/.test(stmt)) stmt = stmt.slice(stmt.indexOf("{") + 1).replace(/\}\s*$/, "");
    }
    const first = stmt.match(new RegExp(`^\\(*\\s*(${IDENT})\\s*(\\||$|\\))`));
    if (first) take(first[1]);
    for (const m of stmt.matchAll(new RegExp(`\\bunion\\b((?:\\s+${IDENT}\\s*=\\s*${IDENT})*)\\s*([^|]*)`, "gi"))) {
      for (const part of m[2].split(",")) {
        const t = part.trim().match(new RegExp(`^\\(*\\s*(${IDENT})\\s*(\\||$|\\)|,)`));
        if (t) take(t[1]);
      }
    }
    for (const m of stmt.matchAll(new RegExp(`\\b(?:join|lookup)\\b(?:\\s+(?:kind|hint\\.\\w+)\\s*=\\s*${IDENT})*\\s*\\(?\\s*(${IDENT})\\s*(\\||\\)|\\bon\\b)`, "gi"))) take(m[1]);
  }
  return { tables: [...found].filter((t) => !lets.has(low(t))), crossResource };
}

/* ---------- the setup: what is meant to send where ---------- */

// Sources from the saved diagnostic settings, the Resource Graph rows and the data collection rules.
// Returns [{ resourceId, workspaceId, via, detail, mode }] with lower-case IDs.
function configuredSources({ diagnostics = null, dcras = [], dcrs = [], components = [], clusters = [], flowLogs = [] }) {
  const out = [];
  const add = (resourceId, workspaceId, via, detail, mode = null) => {
    if (resourceId && workspaceId) out.push({ resourceId: resourceKey(resourceId), workspaceId: resourceKey(workspaceId), via, detail, mode });
  };
  for (const r of (diagnostics && diagnostics.resources) || []) {
    for (const s of arr(r.settings)) if (s.workspaceId && s.logs) add(r.id, s.workspaceId, "diagnostic", s.name, s.mode || null);
  }
  for (const a of (diagnostics && diagnostics.activityLog) || []) {
    for (const s of arr(a.settings)) if (s.workspaceId && s.logs) add(`/subscriptions/${a.subscriptionId}`, s.workspaceId, "activitylog", s.name);
  }
  const dcrById = new Map(dcrs.map((d) => [low(d.id), d]));
  for (const a of dcras) {
    const d = dcrById.get(low(a.ruleId));
    if (d) for (const w of d.workspaces) add(a.resourceId, w, "dcr", d.name);
  }
  for (const c of components) add(c.id, c.workspaceId, "appinsights", c.name);
  for (const c of clusters) add(c.id, c.workspaceId, "containerinsights", "omsagent add-on");
  for (const f of flowLogs) add(f.target, f.workspaceId, "trafficanalytics", f.name);
  return out;
}

/* ---------- the data: what really wrote where ---------- */

// find, not union *: when a column has different types in different tables (a custom table with _ResourceId as
// dynamic, or _BilledSize as long), union * splits it into _ResourceId_string, _ResourceId_dynamic and the query
// fails with a SemanticError. find with a typed project merges them, the form Microsoft documents for this.
const DATA_QUERY = `find withsource=TableName where TimeGenerated > ago(${WINDOW_DAYS}d)
    project TimeGenerated:datetime, _ResourceId:string, _BilledSize:real
| summarize rows = count(), bytes = sum(_BilledSize), bytes1d = sumif(_BilledSize, TimeGenerated > ago(1d)),
    ['last'] = max(TimeGenerated), days = dcount(bin(TimeGenerated, 1d)) by rid = tolower(_ResourceId), TableName`;

// The rows of a Logs Query API answer as objects.
function tableRows(data) {
  const t = ((data && data.tables) || [])[0] || { columns: [], rows: [] };
  const cols = t.columns.map((c) => c.name);
  return (t.rows || []).map((r) => Object.fromEntries(cols.map((c, i) => [c, r[i]])));
}

// One workspace's data rows grouped per resource (a record with no resource goes under its table, as "table:Name").
// rows: [{ rid, TableName, rows, bytes, bytes1d, last, days }].
function groupData(rows) {
  const by = new Map();
  const tables = new Map();
  for (const r of rows) {
    const table = String(r.TableName || "");
    const rid = r.rid ? resourceKey(r.rid) : `table:${table}`;
    if (!by.has(rid)) by.set(rid, { rid, tables: [], rows: 0, bytes: 0, bytes1d: 0, last: null, days: 0 });
    const s = by.get(rid);
    s.tables.push(table);
    s.rows += Number(r.rows) || 0;
    s.bytes += Number(r.bytes) || 0;
    s.bytes1d += Number(r.bytes1d) || 0;
    if (r.last && (!s.last || r.last > s.last)) s.last = r.last;
    s.days = Math.max(s.days, Number(r.days) || 0);
    if (!tables.has(table)) tables.set(table, { name: table, rows: 0, bytes: 0, last: null, rids: new Set() });
    const t = tables.get(table);
    t.rows += Number(r.rows) || 0;
    t.bytes += Number(r.bytes) || 0;
    if (r.last && (!t.last || r.last > t.last)) t.last = r.last;
    if (r.rid) t.rids.add(resourceKey(r.rid));
  }
  return { sources: by, tables };
}

/* ---------- judging ---------- */

// All the sources of the tenant, one row per resource and workspace, with their status, and the findings about them.
// config: configuredSources(); data: Map(workspaceId -> groupData() or null when the workspace could not be read);
// workspaces: [{ id, name, resourceGroup, subscriptionId }]; resources: Map(resource id -> { name, type, resourceGroup,
// subscriptionId }) of what exists.
function judgeSources({ config, data, workspaces, resources, hours, spikeMinGb, now = Date.now() }) {
  const wsById = new Map(workspaces.map((w) => [resourceKey(w.id), w]));
  const rows = new Map(); // `${rid}|${ws}` -> row
  const row = (rid, ws) => {
    const k = `${rid}|${ws}`;
    if (!rows.has(k)) {
      const isTable = rid.startsWith("table:");
      const res = resources.get(rid);
      rows.set(k, {
        resourceId: isTable ? null : rid,
        name: isTable ? rid.slice(6) : (res && res.name) || nameOf(rid),
        type: isTable ? "table" : (res && res.type) || typeOf(rid) || (/^\/subscriptions\/[^/]+$/.test(rid) ? "subscription" : ""),
        resourceGroup: isTable ? null : (res && res.resourceGroup) || rgOf(rid),
        subscriptionId: isTable ? (wsById.get(ws) || {}).subscriptionId || null : (res && res.subscriptionId) || subOf(rid) || null,
        exists: isTable || /^\/subscriptions\/[^/]+$/.test(rid) ? true : resources.has(rid),
        workspaceId: ws,
        workspace: (wsById.get(ws) || {}).name || nameOf(ws),
        via: [],
        mode: null,
        tables: [],
        gb1d: 0,
        gb7d: 0,
        last: null,
        days: 0,
        status: "configured",
      });
    }
    return rows.get(k);
  };
  for (const c of config) {
    const r = row(c.resourceId, c.workspaceId);
    if (!r.via.some((v) => v.via === c.via && v.detail === c.detail)) r.via.push({ via: c.via, detail: c.detail });
    if (c.mode && !r.mode) r.mode = c.mode === "Dedicated" ? "Resource specific" : "Azure diagnostics";
  }
  for (const [ws, d] of data) {
    if (!d) continue;
    for (const s of d.sources.values()) {
      const r = row(s.rid, ws);
      r.tables = [...new Set(s.tables)].sort();
      r.gb1d = round(s.bytes1d / GB);
      r.gb7d = round(s.bytes / GB);
      r.last = s.last;
      r.days = s.days;
      r._bytes = s.bytes;
      r._bytes1d = s.bytes1d;
    }
  }
  // The activity log export: AzureActivity records carry the changed resource, so the subscription counts as
  // writing when any record under it reached the workspace.
  for (const r of rows.values()) {
    if (!r.via.some((v) => v.via === "activitylog") || r.last) continue;
    const d = data.get(r.workspaceId);
    const t = d && d.tables.get("AzureActivity");
    if (t && [...t.rids].some((x) => x.startsWith(`${r.resourceId}/`))) {
      r.tables = ["AzureActivity"];
      r.last = t.last;
    }
  }
  const findings = [];
  for (const r of rows.values()) {
    const read = data.get(r.workspaceId);
    // Mode as the data shows it, else as the setting says.
    if (r.tables.includes("AzureDiagnostics")) r.mode = r.tables.length > 1 && r.mode === "Resource specific" ? "Both" : "Azure diagnostics";
    else if (r.tables.length && r.via.some((v) => v.via === "diagnostic")) r.mode = "Resource specific";
    if (read === undefined || read === null) {
      r.status = r.via.length ? "not read" : "configured";
      continue;
    }
    const machine = MACHINE_TYPES.has(r.type);
    const base = {
      id: `${r.resourceId || `/tables/${r.name}`}#log-source/${r.workspaceId}`,
      name: r.name,
      resourceGroup: r.resourceGroup,
      subscriptionId: r.subscriptionId,
      workspace: r.workspace,
    };
    if (!r.last) {
      r.status = r.via.some((v) => v.via === "trafficanalytics") && r.via.length === 1 ? "not matched" : "no data";
      if (r.exists && !machine && r.via.some((v) => JUDGED_VIA.has(v.via))) {
        const how = r.via.filter((v) => JUDGED_VIA.has(v.via)).map((v) => `${VIA_LABEL[v.via]} ${v.detail}`).join(", ");
        findings.push({ ...base, kind: "log-source-no-data", detail: `${r.type ? r.type.split("/").slice(1).join("/") + ": " : ""}set up to send logs to ${r.workspace} (${how}), but nothing from it reached the workspace in ${WINDOW_DAYS} days. A resource with no traffic writes nothing; otherwise the setting, its log categories or the workspace's access are wrong` });
      }
      continue;
    }
    const age = (now - Date.parse(r.last)) / 3600000;
    r.status = age <= hours ? "writing" : r.days >= MIN_STEADY_DAYS ? "stopped" : "quiet";
    if (r.status === "stopped" && r.exists && !machine) {
      findings.push({ ...base, kind: "log-source-stopped", detail: `Wrote to ${r.workspace} on ${r.days} of the last ${WINDOW_DAYS} days (${r.tables.slice(0, 4).join(", ")}${r.tables.length > 4 ? ", …" : ""}), but nothing since ${r.last.slice(0, 16).replace("T", " ")} UTC` });
    }
    if (!r.exists) r.status = "deleted";
    // A jump: the last 24 hours against the average day before, once there is a history to compare with.
    const prior = r.days > 1 ? (r._bytes - r._bytes1d) / (r.days - 1) : 0;
    if (r.days >= MIN_STEADY_DAYS + 1 && r._bytes1d / GB >= spikeMinGb && prior > 0 && r._bytes1d >= SPIKE_FACTOR * prior) {
      findings.push({ ...base, kind: "log-ingest-spike", gb1d: r.gb1d, detail: `Sent ${r.gb1d} GB to ${r.workspace} in the last 24 hours, ${Math.round(r._bytes1d / prior)} times its daily average of ${round(prior / GB, 2)} GB (${r.tables.slice(0, 4).join(", ")}). Ingestion is billed per GB` });
    }
  }
  const list = [...rows.values()].map(({ _bytes, _bytes1d, ...r }) => r);
  return { sources: list, findings };
}

// Workspaces that were read and got nothing at all in the window.
function emptyWorkspaceFindings(workspaces, data) {
  return workspaces
    .filter((w) => {
      const d = data.get(resourceKey(w.id));
      return d && !d.tables.size;
    })
    .map((w) => ({ kind: "workspace-no-data", id: `${w.id}#log-analytics`, name: w.name, resourceGroup: w.resourceGroup, subscriptionId: w.subscriptionId, detail: `No data reached this workspace in ${WINDOW_DAYS} days: nothing sends to it any more, or what should send to it is broken. Delete it when it is no longer needed` }));
}

// Log alert rules against the tables their queries read. rules: [{ id, name, resourceGroup, subscriptionId, enabled,
// scopes, queries }]; sources: judgeSources().sources; data as in judgeSources. A rule's workspaces are those it is
// scoped to, or for a rule on a resource, resource group or subscription the workspaces its resources write to.
function judgeAlertTables({ rules, sources, data, workspaces }) {
  const wsByKey = new Map(workspaces.map((w) => [resourceKey(w.id), w]));
  const findings = [];
  const out = [];
  for (const r of rules) {
    if (!r.enabled) continue;
    const parsed = r.queries.map(queryTables);
    const tables = [...new Set(parsed.flatMap((p) => p.tables))];
    const crossResource = parsed.some((p) => p.crossResource);
    const scopes = r.scopes.map(resourceKey);
    const wsKeys = new Set();
    for (const s of scopes) {
      if (wsByKey.has(s)) wsKeys.add(s);
      else if (/\/providers\/microsoft\.operationalinsights\/workspaces\/[^/]+$/.test(s)) wsKeys.add(s); // not found: judged unread
      else for (const src of sources) if (src.resourceId && (src.resourceId === s || src.resourceId.startsWith(`${s}/`)) && src.last) wsKeys.add(src.workspaceId);
    }
    const read = [...wsKeys].filter((w) => data.get(w));
    const info = { id: r.id, name: r.name, resourceGroup: r.resourceGroup, subscriptionId: r.subscriptionId, workspaces: [...wsKeys].map((w) => (wsByKey.get(w) || {}).name || nameOf(w)), tables: [], crossResource };
    out.push(info);
    if (!read.length || crossResource) {
      info.tables = tables.map((t) => ({ name: t, status: "not checked" }));
      continue;
    }
    const resourceScoped = scopes.filter((s) => !wsByKey.has(s) && !/\/microsoft\.operationalinsights\/workspaces\//.test(s));
    const inScope = (rid) => !resourceScoped.length || resourceScoped.some((s) => rid === s || rid.startsWith(`${s}/`));
    const missing = [];
    for (const t of tables) {
      const has = read.some((w) => {
        const tb = data.get(w).tables.get(t) || [...data.get(w).tables.values()].find((x) => low(x.name) === low(t));
        return tb && (!resourceScoped.length || [...tb.rids].some(inScope));
      });
      info.tables.push({ name: t, status: has ? "data" : "no data" });
      if (!has) missing.push(t);
    }
    if (!missing.length) continue;
    const names = read.map((w) => (wsByKey.get(w) || {}).name || nameOf(w));
    // What the data does land in, to point at the likely mix-up.
    const writers = (pred) => [...new Set(read.flatMap((w) => [...data.get(w).tables.values()].filter(pred).flatMap((tb) => [...tb.rids].filter(inScope).map(typeOf))).filter(Boolean))];
    let hint = "";
    if (missing.some((t) => t === "AzureDiagnostics")) {
      const dedicated = sources.filter((s) => read.includes(s.workspaceId) && s.resourceId && inScope(s.resourceId) && s.mode === "Resource specific");
      const tbls = [...new Set(dedicated.flatMap((s) => s.tables))].slice(0, 5);
      hint = dedicated.length
        ? ` The diagnostic settings there write to resource-specific tables (${tbls.join(", ")}) instead: rewrite the query for those tables, or switch the settings to Azure diagnostics`
        : " No diagnostic setting writes to AzureDiagnostics there (settings in Resource specific mode write to their own tables)";
    } else {
      const legacy = writers((tb) => tb.name === "AzureDiagnostics");
      if (legacy.length) hint = ` AzureDiagnostics does get data there (${legacy.slice(0, 3).map((x) => x.split("/").slice(1).join("/")).join(", ")}): a diagnostic setting in Azure diagnostics mode does not fill resource-specific tables. Switch the setting to Resource specific, or query AzureDiagnostics`;
    }
    findings.push({
      kind: "alert-table-no-data",
      id: `${r.id}#log-tables`,
      name: r.name,
      resourceGroup: r.resourceGroup,
      subscriptionId: r.subscriptionId,
      detail: `Log alert query reads ${missing.join(", ")}, but no record reached ${missing.length === 1 ? "that table" : "those tables"} in ${names.join(", ")}${resourceScoped.length ? " from the resources in its scope" : ""} in ${WINDOW_DAYS} days, so it cannot fire.${hint}`,
    });
  }
  return { rules: out, findings };
}

// The Workspaces tab: one row per workspace with its totals.
function workspaceRows(workspaces, data, sources, errors) {
  return workspaces.map((w) => {
    const k = resourceKey(w.id);
    const d = data.get(k);
    const mine = sources.filter((s) => s.workspaceId === k);
    const tables = d ? [...d.tables.values()].sort((a, b) => b.bytes - a.bytes) : [];
    const last = tables.reduce((m, t) => (t.last && (!m || t.last > m) ? t.last : m), null);
    return {
      id: w.id,
      name: w.name,
      resourceGroup: w.resourceGroup,
      subscriptionId: w.subscriptionId,
      retentionDays: w.retention || null,
      dailyCapGb: w.dailyCapGb > 0 ? w.dailyCapGb : null,
      solutions: w.solutions || [],
      read: Boolean(d),
      error: errors.get(k) || null,
      configured: mine.filter((s) => s.via.length).length,
      writing: mine.filter((s) => s.last).length,
      stopped: mine.filter((s) => s.status === "stopped").length,
      noData: mine.filter((s) => s.status === "no data").length,
      gb1d: d ? round(mine.reduce((n, s) => n + s.gb1d, 0)) : null,
      gb7d: d ? round(tables.reduce((n, t) => n + t.bytes, 0) / GB) : null,
      last,
      tables: tables.slice(0, 8).map((t) => ({ name: t.name, gb7d: round(t.bytes / GB), last: t.last })),
      tableCount: tables.length,
    };
  });
}

/* ---------- reading Azure ---------- */

const q = (query) => resourceGraphQuery(query, { toolId: TOOL_ID });

async function readSetup() {
  const [workspaces, solutions, dcras, dcrRows, components, clusters, flowLogs, rules] = await Promise.all([
    q(`Resources
      | where type =~ 'microsoft.operationalinsights/workspaces'
      | project id, name, resourceGroup, subscriptionId, customerId = tostring(properties.customerId),
        retention = toint(properties.retentionInDays), dailyCapGb = todouble(properties.workspaceCapping.dailyQuotaGb)`),
    q(`Resources
      | where type =~ 'microsoft.operationsmanagement/solutions'
      | project workspaceId = tolower(tostring(properties.workspaceResourceId)), product = tostring(plan.product), name`).catch(() => []),
    q(`InsightsResources
      | where type =~ 'microsoft.insights/datacollectionruleassociations'
      | extend ruleId = tostring(properties.dataCollectionRuleId)
      | where isnotempty(ruleId)
      | project resourceId = substring(id, 0, indexof(tolower(id), '/providers/microsoft.insights/datacollectionruleassociations')), ruleId`).catch(() => []),
    q(`Resources
      | where type =~ 'microsoft.insights/datacollectionrules'
      | project id, name, destinations = properties.destinations`),
    q(`Resources
      | where type =~ 'microsoft.insights/components'
      | extend workspaceId = tostring(properties.WorkspaceResourceId)
      | where isnotempty(workspaceId)
      | project id, name, workspaceId`),
    q(`Resources
      | where type =~ 'microsoft.containerservice/managedclusters'
      | extend workspaceId = tostring(properties.addonProfiles.omsagent.config.logAnalyticsWorkspaceResourceID), on = tobool(properties.addonProfiles.omsagent.enabled)
      | where on and isnotempty(workspaceId)
      | project id, name, workspaceId`),
    q(`Resources
      | where type =~ 'microsoft.network/networkwatchers/flowlogs'
      | extend ta = properties.flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration
      | where tobool(properties.enabled) != false and tobool(ta.enabled) and isnotempty(tostring(ta.workspaceResourceId))
      | project name, target = tostring(properties.targetResourceId), workspaceId = tostring(ta.workspaceResourceId)`),
    q(`Resources
      | where type =~ 'microsoft.insights/scheduledqueryrules'
      | where kind !~ 'LogToMetric'
      | project id, name, resourceGroup, subscriptionId, properties`),
  ]);
  const solByWs = new Map();
  for (const s of solutions) {
    const label = String(s.product || s.name || "").replace(/^OMSGallery\//i, "").replace(/\(.*\)$/, "");
    if (!s.workspaceId || !label) continue;
    if (!solByWs.has(s.workspaceId)) solByWs.set(s.workspaceId, new Set());
    solByWs.get(s.workspaceId).add(label === "SecurityInsights" ? "Sentinel" : label);
  }
  return {
    workspaces: workspaces.map((w) => ({ ...w, solutions: [...(solByWs.get(resourceKey(w.id)) || [])].sort() })),
    dcras,
    dcrs: dcrRows.map((d) => ({ id: d.id, name: d.name, workspaces: arr(d.destinations && d.destinations.logAnalytics).map((x) => x.workspaceResourceId).filter(Boolean) })),
    components,
    clusters,
    flowLogs,
    rules: rules.map(alertRuleOf),
  };
}

// A log alert rule from its Resource Graph row: on or off, scopes and query text (current and the 2018 API shape).
function alertRuleOf(r) {
  const p = r.properties || {};
  const queries = p.criteria && Array.isArray(p.criteria.allOf) ? p.criteria.allOf.map((c) => c.query).filter(Boolean) : p.source && p.source.query ? [p.source.query] : [];
  const scopes = p.scopes ? arr(p.scopes) : p.source && p.source.dataSourceId ? [p.source.dataSourceId] : [];
  return { id: r.id, name: r.name, resourceGroup: r.resourceGroup, subscriptionId: r.subscriptionId, enabled: p.enabled !== false && low(p.enabled) !== "false", scopes, queries };
}

// What exists, for the names and types of the sources seen in the data, in chunks.
async function resourcesById(ids) {
  const out = new Map();
  const list = [...new Set(ids)].filter((x) => x.startsWith("/subscriptions/") && x.includes("/providers/"));
  for (let i = 0; i < list.length; i += 200) {
    const chunk = list.slice(i, i + 200);
    const rows = await q(`Resources | where tolower(id) in (${chunk.map((x) => `'${x.replace(/'/g, "")}'`).join(", ")}) | project id = tolower(id), name, type = tolower(type), resourceGroup, subscriptionId`);
    for (const r of rows) out.set(resourceKey(r.id), r);
  }
  return out;
}

async function readData(workspaces) {
  const data = new Map();
  const errors = new Map();
  const list = workspaces.slice(0, MAX_WORKSPACES);
  const failures = await mapLimit(list, CONCURRENCY, async (w) => {
    const k = resourceKey(w.id);
    try {
      if (!w.customerId) throw new Error(`no workspace ID (customerId) for ${w.name} in Resource Graph`);
      const res = await logAnalyticsQuery(w.customerId, { query: DATA_QUERY, timespan: `P${WINDOW_DAYS}D` }, TOOL_ID);
      data.set(k, groupData(tableRows(res)));
    } catch (err) {
      data.set(k, null);
      errors.set(k, String((err && err.message) || err).slice(0, 200));
      throw err;
    }
  });
  for (const w of workspaces.slice(MAX_WORKSPACES)) data.set(resourceKey(w.id), null);
  return { data, errors, failures: failures.map((f) => ({ ...f, item: { subscriptionId: f.item.subscriptionId } })), total: list.length, capped: workspaces.length > MAX_WORKSPACES };
}

async function run() {
  const tenantKey = (tenantContext.current() && tenantContext.current().key) || tenants.HOME;
  const [setup, diagnostics] = await Promise.all([readSetup(), store.getDoc(DIAGNOSTICS_KEY, tenantKey).catch(() => null)]);
  if (!setup.workspaces.length) {
    await store.putDoc(INVENTORY_KEY, { updatedAt: new Date().toISOString(), workspaces: [], sources: [], rules: [], diagnosticsAt: (diagnostics && diagnostics.updatedAt) || null });
    return [];
  }
  const config = configuredSources({ diagnostics, ...setup });
  const read = await readData(setup.workspaces);
  const seen = [...read.data.values()].filter(Boolean).flatMap((d) => [...d.sources.keys()]);
  const resources = await resourcesById([...seen, ...config.map((c) => c.resourceId)]);
  const judged = judgeSources({ config, data: read.data, workspaces: setup.workspaces, resources, hours: silentHours(), spikeMinGb: spikeGb() });
  let alerts = { rules: [], findings: [] };
  const findings = await runChecks(TOOL_ID, {
    Sources: async () => [...judged.findings, ...emptyWorkspaceFindings(setup.workspaces, read.data), ...itemErrors(TOOL_ID, "workspaces", "workspaces (data query; needs Reader or Log Analytics Reader)", read.failures, read.total)],
    "Alert tables": async () => {
      alerts = judgeAlertTables({ rules: setup.rules, sources: judged.sources, data: read.data, workspaces: setup.workspaces });
      return alerts.findings;
    },
  });
  const sources = judged.sources.sort((a, b) => b.gb7d - a.gb7d || String(a.name).localeCompare(String(b.name)));
  await store.putDoc(INVENTORY_KEY, {
    updatedAt: new Date().toISOString(),
    windowDays: WINDOW_DAYS,
    diagnosticsAt: (diagnostics && diagnostics.updatedAt) || null,
    capped: read.capped,
    workspaces: workspaceRows(setup.workspaces, read.data, judged.sources, read.errors),
    sources: sources.slice(0, MAX_SOURCES),
    sourcesTotal: sources.length,
    rules: alerts.rules,
  });
  return findings;
}

/* ---------- read route ---------- */

async function inventory(keys) {
  const out = { updatedAt: null, workspaces: [], sources: [], rules: [], sourcesTotal: 0, noDiagnostics: [], failures: [] };
  for (const k of keys) {
    let doc;
    try {
      doc = await store.getDoc(INVENTORY_KEY, k);
    } catch (err) {
      out.failures.push({ tenant: k, error: `could not read the inventory: ${err.message}` });
      continue;
    }
    if (!doc) continue;
    if (doc.updatedAt && (!out.updatedAt || doc.updatedAt > out.updatedAt)) out.updatedAt = doc.updatedAt;
    const tag = (x) => ({ ...x, ...(k !== tenants.HOME && { tenant: k }) });
    out.workspaces.push(...(doc.workspaces || []).map(tag));
    out.sources.push(...(doc.sources || []).map(tag));
    out.rules.push(...(doc.rules || []).map(tag));
    out.sourcesTotal += doc.sourcesTotal || (doc.sources || []).length;
    if (!doc.diagnosticsAt && (doc.workspaces || []).length) out.noDiagnostics.push(tenants.nameOf(k));
  }
  return out;
}

function registerRoutes(app, { readKeys, decorate }) {
  app.get("/api/log-analytics", async (req, res) => {
    try {
      const inv = await inventory(readKeys(req));
      await decorate(TOOL_ID, [...inv.workspaces, ...inv.sources, ...inv.rules]);
      res.json({ ...inv, silentHours: silentHours(), windowDays: WINDOW_DAYS });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });
}

module.exports = {
  id: TOOL_ID,
  label: "Log Analytics",
  schedule: "10 5 * * *", // daily at 05:10, after Diagnostic settings (04:30) saved its list
  run,
  registerRoutes,
  _test: { queryTables, configuredSources, groupData, judgeSources, judgeAlertTables, emptyWorkspaceFindings, workspaceRows, resourceKey, alertRuleOf, typeOf, tableRows },
};
