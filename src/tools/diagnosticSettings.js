// Resources that keep no logs: no diagnostic setting sends their logs
// anywhere, settings that send to a workspace, storage account or event hub
// that was deleted, settings that send metrics but no log category, and
// subscriptions whose activity log is not exported (Azure keeps it 90 days
// only). Flow logs: NSG flow logs (retiring), flow logs whose storage account
// was deleted, and VNets with no flow log at all. Log Analytics workspaces
// that keep logs under 90 days. Key Vaults are left to the Key Vault scan.
// Reader is enough. Every setting that sends logs to a workspace is also saved (diagnostic-settings/workspaces.json)
// for the Log Analytics scan, which shows per workspace what sends to it.
const settings = require("../settings");
const store = require("../findingsStore");
const { resourceGraphQuery, armGet, subscriptionIdsToScan } = require("../armClient");
const { mapLimit, runChecks, itemErrors, scanError } = require("./util");

const TOOL_ID = "diagnostic-settings";
const CONCURRENCY = 8;
const MAX_RESOURCES = 1500;
const API = "api-version=2021-05-01-preview";
const MIN_RETENTION_DAYS = 90;
const WORKSPACES_KEY = "diagnostic-settings/workspaces.json";

// The settings of one resource or subscription that send logs to a workspace, as the Log Analytics scan reads them:
// [{ name, workspaceId, mode ("Dedicated" = resource-specific tables, else AzureDiagnostics), logs: true }].
function workspaceSettings(list) {
  return list
    .filter((s) => (s.properties || {}).workspaceId && enabledLogs(s).length)
    .map((s) => ({ name: s.name, workspaceId: s.properties.workspaceId, mode: s.properties.logAnalyticsDestinationType || null, logs: true }));
}

const DEFAULT_TYPES = [
  "microsoft.containerservice/managedclusters",
  "microsoft.network/applicationgateways",
  "microsoft.network/azurefirewalls",
  "microsoft.network/frontdoors",
  "microsoft.cdn/profiles",
  "microsoft.apimanagement/service",
  "microsoft.recoveryservices/vaults",
  "microsoft.eventhub/namespaces",
  "microsoft.servicebus/namespaces",
  "microsoft.sql/servers/databases",
  "microsoft.storage/storageaccounts",
];

function resourceTypes() {
  const raw = String(settings.get("DIAGNOSTICS_RESOURCE_TYPES") || "").trim();
  if (!raw) return DEFAULT_TYPES;
  return raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((t) => /^[a-z0-9.]+\/[a-z0-9/]+$/.test(t) && t !== "microsoft.keyvault/vaults");
}

// Storage logs are set on each service, not the account: blob is the one
// that matters most.
const settingsTarget = (r) => (r.type === "microsoft.storage/storageaccounts" ? `${r.id}/blobServices/default` : r.id);

// Where settings may send logs, as lower-case resource IDs, and the subscriptions scanned. A destination in a
// subscription that is not scanned cannot be judged and counts as present.
async function destinations() {
  const [rows, subs] = await Promise.all([
    resourceGraphQuery(
      `Resources
      | where type in~ ('microsoft.operationalinsights/workspaces', 'microsoft.storage/storageaccounts', 'microsoft.eventhub/namespaces')
      | project id = tolower(id)`,
      { toolId: TOOL_ID }
    ),
    subscriptionIdsToScan(TOOL_ID),
  ]);
  return { ids: new Set(rows.map((r) => r.id)), subs: new Set(subs.map((s) => String(s).toLowerCase())) };
}

const DEST_FIELDS = [
  ["workspaceId", "workspace"],
  ["storageAccountId", "storage account"],
  ["eventHubAuthorizationRuleId", "event hub namespace"],
];

// The destinations of one setting that no longer exist: [{ what, id }].
function missingDestinations(setting, dest) {
  const p = setting.properties || {};
  const out = [];
  for (const [field, what] of DEST_FIELDS) {
    let id = String(p[field] || "").toLowerCase();
    if (!id) continue;
    if (field === "eventHubAuthorizationRuleId") id = id.replace(/\/authorizationrules\/[^/]+$/, "");
    const sub = (id.match(/^\/subscriptions\/([^/]+)/) || [])[1];
    if (sub && dest.subs.has(sub) && !dest.ids.has(id)) out.push({ what, id: p[field] });
  }
  return out;
}

const hasDestination = (setting) => DEST_FIELDS.some(([f]) => (setting.properties || {})[f]) || Boolean((setting.properties || {}).marketplacePartnerId);
const enabledLogs = (setting) => ((setting.properties || {}).logs || []).filter((l) => l.enabled);
const enabledMetrics = (setting) => ((setting.properties || {}).metrics || []).filter((m) => m.enabled);

// What is wrong with a resource's settings: null when fine, else { kind, detail }.
function judgeSettings(list, dest) {
  const broken = [];
  for (const s of list) for (const m of missingDestinations(s, dest)) broken.push(`${s.name}: ${m.what} ${m.id.split("/").pop()} was deleted`);
  // A setting only counts as keeping logs when it has an enabled log category and a destination that still exists.
  const working = list.filter((s) => hasDestination(s) && !missingDestinations(s, dest).length);
  if (broken.length && !working.some((s) => enabledLogs(s).length)) {
    return { kind: "diagnostic-destination-missing", detail: `Logs go nowhere: ${broken.join("; ")}` };
  }
  if (!working.some((s) => enabledLogs(s).length)) {
    const metrics = list.some((s) => enabledMetrics(s).length);
    return { kind: "diagnostic-no-logs", detail: `${list.length} diagnostic setting${list.length === 1 ? "" : "s"} (${list.map((s) => s.name).join(", ")}) ${metrics ? "send metrics only" : "send nothing"}: no log category is enabled` };
  }
  if (broken.length) return { kind: "diagnostic-destination-missing", detail: `A destination was deleted (other settings still keep logs): ${broken.join("; ")}` };
  return null;
}

async function resourceFindings(dest, saved = { resources: [] }) {
  const types = resourceTypes();
  if (!types.length) return [];
  const rows = await resourceGraphQuery(
    `Resources
    | where type in~ (${types.map((t) => `'${t}'`).join(", ")})
    | where not(type =~ 'microsoft.sql/servers/databases' and name =~ 'master')
    | project id, name, type = tolower(type), resourceGroup, subscriptionId`,
    { toolId: TOOL_ID }
  );
  const findings = [];
  const checked = rows.slice(0, MAX_RESOURCES);
  const failures = await mapLimit(checked, CONCURRENCY, async (r) => {
    const data = await armGet(`https://management.azure.com${settingsTarget(r)}/providers/Microsoft.Insights/diagnosticSettings?${API}`, TOOL_ID);
    const list = data.value || [];
    const ws = workspaceSettings(list);
    if (ws.length) saved.resources.push({ id: r.id, type: r.type, settings: ws });
    if (list.length) {
      const bad = judgeSettings(list, dest);
      if (bad) findings.push({ kind: bad.kind, id: `${r.id}#diagnostics`, name: r.name, resourceGroup: r.resourceGroup, subscriptionId: r.subscriptionId, detail: `${r.type.split("/").slice(1).join("/")}: ${bad.detail}` });
      return;
    }
    findings.push({
      kind: "no-diagnostic-setting",
      id: `${r.id}#diagnostics`,
      name: r.name,
      resourceGroup: r.resourceGroup,
      subscriptionId: r.subscriptionId,
      detail: `${r.type.split("/").slice(1).join("/")}: no diagnostic setting, so its logs go nowhere${r.type === "microsoft.storage/storageaccounts" ? " (checked the blob service)" : ""}`,
    });
  });
  if (rows.length > MAX_RESOURCES) findings.push(scanError(TOOL_ID, "resources-cap", `Checked ${MAX_RESOURCES} of ${rows.length} resources`, "Narrow DIAGNOSTICS_RESOURCE_TYPES to check the rest"));
  return [...findings, ...itemErrors(TOOL_ID, "resources", "resources", failures, checked.length)];
}

async function activityLogFindings(dest, saved = { activityLog: [] }) {
  const subs = await subscriptionIdsToScan(TOOL_ID);
  const findings = [];
  const failures = await mapLimit(subs, CONCURRENCY, async (sub) => {
    const data = await armGet(`https://management.azure.com/subscriptions/${sub}/providers/Microsoft.Insights/diagnosticSettings?${API}`, TOOL_ID);
    const list = data.value || [];
    const ws = workspaceSettings(list);
    if (ws.length) saved.activityLog.push({ subscriptionId: sub, settings: ws });
    if (list.length) {
      const bad = judgeSettings(list, dest);
      if (bad) findings.push({ kind: bad.kind === "diagnostic-no-logs" ? "activity-log-not-exported" : bad.kind, id: `/subscriptions/${sub}#activity-log`, name: "Activity log", subscriptionId: sub, detail: `Activity log: ${bad.detail}` });
      return;
    }
    findings.push({
      kind: "activity-log-not-exported",
      id: `/subscriptions/${sub}#activity-log`,
      name: "Activity log",
      subscriptionId: sub,
      detail: "The subscription's activity log (who changed what) is not sent to a workspace or storage; Azure keeps it 90 days",
    });
  });
  return [...findings, ...itemErrors(TOOL_ID, "subscriptions", "subscriptions", failures.map((f) => ({ ...f, item: { subscriptionId: f.item } })), subs.length)];
}

// NSG flow logs: no new ones since 30 June 2025, and they stop on 30 September 2027.
const NSG_FLOW_LOGS_END = "30 September 2027";
const flowLogsWanted = () => String(settings.get("FLOW_LOGS_REQUIRED") || "on").trim().toLowerCase() !== "off";

// logs: [{ id, name, target, enabled, storageId, resourceGroup, subscriptionId }], vnets: [{ id, name, resourceGroup,
// subscriptionId, subnets: [subnet id], nsgs: [NSG id on its subnets] }]; IDs lower-case.
function judgeFlowLogs(logs, vnets, dest, { requireVnet = true } = {}) {
  const findings = [];
  const covered = new Set(); // VNets, subnets and NSGs with an enabled flow log
  for (const l of logs) {
    const target = l.target.split("/").pop();
    const base = { id: `${l.id}#flow-log`, name: l.name, resourceGroup: l.resourceGroup, subscriptionId: l.subscriptionId };
    const storageSub = (l.storageId.match(/^\/subscriptions\/([^/]+)/) || [])[1];
    if (l.enabled && l.storageId && storageSub && dest.subs.has(storageSub) && !dest.ids.has(l.storageId)) {
      findings.push({ ...base, kind: "flow-log-storage-missing", detail: `Flow log for ${target} writes to storage account ${l.storageId.split("/").pop()}, which was deleted, so nothing is kept` });
      continue;
    }
    if (l.enabled) covered.add(l.target);
    if (/\/microsoft\.network\/networksecuritygroups\//.test(l.target)) {
      findings.push({ ...base, kind: "nsg-flow-log", detail: `NSG flow log for ${target}${l.enabled ? "" : " (disabled)"}. NSG flow logs stop on ${NSG_FLOW_LOGS_END}: replace it with a VNet flow log on the VNet or subnet` });
    }
  }
  if (!requireVnet) return findings;
  for (const v of vnets) {
    if ([v.id, ...v.subnets, ...v.nsgs].some((id) => covered.has(id))) continue;
    findings.push({
      kind: "vnet-no-flow-log",
      id: `${v.id}#flow-log`,
      name: v.name,
      resourceGroup: v.resourceGroup,
      subscriptionId: v.subscriptionId,
      detail: "No flow log on this VNet, its subnets or their NSGs, so there is no record of which addresses talked to what. Add a VNet flow log (Network Watcher, Flow logs)",
    });
  }
  return findings;
}

async function flowLogFindings(dest) {
  const requireVnet = flowLogsWanted();
  const [logs, vnets] = await Promise.all([
    resourceGraphQuery(
      `Resources
      | where type =~ 'microsoft.network/networkwatchers/flowlogs'
      | project id, name, resourceGroup, subscriptionId, target = tolower(tostring(properties.targetResourceId)),
        enabled = tobool(properties.enabled), storageId = tolower(tostring(properties.storageId))`,
      { toolId: TOOL_ID }
    ),
    requireVnet
      ? resourceGraphQuery(
          `Resources
          | where type =~ 'microsoft.network/virtualnetworks'
          | mv-expand subnet = properties.subnets
          | summarize subnets = make_set(tolower(tostring(subnet.id))), nsgs = make_set(tolower(tostring(subnet.properties.networkSecurityGroup.id)))
            by id = tolower(id), name, resourceGroup, subscriptionId`,
          { toolId: TOOL_ID }
        )
      : [],
  ]);
  const clean = (a) => (Array.isArray(a) ? a : []).filter(Boolean);
  return judgeFlowLogs(
    logs.map((l) => ({ ...l, enabled: l.enabled !== false, storageId: l.storageId || "" })),
    vnets.map((v) => ({ ...v, subnets: clean(v.subnets), nsgs: clean(v.nsgs) })),
    dest,
    { requireVnet }
  );
}

// rows: Log Analytics workspaces with their default retention. Pure, for the tests. Per-table retention can differ;
// this looks at the workspace default only.
function judgeRetention(rows) {
  return rows
    .filter((w) => Number.isFinite(Number(w.retention)) && Number(w.retention) > 0 && Number(w.retention) < MIN_RETENTION_DAYS)
    .map((w) => ({
      kind: "workspace-short-retention",
      id: `${w.id}#retention`,
      name: w.name,
      resourceGroup: w.resourceGroup,
      subscriptionId: w.subscriptionId,
      retentionDays: Number(w.retention),
      detail: `Keeps logs ${Number(w.retention)} days by default, so an incident found later may have no logs left to look at. Many baselines ask for at least ${MIN_RETENTION_DAYS} days. Raise retention (past 31 days costs extra, 90 days are included with Sentinel) or archive older data`,
    }));
}

async function retentionFindings() {
  const rows = await resourceGraphQuery(
    `Resources
    | where type =~ 'microsoft.operationalinsights/workspaces'
    | extend retention = toint(properties.retentionInDays)
    | where isnotnull(retention) and retention < ${MIN_RETENTION_DAYS}
    | project id, name, resourceGroup, subscriptionId, retention`,
    { toolId: TOOL_ID }
  );
  return judgeRetention(rows);
}

async function run() {
  let destError = null;
  const dest = await destinations().catch((err) => {
    destError = err;
    return { ids: new Set(), subs: new Set() }; // nothing judged as deleted
  });
  const saved = { resources: [], activityLog: [] };
  const findings = await runChecks(TOOL_ID, { Resources: () => resourceFindings(dest, saved), "Activity log": () => activityLogFindings(dest, saved), "Flow logs": () => flowLogFindings(dest), "Workspace retention": retentionFindings });
  // For the Log Analytics scan; a failed save must not fail this scan.
  await store.putDoc(WORKSPACES_KEY, { updatedAt: new Date().toISOString(), ...saved }).catch((err) => console.warn(`[${TOOL_ID}] could not save the workspace list: ${err.message}`));
  if (destError) findings.push(scanError(TOOL_ID, "destinations", "Deleted destinations not checked", String(destError.message || destError).slice(0, 300)));
  return findings;
}

module.exports = {
  id: TOOL_ID,
  label: "Diagnostic settings",
  schedule: "30 4 * * *", // daily at 04:30
  run,
  DEFAULT_TYPES,
  _test: { judgeSettings, missingDestinations, judgeFlowLogs, judgeRetention, workspaceSettings },
};
