// Log Analytics: which resources write to each workspace, and whether the log alerts read tables that get data
// (the AzureDiagnostics against resource-specific tables mix-up). Plain data in, no Azure and no network.
const { test, after } = require("node:test");
const assert = require("node:assert/strict");

const env = require("./_env");
const { queryTables, configuredSources, groupData, judgeSources, judgeAlertTables, emptyWorkspaceFindings, workspaceRows, resourceKey, alertRuleOf, typeOf, tableRows } = require("../src/tools/logAnalytics")._test;
const { workspaceSettings } = require("../src/tools/diagnosticSettings")._test;

after(env.cleanup);

const NOW = Date.parse("2026-12-02T12:00:00Z");
const hoursAgo = (h) => new Date(NOW - h * 3600000).toISOString();
const SUB_ID = "11111111-1111-1111-1111-111111111111";
const SUB = `/subscriptions/${SUB_ID}`;
const WS = `${SUB}/resourceGroups/rg-logs/providers/Microsoft.OperationalInsights/workspaces/law-main`;
const ws = resourceKey(WS);
const FW = `${SUB}/resourceGroups/rg-net/providers/Microsoft.Network/azureFirewalls/fw-hub`;
const KV = `${SUB}/resourceGroups/rg-app/providers/Microsoft.KeyVault/vaults/kv-app`;
const VM = `${SUB}/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-1`;
const workspaces = [{ id: WS, name: "law-main", resourceGroup: "rg-logs", subscriptionId: SUB_ID }];
const resources = new Map([FW, KV, VM].map((id) => [resourceKey(id), { name: id.split("/").pop(), type: typeOf(id), resourceGroup: id.split("/")[4], subscriptionId: SUB_ID }]));
const GB = 1e9;
const dataRow = (rid, TableName, o = {}) => ({ rid: rid && rid.toLowerCase(), TableName, rows: 100, bytes: 0.1 * GB, bytes1d: 0.015 * GB, last: hoursAgo(1), days: 7, ...o });
const judge = (config, rows, o = {}) => judgeSources({ config, data: new Map([[ws, rows === null ? null : groupData(rows)]]), workspaces, resources, hours: 24, spikeMinGb: 1, now: NOW, ...o });
const fwDiag = (mode = "Dedicated") => configuredSources({ diagnostics: { resources: [{ id: FW, settings: [{ name: "to-law", workspaceId: WS, mode, logs: true }] }] } });

test("resourceKey and typeOf: lower case, storage services on the account, child types kept", () => {
  assert.equal(resourceKey(`${FW}/`), FW.toLowerCase());
  const sa = `${SUB}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa1`;
  assert.equal(resourceKey(`${sa}/blobServices/default`), sa.toLowerCase());
  assert.equal(typeOf(FW), "microsoft.network/azurefirewalls");
  assert.equal(typeOf(`${sa}/blobServices/default`), "microsoft.storage/storageaccounts/blobservices");
  assert.equal(typeOf(SUB), "");
});

test("queryTables: statements, union, join and lookup; lets, comments and strings left out", () => {
  const t = (q) => queryTables(q).tables.sort();
  assert.deepEqual(t("AzureDiagnostics | where Category == 'AzureFirewallNetworkRule'"), ["AzureDiagnostics"]);
  assert.deepEqual(t('AZFWNetworkRule\n| where Action == "Deny" // SecurityEvent | count'), ["AZFWNetworkRule"]);
  assert.deepEqual(t("union isfuzzy=true AZFWNetworkRule, AZFWApplicationRule | summarize count()"), ["AZFWApplicationRule", "AZFWNetworkRule"]);
  assert.deepEqual(t("let threshold = 5;\nlet bad = SigninLogs | where ResultType != 0;\nbad | join kind=inner (AuditLogs | project UserId) on UserId | where count_ > threshold"), ["AuditLogs", "SigninLogs"]);
  assert.deepEqual(t("Heartbeat | lookup kind=leftouter Computers on Computer"), ["Computers", "Heartbeat"]);
  assert.deepEqual(t("['AzureActivity'] | take 1"), ["AzureActivity"]);
  assert.deepEqual(t("print x = 1"), []);
  assert.equal(queryTables("workspace('other').Heartbeat | count").crossResource, true);
  assert.equal(queryTables("Heartbeat | where Computer == 'workspace(x)'").crossResource, false);
});

test("configuredSources: diagnostic settings with logs, activity log, DCRs, App Insights, AKS and flow logs", () => {
  const out = configuredSources({
    diagnostics: {
      resources: [{ id: FW, settings: [{ name: "to-law", workspaceId: WS, mode: "Dedicated", logs: true }, { name: "metrics-only", workspaceId: WS, logs: false }] }],
      activityLog: [{ subscriptionId: SUB_ID, settings: [{ name: "activity", workspaceId: WS, logs: true }] }],
    },
    dcras: [{ resourceId: VM, ruleId: "/dcr/1" }, { resourceId: VM, ruleId: "/dcr/missing" }],
    dcrs: [{ id: "/DCR/1", name: "dcr-win", workspaces: [WS] }],
    components: [{ id: "/ai/1", name: "ai-app", workspaceId: WS }, { id: "/ai/classic", name: "classic" }],
    clusters: [{ id: "/aks/1", workspaceId: WS }],
    flowLogs: [{ target: "/vnet/1", workspaceId: WS, name: "fl" }],
  });
  assert.deepEqual(out.map((s) => s.via), ["diagnostic", "activitylog", "dcr", "appinsights", "containerinsights", "trafficanalytics"]);
  assert.equal(out[0].mode, "Dedicated");
  assert.equal(out[0].workspaceId, ws);
  assert.equal(out[1].resourceId, SUB.toLowerCase());
});

test("workspaceSettings (Diagnostic settings scan): only settings with a workspace and logs on, with their mode", () => {
  const list = [
    { name: "a", properties: { workspaceId: WS, logAnalyticsDestinationType: "Dedicated", logs: [{ category: "x", enabled: true }] } },
    { name: "b", properties: { workspaceId: WS, logs: [{ category: "x", enabled: false }], metrics: [{ enabled: true }] } },
    { name: "c", properties: { storageAccountId: "/sa", logs: [{ categoryGroup: "allLogs", enabled: true }] } },
    { name: "d", properties: { workspaceId: WS, logs: [{ categoryGroup: "allLogs", enabled: true }] } },
  ];
  assert.deepEqual(workspaceSettings(list), [
    { name: "a", workspaceId: WS, mode: "Dedicated", logs: true },
    { name: "d", workspaceId: WS, mode: null, logs: true },
  ]);
});

test("a resource that writes is listed with its tables, GB and mode; no finding", () => {
  const { sources, findings } = judge(fwDiag(), [dataRow(FW, "AZFWNetworkRule"), dataRow(FW, "AZFWApplicationRule")]);
  assert.equal(findings.length, 0);
  assert.equal(sources.length, 1);
  const s = sources[0];
  assert.equal(s.status, "writing");
  assert.equal(s.mode, "Resource specific");
  assert.deepEqual(s.tables, ["AZFWApplicationRule", "AZFWNetworkRule"]);
  assert.equal(s.gb7d, 0.2);
  assert.equal(s.name, "fw-hub");
  assert.equal(s.workspace, "law-main");
});

test("mode comes from the data: AzureDiagnostics rows mean Azure diagnostics, even when the setting says otherwise", () => {
  assert.equal(judge(fwDiag(null), [dataRow(FW, "AzureDiagnostics")]).sources[0].mode, "Azure diagnostics");
  assert.equal(judge(fwDiag(), [dataRow(FW, "AzureDiagnostics"), dataRow(FW, "AZFWNetworkRule")]).sources[0].mode, "Both");
});

test("set up but sent nothing in 7 days: a finding, except for machines and when the workspace was not read", () => {
  const { sources, findings } = judge(fwDiag(), [dataRow(KV, "AzureDiagnostics")]);
  const fw = sources.find((s) => s.name === "fw-hub");
  assert.equal(fw.status, "no data");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].kind, "log-source-no-data");
  assert.equal(findings[0].id, `${FW.toLowerCase()}#log-source/${ws}`);
  // Data that matches no setup is still listed.
  assert.equal(sources.find((s) => s.name === "kv-app").via.length, 0);

  const vm = configuredSources({ dcras: [{ resourceId: VM, ruleId: "/dcr/1" }], dcrs: [{ id: "/dcr/1", name: "dcr", workspaces: [WS] }] });
  assert.equal(judge(vm, []).findings.length, 0);
  const unread = judge(fwDiag(), null);
  assert.equal(unread.findings.length, 0);
  assert.equal(unread.sources[0].status, "not read");
});

test("a deleted resource with a leftover setting is not reported as sent nothing", () => {
  const gone = `${SUB}/resourceGroups/rg/providers/Microsoft.Sql/servers/old/databases/db`;
  const config = configuredSources({ diagnostics: { resources: [{ id: gone, settings: [{ name: "x", workspaceId: WS, logs: true }] }] } });
  assert.equal(judge(config, []).findings.length, 0);
});

test("stopped: wrote steadily, then nothing for longer than the silent hours; quiet when it wrote only a day or two", () => {
  const stopped = judge(fwDiag(), [dataRow(FW, "AZFWNetworkRule", { last: hoursAgo(30), days: 5 })]);
  assert.equal(stopped.sources[0].status, "stopped");
  assert.deepEqual(stopped.findings.map((f) => f.kind), ["log-source-stopped"]);
  const quiet = judge(fwDiag(), [dataRow(FW, "AZFWNetworkRule", { last: hoursAgo(30), days: 2 })]);
  assert.equal(quiet.sources[0].status, "quiet");
  assert.equal(quiet.findings.length, 0);
  // A larger LOG_ANALYTICS_SILENT_HOURS keeps it writing.
  assert.equal(judge(fwDiag(), [dataRow(FW, "AZFWNetworkRule", { last: hoursAgo(30), days: 5 })], { hours: 48 }).sources[0].status, "writing");
});

test("ingestion jump: the last day at least 3 times the average day before, and over the GB floor", () => {
  const spike = judge(fwDiag(), [dataRow(FW, "AZFWNetworkRule", { bytes: 8 * GB, bytes1d: 5 * GB })]);
  assert.deepEqual(spike.findings.map((f) => f.kind), ["log-ingest-spike"]);
  assert.match(spike.findings[0].detail, /10 times its daily average of 0.5 GB/);
  // Below the floor, or not a jump.
  assert.equal(judge(fwDiag(), [dataRow(FW, "AZFWNetworkRule", { bytes: 0.8 * GB, bytes1d: 0.5 * GB })]).findings.length, 0);
  assert.equal(judge(fwDiag(), [dataRow(FW, "AZFWNetworkRule", { bytes: 14 * GB, bytes1d: 2 * GB })]).findings.length, 0);
});

test("the activity log export counts as writing when AzureActivity has records from the subscription", () => {
  const config = configuredSources({ diagnostics: { activityLog: [{ subscriptionId: SUB_ID, settings: [{ name: "activity", workspaceId: WS, logs: true }] }] } });
  const { sources, findings } = judge(config, [dataRow(KV, "AzureActivity")]);
  const sub = sources.find((s) => s.type === "subscription");
  assert.equal(sub.status, "writing");
  assert.deepEqual(sub.tables, ["AzureActivity"]);
  assert.equal(findings.length, 0);
});

test("a workspace that was read and got nothing is reported; one that was not read is not", () => {
  const empty = emptyWorkspaceFindings(workspaces, new Map([[ws, groupData([])]]));
  assert.deepEqual(empty.map((f) => [f.kind, f.id]), [["workspace-no-data", `${WS}#log-analytics`]]);
  assert.equal(emptyWorkspaceFindings(workspaces, new Map([[ws, null]])).length, 0);
  assert.equal(emptyWorkspaceFindings(workspaces, new Map([[ws, groupData([dataRow(null, "Usage")])]])).length, 0);
});

const RULE_ID = `${SUB}/resourceGroups/rg-alerts/providers/Microsoft.Insights/scheduledQueryRules/r1`;
const rule = (query, scopes = [WS], o = {}) => ({ id: RULE_ID, name: "r1", resourceGroup: "rg-alerts", subscriptionId: SUB_ID, enabled: true, scopes, queries: [query], ...o });
const alerts = (rules, rows) => {
  const data = new Map([[ws, groupData(rows)]]);
  const { sources } = judgeSources({ config: fwDiag(), data, workspaces, resources, hours: 24, spikeMinGb: 1, now: NOW });
  return judgeAlertTables({ rules, sources, data, workspaces });
};

test("alert reads AzureDiagnostics while the firewall writes resource-specific tables: finding with the tables to use", () => {
  const { rules, findings } = alerts([rule("AzureDiagnostics | where Category == 'AzureFirewallNetworkRule'")], [dataRow(FW, "AZFWNetworkRule")]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].kind, "alert-table-no-data");
  assert.equal(findings[0].id, `${RULE_ID}#log-tables`);
  assert.match(findings[0].detail, /reads AzureDiagnostics/);
  assert.match(findings[0].detail, /resource-specific tables \(AZFWNetworkRule\)/);
  assert.deepEqual(rules[0].tables, [{ name: "AzureDiagnostics", status: "no data" }]);
});

test("alert reads a resource-specific table while the data lands in AzureDiagnostics: finding that points at the mode", () => {
  const { findings } = alerts([rule("AZFWNetworkRule | where Action == 'Deny'")], [dataRow(FW, "AzureDiagnostics")]);
  assert.equal(findings.length, 1);
  assert.match(findings[0].detail, /AzureDiagnostics does get data there \(azurefirewalls\)/);
  assert.match(findings[0].detail, /Switch the setting to Resource specific/);
});

test("alerts on tables with data, disabled rules and cross-resource queries give no finding", () => {
  assert.equal(alerts([rule("AZFWNetworkRule | count")], [dataRow(FW, "AZFWNetworkRule")]).findings.length, 0);
  assert.equal(alerts([rule("azfwnetworkrule | count")], [dataRow(FW, "AZFWNetworkRule")]).findings.length, 0);
  assert.equal(alerts([rule("SecurityEvent | count", [WS], { enabled: false })], [dataRow(FW, "AZFWNetworkRule")]).findings.length, 0);
  const cross = alerts([rule("workspace('law-other').SecurityEvent | count")], [dataRow(FW, "AZFWNetworkRule")]);
  assert.equal(cross.findings.length, 0);
  assert.equal(cross.rules[0].crossResource, true);
});

test("an alert scoped to a resource is judged against that resource's records in the workspaces it writes to", () => {
  // Scoped to the firewall: the key vault's AzureDiagnostics rows do not count for it.
  const { findings, rules } = alerts([rule("AzureDiagnostics | count", [FW])], [dataRow(FW, "AZFWNetworkRule"), dataRow(KV, "AzureDiagnostics")]);
  assert.deepEqual(rules[0].workspaces, ["law-main"]);
  assert.equal(findings.length, 1);
  assert.match(findings[0].detail, /from the resources in its scope/);
  assert.equal(alerts([rule("AzureDiagnostics | count", [KV])], [dataRow(FW, "AZFWNetworkRule"), dataRow(KV, "AzureDiagnostics")]).findings.length, 0);
});

test("workspaceRows totals per workspace", () => {
  const rows = [dataRow(FW, "AZFWNetworkRule"), dataRow(null, "Usage", { bytes: 0.001 * GB })];
  const data = new Map([[ws, groupData(rows)]]);
  const { sources } = judgeSources({ config: fwDiag(), data, workspaces, resources, hours: 24, spikeMinGb: 1, now: NOW });
  const [w] = workspaceRows(workspaces, data, sources, new Map());
  assert.equal(w.read, true);
  assert.equal(w.configured, 1);
  assert.equal(w.writing, 2);
  assert.equal(w.tableCount, 2);
  assert.equal(w.tables[0].name, "AZFWNetworkRule");
  assert.equal(w.gb7d, 0.101);
});

test("tableRows reads the Logs Query API shape", () => {
  assert.deepEqual(tableRows({ tables: [{ columns: [{ name: "a" }, { name: "b" }], rows: [[1, 2]] }] }), [{ a: 1, b: 2 }]);
  assert.deepEqual(tableRows(null), []);
});

test("alertRuleOf reads scheduled query rules (current and old API shapes)", () => {
  const now = alertRuleOf({ id: "/r", name: "r", properties: { enabled: true, scopes: [WS], criteria: { allOf: [{ query: "Heartbeat" }, { query: "Perf" }] } } });
  assert.deepEqual([now.enabled, now.scopes, now.queries], [true, [WS], ["Heartbeat", "Perf"]]);
  const old = alertRuleOf({ id: "/r", name: "r", properties: { enabled: "false", source: { query: "Event", dataSourceId: WS } } });
  assert.deepEqual([old.enabled, old.scopes, old.queries], [false, [WS], ["Event"]]);
});
