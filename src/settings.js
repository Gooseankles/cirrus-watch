// Everything on the admin-only Settings tab: scan thresholds AND the Azure
// connection itself (shared SPN, per-tool SPNs, subscriptions to scan). An
// override here wins over .env; leaving a plain field blank falls back to
// .env (or that tool's own built-in default). Secret fields (client
// secrets, passwords) work differently — see setMany below.
//
// Fields marked perTenant (the tools' thresholds and options) can also be set
// per customer tenant (DATA_DIR/tenant-settings.json); while a scan runs for
// that tenant, its value wins over the home one. Blank = the home value.
const fs = require("fs");
const path = require("path");

const { DATA_DIR } = require("./paths");
const { writeAtomic } = require("./jsonFile");
const secretStore = require("./secretStore");

const { HOME, current } = require("./tenantContext");

const SETTINGS_PATH = path.join(DATA_DIR, "settings.json");

// The app sends its storage token to this address, so only an Azure blob
// endpoint is taken (public, US Government or China cloud).
const STORAGE_URL_RE = /^https:\/\/[a-z0-9]{3,24}\.blob\.core\.(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)\/?$/;
const TENANT_SETTINGS_PATH = path.join(DATA_DIR, "tenant-settings.json");

const AUTH_TYPES = [
  { value: "secret", label: "Client secret" },
  { value: "managed-identity", label: "Managed identity" },
  { value: "federated", label: "Federated (app registration trusts a managed identity)" },
];
const SECRET_ONLY = ["secret"];
const NEEDS_TENANT = ["secret", "federated"];
const FEDERATED_ONLY = ["federated"];

const FIELDS = [
  { key: "AZURE_AUTH_TYPE", label: "Auth type", group: "Azure service principal (shared)", options: AUTH_TYPES, defaultValue: "secret" },
  { key: "AZURE_CLIENT_ID", label: "Client ID", group: "Azure service principal (shared)", hint: "Managed identity: the user-assigned identity's client ID, blank = system-assigned. Federated: the app registration's client ID" },
  { key: "AZURE_CLIENT_SECRET", label: "Client secret", group: "Azure service principal (shared)", secret: true, authOnly: SECRET_ONLY },
  { key: "AZURE_TENANT_ID", label: "Tenant ID", group: "Azure service principal (shared)", authOnly: NEEDS_TENANT },
  { key: "AZURE_FEDERATED_MI_CLIENT_ID", label: "Managed identity it trusts", group: "Azure service principal (shared)", authOnly: FEDERATED_ONLY, hint: "Client ID of the user-assigned identity in the app registration's federated credential; blank = DASHBOARD_FEDERATED_MI_CLIENT_ID" },
  { key: "AZURE_SUBSCRIPTION_IDS", label: "Subscriptions to scan", group: "Azure service principal (shared)", pattern: /^[0-9a-fA-F-]{36}(\s*,\s*[0-9a-fA-F-]{36})*$/, patternError: "must be subscription IDs (GUIDs), comma-separated", hint: "Comma-separated subscription IDs; blank = every subscription the SPN can see" },

  { key: "HOME_TENANT_NAME", label: "Name of this tenant", group: "Home tenant", hint: "Shown next to its findings when customer tenants are added (Customer tenants below); blank = Home. Its role values are Admin-home and User-home" },
  { key: "HOME_TENANT_SCAN", label: "Scan this tenant", group: "Home tenant", options: [{ value: "on", label: "Yes" }, { value: "off", label: "No, only the customer tenants" }], defaultValue: "on" },

  { key: "STORAGE_ACCOUNT_URL", label: "Storage account blob URL", group: "History storage", pattern: STORAGE_URL_RE, patternError: "must look like https://<account>.blob.core.windows.net", hint: "e.g. https://stdashboard.blob.core.windows.net; blank = keep results on the app's own disk" },
  { key: "STORAGE_CONTAINER", label: "Container", group: "History storage", hint: "Blank = dashboard" },
  { key: "HISTORY_RETENTION_DAYS", label: "Keep run history (days)", group: "History storage", hint: "Blank = 365" },

  // The dashboard's own server, so not per tenant.
  { key: "MONITOR_CPU_WARN_PCT", label: "Alarm when the instance's CPU stays above (%)", group: "Server load", hint: "For 5 minutes; blank = 90" },
  { key: "MONITOR_MEMORY_WARN_PCT", label: "Alarm when memory is above (%)", group: "Server load", hint: "The instance's memory, the container's limit or the dashboard's heap limit; blank = 85" },
  { key: "MONITOR_LAG_WARN_MS", label: "Alarm when the dashboard stops answering for (ms)", group: "Server load", hint: "Event-loop delay; blank = 2000" },

  // One send time for all; each tenant's link is set in the Notifications card.
  { key: "NOTIFY_TIME", label: "Send the daily message at (HH:MM, server time)", group: "Notifications", hint: "After the nightly scans; blank = 08:30. Each tenant's link or email addresses are set in the Notifications card on its tab" },
  { key: "NOTIFY_MAIL_FROM", label: "Send email from (mailbox)", group: "Notifications", hint: "Only for tenants whose notifications go to email addresses: a mailbox in the home tenant (a shared mailbox is fine). The dashboard's identity needs the Exchange role Application Mail.Send scoped to this mailbox (RBAC for Applications; see docs/guides/notifications.md), not Graph Mail.Send in Entra" },

  // Microsoft's public release feeds are the same for every tenant, so not per tenant.
  { key: "RELEASE_FEEDS", label: "Fetch Microsoft release news", group: "Upcoming", hint: "on or off; blank = on. Once a day from www.microsoft.com (Azure news, Microsoft 365 roadmap), nothing about your tenants is sent; off = neither is fetched and the last copy stays" },

  // Scans a tenant does not need. Unlike the other tenant fields, a customer's
  // list does not fall back to the home tenant's: blank = every scan runs.
  { key: "SCANS_OFF", label: "Scans that are on", group: "Scans", scanPicker: true, noInherit: true, hint: "Untick the scans this tenant does not need: they do not run here and their results are hidden" },
  // Subscriptions no scan looks at (src/armClient.js); a customer's list never falls back to the home tenant's.
  { key: "EXCLUDED_SUBSCRIPTIONS", label: "Subscriptions to leave out", group: "Scans", noInherit: true, pattern: /^[0-9a-fA-F-]{36}(\s*,\s*[0-9a-fA-F-]{36})*$/, patternError: "must be subscription IDs (GUIDs), comma-separated", hint: "Comma-separated subscription IDs. No scan reads them and their findings drop out at the next scan. Blank = none" },
  // Checks that need extra Graph permissions, on by default (src/tools/extraChecks.js).
  // Like SCANS_OFF, a customer's list never falls back to the home tenant's, so
  // a customer is only scanned with what was granted in its own tenant.
  { key: "EXTRA_GRAPH_CHECKS", label: "Extra Graph checks (need more permissions)", group: "Extra Graph checks", noInherit: true, hint: "Comma-separated: risky-users (the risky users part of Accounts; IdentityRiskyUser.Read.All, Entra ID P2), secure-score (SecurityEvents.Read.All), admin-units (the administrative units part of Privileged roles; AdministrativeUnit.Read.All), directory-sync (Organization.Read.All), all or none. Blank = all: each check reports a scan error until its permission is granted in this tenant (Terraform: extra_graph_checks). A customer tenant does not use the home tenant's value" },
  { key: "RISKY_USERS_MAX", label: "Most risky users to list", group: "Extra Graph checks", hint: "Compromised and high risk first, then the oldest; blank = 50" },
  { key: "SECURE_SCORE_DROP_POINTS", label: "Flag a Secure Score drop of (points) in a week", group: "Extra Graph checks", hint: "Percentage points against the score about 7 days earlier; blank = 5, 0 = off" },
  { key: "DIRECTORY_SYNC_MAX_HOURS", label: "Flag directory sync older than (hours)", group: "Extra Graph checks", hint: "Entra Connect syncs every 30 minutes; blank = 3 (critical after 24)" },

  { key: "ROLE_ASSIGNMENT_LIMIT_WARN_PCT", label: "Warn at % of the 4,000 limit", group: "Role assignments", hint: "Blank = 80" },
  { key: "POLICY_PROBES", label: "Probe tests to run", group: "Policy check", hint: "Comma-separated: storage-public-blob, storage-http, storage-old-tls, public-ip, keyvault-no-purge-protection, sql-public-network, untagged-resource, denied-region. Blank = all, none = off" },
  { key: "POLICY_PROBE_REGION", label: "Region for probes", group: "Policy check", hint: "An allowed region; blank = norwayeast" },
  { key: "POLICY_PROBE_DENIED_REGION", label: "Region that must be blocked", group: "Policy check", hint: "Enables the denied-region probe, e.g. brazilsouth" },

  { key: "PRICE_CURRENCY", label: "Currency for cost estimates", group: "Orphaned resources", hint: "Three-letter code, e.g. NOK, EUR, USD; Azure list prices for each region, tier and size. Blank = NOK" },
  { key: "OLD_SNAPSHOT_DAYS", label: "Old snapshot age (days)", group: "Orphaned resources", hint: "Snapshots older than this are listed with what they cost; blank = 180, 0 = off" },
  { key: "ADVISOR_COST_TIPS", label: "Azure Advisor cost tips", group: "Orphaned resources", hint: "on or off; blank = on. Advisor's own savings estimates for resizing or shutting down resources" },
  { key: "STORAGE_LIFECYCLE_CHECK", label: "Storage lifecycle policy check", group: "Orphaned resources", hint: "on or off; blank = on. Standard v2 and blob storage accounts with no lifecycle rule (one read per account, at most 300)" },
  { key: "LAW_DAILY_CAP_CHECK", label: "Log Analytics daily cap check", group: "Orphaned resources", options: [{ value: "on", label: "Yes" }, { value: "off", label: "No" }], defaultValue: "on", hint: "Lists workspaces with no daily cap (a cap drops logs once reached, so many want none)" },
  { key: "AZURE_REQUIRED_TAGS", label: "Required tags", group: "Tag compliance", hint: "Comma-separated tag names" },
  { key: "AZURE_SENSITIVE_TAGS", label: "Sensitive-data tags", group: "Exposure paths", hint: "Comma-separated tag names; a resource whose tag says confidential, restricted, sensitive, secret, high or PII counts as sensitive (default DataClassification,Sensitivity,Confidentiality,Sensitive)" },
  { key: "AZURE_COST_ANOMALY_THRESHOLD_PCT", label: "Cost jump threshold (%)", group: "Cost anomalies" },
  { key: "COST_HISTORY_MONTHS", label: "Cost history to pull on first run (months)", group: "Cost anomalies", hint: "Blank = 13; after that it keeps growing from storage" },
  { key: "AZURE_ACCESS_REVIEW_STALE_DAYS", label: "Stale direct-assignment age (days)", group: "Access review" },
  { key: "SECRET_EXPIRY_WARN_DAYS", label: "Warn before expiry (days)", group: "Applications", hint: "App registration secrets and certificates, SAML signing certificates and service principal credentials; blank = 30" },
  { key: "APP_SECRET_MAX_DAYS", label: "Longest allowed client secret (days)", group: "Applications", hint: "Blank = 365" },
  { key: "ENTERPRISE_APP_UNUSED_DAYS", label: "Other companies' apps are unused after (days)", group: "Applications", hint: "Days without a sign-in (needs AuditLog.Read.All); blank = 90" },
  { key: "KEYVAULT_ITEM_CHECK", label: "Check secret, key and certificate expiry", group: "Key Vault", options: [{ value: "on", label: "Yes" }, { value: "off", label: "No" }], defaultValue: "on", hint: "Needs Key Vault Reader (names and expiry dates, never values); without it each vault shows an error" },
  { key: "KEYVAULT_EXPIRY_WARN_DAYS", label: "Warn before expiry (days)", group: "Key Vault", hint: "Blank = 30" },
  { key: "KEYVAULT_MAX_READERS", label: "Most identities that may read secrets", group: "Key Vault", hint: "Per vault; blank = 10" },
  { key: "KEYVAULT_UNUSED_DAYS", label: "Unused after (days)", group: "Key Vault", hint: "No reads or writes for this long; blank = 30, at most 90" },
  { key: "KEYVAULT_OWNER_TAG", label: "Owner tag name", group: "Key Vault", hint: "Blank = Owner, none = off" },
  { key: "ACCESS_PACKAGE_EXPIRY_WARN_DAYS", label: "Assignment expiry warning (days)", group: "Access packages" },
  { key: "ACCESS_PACKAGE_STALE_PENDING_DAYS", label: "Pending request stale age (days)", group: "Access packages" },
  { key: "ACCESS_PACKAGE_UNUSED_AGE_DAYS", label: "Unused package age (days)", group: "Access packages" },
  { key: "EOS_LIVE_DATES", label: "Fetch end-of-support dates", group: "End of life", hint: "on or off; blank = on. Daily from endoflife.date; off = the built-in dates only" },
  { key: "EOS_WARN_DAYS", label: "Warn before end of support (days)", group: "End of life", hint: "Runtimes and operating systems; blank = 180" },
  { key: "RETIREMENT_WARN_DAYS", label: "Warn before retirement (days)", group: "End of life", hint: "Azure Advisor service retirements; later ones are listed as planned; blank = 180" },
  { key: "CERT_CHECK_URLS", label: "Websites to check", group: "Certificates", hint: "Comma-separated or one per line, e.g. https://shop.example.com, example.org:8443. Checked as well as the web apps found in Azure; blank = none" },
  { key: "CERT_AZURE_SITES", label: "Check web apps found in Azure", group: "Certificates", options: [{ value: "on", label: "Yes: custom domains of App Service apps and slots" }, { value: "off", label: "No: only the websites listed above" }], defaultValue: "on", hint: "*.azurewebsites.net and other Microsoft names are skipped; Microsoft keeps those valid" },
  { key: "CERT_AZURE_GATEWAYS", label: "Check application gateways", group: "Certificates", options: [{ value: "on", label: "Yes: listener and trusted root certificates" }, { value: "off", label: "No" }], defaultValue: "on", hint: "Expiry is read from the gateway's settings (private gateways too); HTTPS listeners are also opened over TLS" },
  { key: "CERT_PROBE_PRIVATE", label: "Open private gateway addresses", group: "Certificates", options: [{ value: "on", label: "Yes: also open listeners on private frontend IPs" }, { value: "off", label: "No: only public frontend IPs" }], defaultValue: "on", hint: "A private IP answers only where the dashboard's network reaches it (VNet integration, peering); otherwise the row says it was not reachable. Expiry from the settings is checked either way" },
  { key: "CERT_WARN_DAYS", label: "Warn before a certificate expires (days)", group: "Certificates", hint: "Blank = 30" },
  { key: "BACKUP_MAX_AGE_HOURS", label: "Newest backup at most (hours) old", group: "Backup coverage", hint: "Blank = 48" },
  { key: "DIAGNOSTICS_RESOURCE_TYPES", label: "Resource types that must keep logs", group: "Diagnostic settings", hint: "Comma-separated, e.g. microsoft.network/azurefirewalls. Blank = AKS, app gateways, firewalls, Front Door/CDN, API Management, backup vaults, Event Hubs, Service Bus, SQL databases, storage" },
  { key: "FLOW_LOGS_REQUIRED", label: "Every VNet needs a flow log", group: "Diagnostic settings", options: [{ value: "on", label: "Yes: flag VNets with no flow log" }, { value: "off", label: "No: only check the flow logs there are" }], defaultValue: "on", hint: "NSG flow logs (retiring) and flow logs to a deleted storage account are flagged either way" },
  { key: "QUOTA_WARN_PCT", label: "Warn at % of a quota", group: "Quotas", hint: "95% and over is critical; blank = 80" },
  { key: "IPAM_SUBNET_WARN_PCT", label: "Warn when a subnet is this % full", group: "IP addresses", hint: "95% and over is critical; blank = 80" },
  { key: "IPAM_POOLS", label: "Address plan (ranges you hand out)", group: "IP addresses", hint: "Comma-separated, e.g. 10.0.0.0/8, 172.16.0.0/12. VNets outside them are flagged; also offered in Free ranges. Blank = no plan check" },
  { key: "CHANGE_LOG_HOURS", label: "Changes from the last (hours)", group: "Change log", hint: "Match the schedule (daily); blank = 24, at most 336" },
  { key: "STALE_ACCOUNT_DAYS", label: "Member accounts are stale after (days)", group: "Accounts", hint: "Days without a sign-in; blank = 90" },
  { key: "STALE_GUEST_DAYS", label: "Guest accounts are stale after (days)", group: "Accounts", hint: "Also how long a guest invitation may stay unaccepted; blank = 90" },
  { key: "MFA_NEW_USER_DAYS", label: "Leave new accounts alone for (days)", group: "Accounts", hint: "Time to set up MFA before an account in use is flagged; blank = 14" },
  { key: "PIM_MAX_ACTIVATION_HOURS", label: "Longest allowed activation (hours)", group: "PIM", hint: "For privileged roles; blank = 8" },
  { key: "PIM_EXPIRY_WARN_DAYS", label: "Warn when eligibility ends within (days)", group: "PIM", hint: "Blank = 14" },
  { key: "PIM_UNUSED_DAYS", label: "Eligibility is unused after (days)", group: "PIM", hint: "No activation for this long; blank = 90. Entra role activations come from the audit log (30 days), so Entra roles are judged only when this fits" },
  { key: "BREAK_GLASS_ACCOUNTS", label: "Emergency access accounts", group: "Privileged roles", hint: "Comma-separated UPNs of the break-glass accounts; each is checked. Blank = look for at least two (cloud-only, permanent Global Administrator, outside Conditional Access for all users)" },
  { key: "CA_MAX_EXCLUSIONS", label: "Flag a policy excluding more than", group: "Conditional Access", hint: "Excluded users, groups and roles together; blank = 5" },
  { key: "DEFENDER_MIN_SCORE", label: "Flag a secure score below (%)", group: "Defender for Cloud", hint: "Per subscription; blank = 70, 0 = off" },
  { key: "DEFENDER_MIN_SEVERITY", label: "Recommendations from severity", group: "Defender for Cloud", hint: "high, medium or low; blank = medium" },
  { key: "LOCK_RESOURCE_TYPES", label: "Resource types that need a delete lock", group: "Safety nets", hint: "Comma-separated, e.g. microsoft.sql/servers. Blank = key vaults, Recovery Services and backup vaults, VNets, DNS and private DNS zones, Log Analytics workspaces, SQL servers, AKS clusters and Azure Firewalls; none = off" },
  { key: "AZURE_MONITOR_IN_USE", label: "Uses Azure Monitor", group: "Azure Monitor", options: [{ value: "auto", label: "Auto: check when the tenant has the Azure Monitor Agent or a data collection rule" }, { value: "on", label: "Yes: check agents, alerts and workspaces" }, { value: "off", label: "No: skip the check, no findings" }], defaultValue: "auto", hint: "Auto = one Resource Graph query per scan decides; a tenant with neither is skipped. Off = the Azure Monitor scan makes no requests and reports nothing for this tenant" },
  { key: "AZURE_MONITOR_HEARTBEAT_HOURS", label: "Flag a running machine with no heartbeat for (hours)", group: "Azure Monitor", hint: "Blank = 2" },
  { key: "AZURE_MONITOR_ALERT_WORKSPACES", label: "Workspaces your alerts read", group: "Azure Monitor", hint: "Comma-separated Log Analytics workspace names or resource IDs. A machine whose data goes to none of them is flagged. Blank = the workspaces your enabled log alert rules are scoped to" },
  { key: "LOG_ANALYTICS_SILENT_HOURS", label: "Flag a resource that stopped sending logs after (hours)", group: "Log Analytics", hint: "Only for resources that sent on at least 3 of the last 7 days; blank = 24" },
  { key: "LOG_ANALYTICS_SPIKE_GB", label: "Flag an ingestion jump from (GB a day)", group: "Log Analytics", hint: "A resource sending at least this much in 24 hours and three times its daily average; blank = 1" },
  { key: "DEFENDER_REQUIRED_PLANS", label: "Plans that must be on", group: "Defender for Cloud", hint: "Comma-separated plan names, e.g. VirtualMachines, StorageAccounts, KeyVaults, SqlServers, Arm, Containers. all = every plan; blank = no plan check" },
  { key: "CVE_MIN_SEVERITY", label: "List CVEs from severity", group: "Vulnerabilities (CVEs)", hint: "critical, high, medium, low or off; blank = critical. Known exploited and likely exploited CVEs are always listed" },
  { key: "CVE_EPSS_MIN", label: "Likely exploited from EPSS score", group: "Vulnerabilities (CVEs)", hint: "0 to 1, the chance of exploitation in the next 30 days; blank = 0.1 (10%), 0 = off" },
  { key: "CVE_FEEDS", label: "Fetch CVE ranking data", group: "Vulnerabilities (CVEs)", hint: "on or off; blank = on. Daily from CISA (known exploited list) and FIRST (EPSS); off = rank by Defender's severity only" },
  { key: "UPDATES_MAX_PENDING_DAYS", label: "Critical when a pending update is older than (days)", group: "Updates and patching", hint: "Age of the oldest pending Critical or Security update, from its release date (Windows only; Linux gives none). Blank = 30" },
  { key: "UPDATES_ASSESSMENT_MAX_AGE_DAYS", label: "Flag a machine not assessed for (days)", group: "Updates and patching", hint: "Azure keeps assessments for 7 days, so a machine with none in that time is always flagged. Blank = 7" },
  { key: "HEALTH_MAINTENANCE_DAYS", label: "Show planned maintenance starting within (days)", group: "Resource health", hint: "Blank = 14, 0 = off" },
  { key: "CONNECTIVITY_HEALTH_PERCENT", label: "Flag backends healthy less than (%)", group: "Connectivity health", hint: "Load balancer probe status and Front Door origin health, averaged over the last hour; blank = 100" },
  { key: "CONNECTIVITY_PE_DNS_CHECK", label: "Flag private endpoints with no DNS zone group", group: "Connectivity health", options: [{ value: "on", label: "Yes: names likely resolve to the public address" }, { value: "off", label: "No: we run our own DNS for private endpoints" }], defaultValue: "on", hint: "Off for tenants whose own DNS servers hold the privatelink records" },
];
// Everything from "Scans" down is a tool option a customer tenant may set
// differently.
for (const f of FIELDS.slice(FIELDS.findIndex((x) => x.key === "SCANS_OFF"))) f.perTenant = true;

// Optional least-privilege SPN per tool. A tool uses its own SPN only when
// its client ID is set; otherwise it uses the shared one above. These apply to
// the home tenant; a customer tenant uses its own identity for every tool.
const TOOL_SPNS = [
  { id: "access-lookup", label: "Access lookup" },
  { id: "orphaned-resources", label: "Orphaned resources" },
  { id: "tag-compliance", label: "Tag compliance" },
  { id: "cost-anomaly", label: "Cost anomalies" },
  { id: "access-review", label: "Access review" },
  { id: "applications", label: "Applications" },
  { id: "key-vault", label: "Key Vault" },
  { id: "access-packages", label: "Access packages" },
  { id: "role-assignments", label: "Role assignments" },
  { id: "policy-check", label: "Policy check" },
  { id: "internet-exposure", label: "Internet exposure" },
  { id: "end-of-life", label: "End of life" },
  { id: "certificates", label: "Certificates" },
  { id: "backup-coverage", label: "Backup coverage" },
  { id: "resilience", label: "Resilience" },
  { id: "resource-settings", label: "Resource settings" },
  { id: "exposure-paths", label: "Exposure paths" },
  { id: "diagnostic-settings", label: "Diagnostic settings" },
  { id: "quotas", label: "Quotas" },
  { id: "ipam", label: "IP addresses" },
  { id: "architecture", label: "Architecture" },
  { id: "firewall-policies", label: "Firewall policies" },
  { id: "change-log", label: "Change log" },
  { id: "privileged-roles", label: "Privileged roles" },
  { id: "pim", label: "PIM" },
  { id: "accounts", label: "Accounts" },
  { id: "directory-sync", label: "Directory sync" },
  { id: "secure-score", label: "Microsoft Secure Score" },
  { id: "conditional-access", label: "Conditional Access" },
  { id: "app-permissions", label: "App permissions" },
  { id: "licence-coverage", label: "Licence coverage" },
  { id: "defender", label: "Defender for Cloud" },
  { id: "vulnerabilities", label: "Vulnerabilities (CVEs)" },
  { id: "safety-nets", label: "Safety nets" },
  { id: "azure-monitor", label: "Azure Monitor" },
  { id: "log-analytics", label: "Log Analytics" },
  { id: "updates", label: "Updates and patching" },
  { id: "tenant-settings", label: "Entra tenant settings" },
  { id: "resource-health", label: "Resource health" },
  { id: "subscriptions", label: "Subscriptions" },
  { id: "network-hygiene", label: "Network hygiene" },
  { id: "connectivity", label: "Connectivity health" },
  { id: "avd", label: "Azure Virtual Desktop" },
  { id: "history-storage", label: "History storage" },
];

function spnPrefix(toolId) {
  return toolId ? `${toolId.toUpperCase().replace(/-/g, "_")}_` : "";
}

for (const tool of TOOL_SPNS) {
  const p = spnPrefix(tool.id);
  const group = `SPN override: ${tool.label}`;
  const common = { group, collapsible: true, spnTool: tool.id };
  FIELDS.push(
    { key: `${p}AZURE_AUTH_TYPE`, label: "Auth type", ...common, options: AUTH_TYPES, defaultValue: "secret" },
    { key: `${p}AZURE_CLIENT_ID`, label: "Client ID", ...common, hint: "Blank = use the shared SPN. Managed identity: the user-assigned identity's client ID" },
    { key: `${p}AZURE_CLIENT_SECRET`, label: "Client secret", ...common, secret: true, authOnly: SECRET_ONLY },
    { key: `${p}AZURE_TENANT_ID`, label: "Tenant ID", ...common, authOnly: NEEDS_TENANT, hint: "Blank = shared tenant" },
    { key: `${p}AZURE_FEDERATED_MI_CLIENT_ID`, label: "Managed identity it trusts", ...common, authOnly: FEDERATED_ONLY, hint: "Blank = DASHBOARD_FEDERATED_MI_CLIENT_ID" }
  );
}
const KEYS = FIELDS.map((f) => f.key);
const SECRET_KEYS = new Set(FIELDS.filter((f) => f.secret).map((f) => f.key));

function readOverrides() {
  try {
    return JSON.parse(fs.readFileSync(SETTINGS_PATH, "utf8"));
  } catch {
    return {};
  }
}

function writeOverrides(overrides) {
  writeAtomic(SETTINGS_PATH, overrides);
}

// { "<tenant key>": { KEY: value } }
function readTenantOverrides() {
  try {
    const all = JSON.parse(fs.readFileSync(TENANT_SETTINGS_PATH, "utf8"));
    return all && typeof all === "object" && !Array.isArray(all) ? all : {};
  } catch {
    return {};
  }
}

function writeTenantOverrides(all) {
  writeAtomic(TENANT_SETTINGS_PATH, all);
}

const PER_TENANT_KEYS = new Set(FIELDS.filter((f) => f.perTenant).map((f) => f.key));
const NO_INHERIT_KEYS = new Set(FIELDS.filter((f) => f.noInherit).map((f) => f.key));
const isCustomer = (tenantKey) => Boolean(tenantKey) && tenantKey !== HOME;

// A secret typed into Settings: from the key vault when one is set (a value
// still in settings.json is used until it has been moved there), else the file.
function storedSecret(key, overrides) {
  const inVault = secretStore.enabled() ? secretStore.get("setting", key) : "";
  if (inVault) return { value: inVault, where: "key vault" };
  if (overrides[key] !== undefined && overrides[key] !== "") return { value: overrides[key], where: "override" };
  return null;
}

function homeValue(key) {
  const overrides = readOverrides();
  if (SECRET_KEYS.has(key)) {
    const s = storedSecret(key, overrides);
    return s ? s.value : process.env[key];
  }
  if (overrides[key] !== undefined && overrides[key] !== "") return overrides[key];
  return process.env[key];
}

// What a tool calls instead of reading process.env directly, so an admin's
// override (including the SPN itself) takes effect without restarting. In a
// customer tenant's scan, that tenant's own value comes first.
function get(key) {
  const tenant = current();
  if (tenant && isCustomer(tenant.key) && PER_TENANT_KEYS.has(key)) {
    const own = (readTenantOverrides()[tenant.key] || {})[key];
    if (own !== undefined && own !== "") return own;
    // A noInherit field (EXTRA_GRAPH_CHECKS) never takes the home tenant's value.
    if (NO_INHERIT_KEYS.has(key)) return "";
  }
  return homeValue(key);
}

// The scan ids switched off for one tenant (its own list only, see SCANS_OFF).
function scansOff(tenantKey) {
  const raw = isCustomer(tenantKey) ? (readTenantOverrides()[tenantKey] || {}).SCANS_OFF : homeValue("SCANS_OFF");
  return String(raw || "").split(",").map((s) => s.trim()).filter(Boolean);
}
const scanOff = (toolId, tenantKey) => scansOff(tenantKey || HOME).includes(toolId);

// Secret fields never round-trip their real value to the browser — only
// whether something is currently set, and where it came from. For a customer
// tenant: only the perTenant fields, with homeValue as what blank means.
function getAll(tenantKey) {
  if (isCustomer(tenantKey)) {
    const own = readTenantOverrides()[tenantKey] || {};
    return FIELDS.filter((f) => f.perTenant).map((f) => ({
      ...f,
      value: own[f.key] !== undefined && own[f.key] !== "" ? own[f.key] : "",
      homeValue: f.noInherit ? "" : homeValue(f.key) || "",
    }));
  }
  const overrides = readOverrides();
  return FIELDS.map((f) => {
    const hasOverride = overrides[f.key] !== undefined && overrides[f.key] !== "";
    if (f.secret) {
      const s = storedSecret(f.key, overrides);
      return {
        ...f,
        value: "",
        isSet: Boolean(s) || Boolean(process.env[f.key]),
        source: s ? s.where : process.env[f.key] ? "env" : "none",
      };
    }
    return {
      ...f,
      value: hasOverride ? overrides[f.key] : "",
      envDefault: process.env[f.key] || "",
    };
  });
}

// body: { values: { KEY: "new value", ... }, clear: ["KEY", ...] }
// Plain fields: an empty string in `values` clears the override (falls back
// to .env). Secret fields ignore an empty string (nothing typed = leave the
// stored secret alone) — clearing one requires listing its key in `clear`.
// With a key vault, secrets go there (before anything else is saved) and never
// into settings.json.
async function setMany(body, tenantKey) {
  const values = (body && body.values) || {};
  const clear = (body && body.clear) || [];
  if (isCustomer(tenantKey)) return setTenant(tenantKey, values);
  const overrides = readOverrides();
  const vault = secretStore.enabled();

  for (const key of clear) {
    if (vault && SECRET_KEYS.has(key)) await secretStore.remove("setting", key);
  }
  for (const key of KEYS) {
    if (!Object.prototype.hasOwnProperty.call(values, key)) continue;
    const v = typeof values[key] === "string" ? values[key].trim() : values[key];
    if (SECRET_KEYS.has(key)) {
      if (!v || clear.includes(key)) continue; // blank = leave whatever is already stored
      if (vault) {
        await secretStore.set("setting", key, v);
        delete overrides[key];
      } else {
        overrides[key] = v;
      }
      continue;
    }
    const field = FIELDS.find((f) => f.key === key);
    if (v !== null && v !== undefined && !["string", "number", "boolean"].includes(typeof v)) continue;
    if (field.options && v && !field.options.some((o) => o.value === v)) continue;
    if (field.pattern && v && !field.pattern.test(String(v))) {
      throw Object.assign(new Error(`${field.label} ${field.patternError}`), { status: 400 });
    }
    if (v === "" || v === null || v === undefined) delete overrides[key];
    else overrides[key] = v;
  }
  for (const key of clear) {
    if (KEYS.includes(key)) delete overrides[key];
  }

  writeOverrides(overrides);
  return getAll();
}

function setTenant(tenantKey, values) {
  const all = readTenantOverrides();
  const own = { ...(all[tenantKey] || {}) };
  for (const key of PER_TENANT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(values, key)) continue;
    const v = typeof values[key] === "string" ? values[key].trim() : values[key];
    const field = FIELDS.find((f) => f.key === key);
    if (field.options && v && !field.options.some((o) => o.value === v)) continue;
    if (field.pattern && v && !field.pattern.test(String(v))) {
      throw Object.assign(new Error(`${field.label} ${field.patternError}`), { status: 400 });
    }
    if (v === "" || v === null || v === undefined) delete own[key];
    else own[key] = v;
  }
  if (Object.keys(own).length) all[tenantKey] = own;
  else delete all[tenantKey];
  writeTenantOverrides(all);
  return getAll(tenantKey);
}

// A removed tenant's own settings go with it. Returns whether it had any.
function dropTenant(tenantKey) {
  const all = readTenantOverrides();
  if (!all[tenantKey]) return false;
  delete all[tenantKey];
  writeTenantOverrides(all);
  return true;
}

// Moves secrets still in settings.json into the key vault (once one is set and
// loaded). Each leaves the file only after the vault has it.
async function moveSecretsToVault() {
  if (!secretStore.enabled() || !secretStore.ready()) return 0;
  let moved = 0;
  for (const key of SECRET_KEYS) {
    const overrides = readOverrides();
    if (overrides[key] === undefined || overrides[key] === "") continue;
    if (!secretStore.has("setting", key)) await secretStore.set("setting", key, String(overrides[key]));
    delete overrides[key];
    writeOverrides(overrides);
    moved++;
  }
  return moved;
}

module.exports = {
  STORAGE_URL_RE, get, scansOff, scanOff, getAll, setMany, dropTenant, moveSecretsToVault, FIELDS, TOOL_SPNS, spnPrefix };
