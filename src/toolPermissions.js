// What each tool's scan identity needs, shown next to a failed scan ("does the
// app have these?"). In a customer tenant that identity is the customer's app
// registration. Keep in step with docs/permissions.md.
const READER = ["Reader"];

const NEEDS = {
  "orphaned-resources": { azure: READER },
  "tag-compliance": { azure: READER },
  "cost-anomaly": { azure: ["Cost Management Reader"] },
  "access-review": { azure: READER, graph: ["User.Read.All", "GroupMember.Read.All"] },
  // Key Vault Reader only with the item check on (Settings, Key Vault).
  get "key-vault"() {
    const on = !/^(off|no|false|0)$/i.test(String(require("./settings").get("KEYVAULT_ITEM_CHECK") || "").trim());
    // Graph: who the readers are (directoryObjects/getByIds) for the deleted and guest checks.
    return { azure: on ? ["Reader", "Key Vault Reader (vaults on access policies: list on secrets, keys and certificates)"] : READER, graph: ["User.Read.All", "GroupMember.Read.All", "Application.Read.All"] };
  },
  "access-packages": { graph: ["EntitlementManagement.Read.All", "GroupMember.Read.All", "User.Read.All"], licence: "Entra ID P2 or ID Governance" },
  "role-assignments": { azure: READER, graph: ["User.Read.All", "GroupMember.Read.All", "Application.Read.All"] },
  "policy-check": { azure: READER },
  "internet-exposure": { azure: READER },
  "end-of-life": { azure: READER },
  // Microsoft's public release feeds: no Azure role and no Graph permission. Azure news marks "in use" from
  // the resource list the Architecture scan saved (that scan needs Reader), not from requests of its own.
  "azure-updates": { none: true, note: "No permission: Microsoft's public Azure Updates feed; in use comes from the Architecture scan's saved resource list" },
  "m365-roadmap": { none: true, note: "No permission: Microsoft's public Microsoft 365 roadmap feed" },
  certificates: { azure: READER },
  "backup-coverage": { azure: READER },
  resilience: { azure: READER },
  "resource-settings": { azure: READER },
  "exposure-paths": { azure: READER },
  "diagnostic-settings": { azure: READER },
  quotas: { azure: READER },
  ipam: { azure: READER },
  architecture: { azure: READER, graph: ["Application.Read.All"] },
  "firewall-policies": { azure: READER },
  "change-log": { azure: READER },
  // The administrative units part is an extra Graph check (src/tools/extraChecks.js, id admin-units).
  "privileged-roles": {
    graph: ["RoleManagement.Read.Directory", "User.Read.All", "GroupMember.Read.All", "Application.Read.All", "AuditLog.Read.All", "Policy.Read.All",
      "AdministrativeUnit.Read.All (the administrative units part, an extra Graph check)"],
    licence: "Entra ID P1 for the MFA and emergency access checks and for admins scoped to administrative units, P2 for PIM",
  },
  pim: {
    azure: READER,
    graph: ["RoleManagement.Read.Directory", "User.Read.All", "GroupMember.Read.All", "PrivilegedEligibilitySchedule.Read.AzureADGroup", "PrivilegedAssignmentSchedule.Read.AzureADGroup"],
    licence: "Entra ID P2",
  },
  // The risky users part is an extra Graph check (src/tools/extraChecks.js, id risky-users).
  accounts: {
    graph: ["User.Read.All", "AuditLog.Read.All", "IdentityRiskyUser.Read.All (the risky users part, an extra Graph check)"],
    licence: "Entra ID P1 (sign-in activity, authentication methods report, sign-in log); P2 for the risky users part",
  },
  // Extra Graph checks (on by default; Settings can turn them off): extra permissions, see src/tools/extraChecks.js.
  "directory-sync": { graph: ["Organization.Read.All"] },
  "secure-score": { graph: ["SecurityEvents.Read.All"] },
  // RoleManagement.Read.Directory, User.Read.All and GroupMember.Read.All: admins excluded from policies.
  "conditional-access": { graph: ["Policy.Read.All", "RoleManagement.Read.Directory", "User.Read.All", "GroupMember.Read.All"], licence: "Entra ID P1" },
  "app-permissions": { graph: ["Application.Read.All", "DelegatedPermissionGrant.Read.All", "Policy.Read.All"] },
  // AuditLog.Read.All and Reader are optional: without them the unused-app and disabled-app checks are skipped.
  "applications": { graph: ["Application.Read.All", "AuditLog.Read.All (optional: last sign-in of other companies' enterprise apps)"], azure: ["Reader (optional: Azure roles held by disabled apps)"] },
  "licence-coverage": {
    azure: READER,
    graph: [
      "LicenseAssignment.Read.All", "User.Read.All", "GroupMember.Read.All", "Policy.Read.All", "RoleManagement.Read.Directory",
      "EntitlementManagement.Read.All", "PrivilegedEligibilitySchedule.Read.AzureADGroup", "PrivilegedAssignmentSchedule.Read.AzureADGroup",
    ],
  },
  defender: { azure: READER },
  vulnerabilities: { azure: READER },
  "safety-nets": { azure: READER },
  "log-analytics": { azure: ["Reader", "Log Analytics Reader on the workspaces, if Reader alone cannot query them (the data query per workspace)"] },
  "azure-monitor": { azure: ["Reader", "Log Analytics Reader on the workspaces, if Reader alone cannot query them (heartbeat check)"] },
  updates: { azure: READER },
  "tenant-settings": { graph: ["Policy.Read.All"] },
  "resource-health": { azure: READER },
  subscriptions: { azure: ["Reader", "Reader at the Tenant Root Group, to see Owners given on management groups"] },
  "network-hygiene": { azure: READER },
  connectivity: { azure: READER },
  avd: { azure: READER },
  "access-lookup": {
    azure: READER,
    // The group report also reads Conditional Access, apps, access packages and licences with these defaults; its
    // optional parts (Intune, access reviews, the group's site, administrative units) say so when refused.
    graph: ["User.Read.All", "GroupMember.Read.All", "RoleManagement.Read.Directory", "PrivilegedEligibilitySchedule.Read.AzureADGroup",
      "Policy.Read.All (group report: Conditional Access)", "Application.Read.All (group report: apps)",
      "EntitlementManagement.Read.All (group report: access packages)", "LicenseAssignment.Read.All (group report: licence names)"],
    licence: "Entra ID P2 to see who can activate roles with PIM (eligible Azure roles come from the PIM scan)",
  },
};

function needsOf(toolId) {
  return NEEDS[toolId] || null;
}

module.exports = { needsOf, NEEDS };
