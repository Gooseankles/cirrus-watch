# Permissions

Every identity the dashboard uses and the access it needs, in one place. The scans only read; nothing here lets
the dashboard change a customer's resources.

| Identity | Where | Made by |
| --- | --- | --- |
| [Shared SPN](#shared-spn-home-tenant) | Home tenant | Terraform (the web app's system-assigned identity) |
| [Customer tenant app](#customer-tenant-app-other-tenants) | Each customer tenant | The customer, by hand |
| [Per-tool SPN](#per-tool-spn-optional) | Home tenant | You, optional |
| [Web app's own data](#web-apps-own-data) | Home tenant | Terraform |
| [SSO app](#sso-app) | Home tenant | Terraform, or by request |
| [Whoever runs Terraform](#whoever-runs-terraform) | Home tenant | — |

## Shared SPN (home tenant)

The web app's system-assigned managed identity. Every tool without its own SPN scans the home tenant with it.
Terraform grants all of this through `shared_spn_access` and `grant_graph_permissions`.

**Azure roles**, on each subscription to scan, or once on a management group so new subscriptions are picked up
automatically:

| Role | Used for |
| --- | --- |
| Reader | Every scan: resources, Resource Graph (including Advisor, backup items and resource changes), metrics, diagnostic settings, role assignments, NSG rules, route tables, private endpoints and VNet peerings (for exposure paths), storage container and database firewall lists, App Service config (site settings such as remote debugging and FTP), AKS versions and settings, Recovery Services vault usage and recovery points, quota usage, Defender for Cloud secure scores, recommendations, plans and vulnerability findings (CVEs; the findings exist only where a Defender plan scans: Defender for Servers, Defender CSPM or Defender for Containers), budgets and resource locks, virtual network subnet usage, Azure Policy (including the `checkPolicyRestrictions` probes, a read operation), Azure Monitor (agents, data collection rules, alert rules, action groups, workspaces, and a `Heartbeat` query per Log Analytics workspace through the Logs Query API, `api.loganalytics.azure.com`; give Log Analytics Reader on the workspaces if Reader alone is refused; the Log Analytics scan runs one `find` query over all tables per workspace the same way, summed per resource and table), Update Manager assessments, installations and maintenance configurations, Resource Health and Service Health events, subscription state and management group placement (Reader at the Tenant Root Group also shows Owners given on management groups; without it, a subscription whose only Owner is inherited shows as "No Owner"), storage lifecycle policies, WAF policies and public DNS record sets (network hygiene also looks up CNAME targets in public DNS, so the app needs outbound DNS), VPN connection status, ExpressRoute circuits and peerings, private endpoint DNS zone groups and the health metrics of application gateways, load balancers and Front Door (connectivity health), application gateway settings and the public IPs and DNS names of their frontends (Certificates; the listener certificates' public part comes with the gateway, so no Key Vault permission is used), role assignments held by disabled enterprise apps (Applications; skipped without Reader) |
| Cost Management Reader | Cost anomalies and cost history |
| Key Vault Reader | For the Key Vault item check (`KEYVAULT_ITEM_CHECK`, on by default; turn it off if you do not grant this role). Names and expiry dates of secrets, keys and certificates on RBAC vaults; never a secret's value |

With the item check on, a vault still on access policies needs a policy for the identity with **list** on secrets,
keys and certificates instead of Key Vault Reader. A vault whose firewall keeps the dashboard out shows as "Items not checked".

Azure Virtual Desktop needs nothing beyond Reader: host pools, application groups, workspaces and scaling plans come
from Resource Graph, and each host pool's session hosts from ARM (`Microsoft.DesktopVirtualization/hostpools/sessionhosts/read`,
part of Reader). Host pool registration tokens are not read, since that needs write access.

**Microsoft Graph application permissions**, with admin consent:

| Permission | Used for |
| --- | --- |
| `User.Read.All` | Accounts: every user with its type, state and sign-in activity; Access lookup (search people by name and find them), names of role holders; PIM: names, guest and disabled state of everyone with PIM access; Privileged roles: group owners' and scoped admins' user type and account state (its guest owners and administrative units parts) |
| `GroupMember.Read.All` | Group memberships and group search (access lookup, with the chain through nested groups; access review; privileged roles: members of groups that hold an admin role; Conditional Access: members of role groups and excluded groups, for the admins excluded from policies; access packages: who is in each approver group; PIM: members and owners of groups that hold a role; privileged roles, the guest owners part: every group's owners) |
| `Application.Read.All` | Applications: app registration secret and certificate expiry, app owners, federated credentials (and their subjects), redirect URIs and supported account types, and the service principals (enterprise apps: SAML signing certificates, credentials on the service principal, assignment required, owners); Architecture: which app registration signs people in to which web app |
| `EntitlementManagement.Read.All` | Access packages (only matters with Entra ID Governance / P2) |
| `RoleManagement.Read.Directory` | Privileged roles: who holds Entra admin roles, PIM eligibility (PIM needs P2); PIM: role settings and eligibility; access lookup: a person's or group's Entra roles; Conditional Access: which admins a policy leaves out |
| `AuditLog.Read.All` | Accounts (last sign-in, the authentication methods report, the sign-in log for its legacy sign-ins part) and admins' MFA registration (Privileged roles); PIM: when each person last activated an Entra role (PIM activation events in the directory audit log; Microsoft offers PIM's own request list only with a ReadWrite permission, which the app does not ask for); all need Entra ID P1 or P2. Applications: last sign-in of other companies' enterprise apps (the beta `reports/servicePrincipalSignInActivities` report; that check is skipped when it is refused) |
| `Policy.Read.All` | Conditional Access policies, security defaults and the user consent setting (Conditional Access needs P1); privileged roles: which Global Administrators the policies leave out (emergency access accounts); Entra tenant settings: the authorization, cross-tenant access (default and partners) and authentication methods policies |
| `DelegatedPermissionGrant.Read.All` | App permissions: delegated consents given to apps |
| `LicenseAssignment.Read.All` | Licence coverage: the licences the tenant owns |
| `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup` | Licence coverage: who is eligible or time-bound in PIM for Groups; PIM: who can activate a group membership, and when they last did; access lookup: groups a person or group may join with PIM, and the roles that come with them |

Key Vault looks up who holds read access to each vault (`directoryObjects/getByIds`) with `User.Read.All`,
`GroupMember.Read.All` and `Application.Read.All`, for its deleted-identity and guest checks; without them those two
checks are skipped and the log says why. Microsoft's page for that call lists `Directory.Read.All`, but the narrower
set is accepted: each one returns the object types it covers.

**Extra Graph permissions** for the extra Graph checks. The checks are on by default (Settings → Extra Graph
checks, `EXTRA_GRAPH_CHECKS`: blank or `all` = every check, a comma list = only those, `none` = off, no requests).
In the home tenant, Terraform's `extra_graph_checks` grants the permissions (all four by default); a customer tenant
adds them to its own app registration, or sets its own list or `none` on its own tab (it never uses the home
tenant's value). While a permission is missing the scan reports one error entry naming it, nothing else.

| Check (`extra_graph_checks` value) | Permission | Used for |
| --- | --- | --- |
| `risky-users` | `IdentityRiskyUser.Read.All` | Accounts, the risky users part: users at risk or confirmed compromised in Entra ID Protection. Needs Microsoft Entra ID P2; without it the part writes an info line in the log and reports nothing |
| `secure-score` | `SecurityEvents.Read.All` | Microsoft Secure Score: the daily score snapshots and the improvement actions |
| `admin-units` | `AdministrativeUnit.Read.All` | Privileged roles, the administrative units part: the units and the members of restricted ones (scoped admins come through `RoleManagement.Read.Directory`) |
| `directory-sync` | `Organization.Read.All` | Directory sync: whether the tenant syncs from on-premises and when it last did (with less, Graph returns the organization without those fields) |

The group report in Access lookup uses the default permissions above. Some parts need more and show "Could not get
this info" with the missing permission until it is granted: Intune assignments (`DeviceManagementConfiguration.Read.All`,
`DeviceManagementApps.Read.All`), access reviews (`AccessReview.Read.All`), the Microsoft 365 group's SharePoint site
(`Sites.Read.All`) and administrative units (`AdministrativeUnit.Read.All`, the `admin-units` extra Graph check).

The guest owners part of Privileged roles needs no extra permission beyond `GroupMember.Read.All` and `User.Read.All`. If Graph refuses reading all groups with their owners in one call, it reads them group by group.

All of these only read. Without P1 the Accounts scan and the admin MFA check report that the licence is missing (the
legacy sign-ins part of Accounts only notes it in the log and reports nothing); the other checks still run.

No Entra directory role is needed.

**Licence coverage** counts licences the way Microsoft does: one per member user who benefits, not one per feature
switched on. P1 for everyone in scope of an enabled Conditional Access policy; P2 (or ID Governance) for people in
scope of a risk-based policy, with an eligible or time-bound PIM assignment (Entra roles, Azure roles, PIM for Groups)
or with an access package; ID Governance for access packages that use auto-assignment or custom extensions. Guests
are billed per monthly active user instead and are shown apart. Not counted: PIM approvers and access reviews.

## Customer tenant app (other tenants)

Each customer tenant has its own app registration, made in that tenant by the customer (Terraform never touches a
customer tenant). It needs **the same access as the shared SPN, granted in the customer's tenant**:

1. **App registration**: single tenant. Its Application (client) ID goes in Terraform's `customers.<key>.client_id`
   or in Settings → Customer tenants.
2. **Client secret**: Certificates & secrets → New client secret. Paste the value in Settings → Customer tenants →
   Edit; it is kept in the dashboard's key vault and never shown again. Note the expiry date: the dashboard stops
   scanning that tenant when it runs out. (A managed identity or federated credential cannot be used across tenants;
   Entra refuses it with AADSTS700236.)
3. **Entra (Microsoft Graph)**: API permissions → Microsoft Graph → **Application** permissions `User.Read.All`,
   `GroupMember.Read.All`, `Application.Read.All`, `EntitlementManagement.Read.All`, `RoleManagement.Read.Directory`,
   `AuditLog.Read.All`, `Policy.Read.All`, `DelegatedPermissionGrant.Read.All`, `LicenseAssignment.Read.All`,
   `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, then **Grant admin consent**
   (needs a Privileged Role Administrator or Global Administrator in that tenant). No directory role. Add the
   [optional permissions](#shared-spn-home-tenant) only for the extra Graph checks that tenant turns on.
4. **Subscriptions (Azure RBAC)**: `Reader` and `Cost Management Reader` (plus `Key Vault Reader` only for the
   optional Key Vault item check) for the app's
   service principal on each subscription to scan, or on a management group (the tenant root group's ID is the
   tenant ID) to cover all of them:

   ```sh
   az role assignment create --assignee <client-id> --role "Reader"                 --scope /subscriptions/<id>
   az role assignment create --assignee <client-id> --role "Cost Management Reader" --scope /subscriptions/<id>
   # only with the Key Vault item check on:
   az role assignment create --assignee <client-id> --role "Key Vault Reader"       --scope /subscriptions/<id>
   ```

   Giving these needs Owner, User Access Administrator or Role Based Access Control Administrator there.

`terraform output customer_onboarding` prints these steps per customer, with that customer's subscription IDs
filled in. Settings → Customer tenants → Test checks that the app can sign in to Azure and to Graph; a missing role or Graph
permission shows up later as an error entry on that tool's page, never as an empty result. Test also lists what is
missing: Graph application permissions from the `roles` claim of the app's Graph token (only consented ones are in
it), and the roles above on each subscription the app can see (assignments on a management group above count; a role
given through a group is not seen). The shared SPN's and each SPN override's Test connection do the same for the
tools they serve, and a failed scan shows the permissions its tool needs.

A customer delegated to your tenant with **Azure Lighthouse** needs none of this: give the shared SPN the Azure roles
in the delegation and it scans those subscriptions like its own (Graph-based tools then only see your home tenant).

Azure news and Microsoft 365 roadmap need no permission at all: they read Microsoft's public release feeds from
`www.microsoft.com` once a day, without signing in and with nothing about the tenant in the request. The "In use"
marks on Azure news come from the Architecture scan's stored resource list, so no extra read is made. They have no
per-tool SPN setting. The tenant's own Message center (Microsoft Graph `ServiceMessage.Read.All`) is not used.

## Per-tool SPN (optional)

A tool can scan as its own service principal (Settings → Per-tool SPNs (advanced), at the bottom of the Home tab, or `<TOOL_ID>_AZURE_CLIENT_ID` and friends
in `.env`). It needs only what that tool uses from the lists above, for example Cost Management Reader for the cost
tools or `Application.Read.All` for app secret expiry.

## Web app's own data

The web app's system-assigned identity also gets, on the dashboard's own resources only:

| Role | On | Used for |
| --- | --- | --- |
| Storage Blob Data Contributor | The history storage account | Scan results and run history (`create_history_storage`) |
| Key Vault Secrets Officer | The dashboard's secret vault | Client secrets entered in Settings (`create_secret_vault`) |

People in `secret_vault_admin_ids` also get Key Vault Secrets Officer on the secret vault, to see or fix a stored
secret in the portal. Nobody else can read those secrets.

## SSO app

The app registration people sign in with. It reads no data: it has the delegated permissions `openid` and
`profile` (admin consent, `grant_sso_consent`), the app roles Admin, User, Admin-&lt;key&gt; and User-&lt;key&gt;,
and a federated credential for the user-assigned identity, so it has no secret.

## Whoever runs Terraform

A person or a pipeline service principal in the home tenant:

| Needs | For |
| --- | --- |
| Contributor on the subscription | The resource group, App Service, storage account, key vault and network |
| Owner, User Access Administrator or Role Based Access Control Administrator | Role assignments: on each `shared_spn_access` scope, and on the dashboard's own resource group (storage, secret vault) |
| Rights to register resource providers on the subscription | `Microsoft.Web`, `Microsoft.Storage`, `Microsoft.ManagedIdentity`, `Microsoft.KeyVault` (or remove `resource_providers_to_register` from `versions.tf` if they are already registered) |
| Network Contributor (subscription or existing VNet) | `private_network = true` |
| Entra: Application Administrator | The SSO app registration (`create_sso_app`) |
| Entra: Privileged Role Administrator or Global Administrator | The Graph permissions for the shared SPN (`grant_graph_permissions`; set `false` and ask an admin otherwise) |
| Entra: Groups Administrator (or `Group.ReadWrite.All`) | Role groups (`create_role_groups`) |
| Graph application permission `DelegatedPermissionGrant.ReadWrite.All` (pipeline SP only; a person needs Application Administrator) | Admin consent for sign-in (`grant_sso_consent`) |

For a pipeline service principal, the Entra roles above are directory roles assigned to it (or the matching Graph
application permissions: `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `Group.ReadWrite.All`).
Terraform never writes a secret into the vault, so it needs no access to the vault's data, and it never touches a
customer tenant.
