# Architecture

How the dashboard is built and deployed: first the big picture (high-level design), then the parts inside it
(low-level design). The diagrams are PNG pictures made from the sources next to them in `diagrams/` (Python with the official Azure icons for the building blocks, Mermaid text for sequences and flows). Names in `code` are settings, Terraform inputs or
files in this repo. Permissions per identity are listed in [permissions.md](permissions.md); every Terraform input
in the [Terraform module's README](https://github.com/Gooseankles/terraform-azurerm-ops-dashboard#readme).

- [1. Overview](#1-overview)
- [2. Azure resources (Terraform)](#2-azure-resources-terraform)
- [3. Identities: who talks to what](#3-identities-who-talks-to-what)
- [4. Signing in](#4-signing-in)
- [5. A scan run](#5-a-scan-run)
- [6. Customer tenants](#6-customer-tenants)
- [7. Network](#7-network)
- [8. Build and release](#8-build-and-release)
- [9. Inside the app (low-level design)](#9-inside-the-app-low-level-design)
- [10. Where data is kept](#10-where-data-is-kept)
- [11. Security controls in short](#11-security-controls-in-short)

## 1. Overview

One container on Azure App Service. People sign in with Entra ID; scheduled scans read Azure (ARM) and Entra
(Microsoft Graph) with the web app's managed identity, and store the results in a storage account. Nothing in Azure is
changed by the scans: every permission they use is a read permission.

![Overview of Cirrus Watch](diagrams/arch-overview.png)

<sub>Source: [arch-overview.py](diagrams/arch-overview.py)</sub>

| Part | What it is | Why |
|---|---|---|
| App Service (Linux) | One container, `always_on`, HTTPS only, TLS 1.2+ | Small, cheap, no servers to patch; the scheduler lives in the app |
| Container image | `node:26-alpine` (pinned by digest) without npm, runs as user `node`, port 7070 | Built by GitHub Actions on every push to `main`; pushed only if the Trivy scan finds no fixable critical or high problem |
| Storage account | Blob containers `dashboard` and `dashboard-<customer>` | Scan results and history survive restarts and redeploys; no account keys |
| Key vault | RBAC, soft delete, secrets named `dashboard-…` | Client secrets entered in Settings never sit on the app's disk |
| Sign-in app registration | Entra app with app roles, assignment required | Who may sign in and what they may do |
| Managed identities | System-assigned (scans, storage, vault) and user-assigned (SSO) | No secret exists for the home tenant |

## 2. Azure resources (Terraform)

The module lives in its own repo, [terraform-azurerm-ops-dashboard](https://github.com/Gooseankles/terraform-azurerm-ops-dashboard) (the module at its root,
a root configuration in `examples/default`). Dashed boxes are optional
(`create_history_storage`, `create_secret_vault`, `create_sso_app`, `create_role_groups`, `private_network`).

![Azure resources Terraform creates](diagrams/arch-azure-resources.png)

<sub>Source: [arch-azure-resources.py](diagrams/arch-azure-resources.py)</sub>

The image itself is not built by Terraform: the web app points at `image` (for example
`trozity/azure-ops-dashboard:0.18.0.0`) on Docker Hub and App Service pulls it.

App settings Terraform writes into the web app (the app reads them as environment variables):

| Setting | From |
|---|---|
| `AZURE_AUTH_TYPE=managed-identity` | Scans use the system-assigned identity |
| `DASHBOARD_AZURE_TENANT_ID`, `DASHBOARD_AZURE_CLIENT_ID`, `DASHBOARD_REDIRECT_URI` | Sign-in app |
| `DASHBOARD_FEDERATED_MI_CLIENT_ID` (or `DASHBOARD_AZURE_CLIENT_SECRET`) | Secretless SSO through the user-assigned identity |
| `STORAGE_ACCOUNT_URL`, `STORAGE_CONTAINER`, `HISTORY_RETENTION_DAYS` | History storage |
| `SECRET_VAULT_URL` | Secret vault |
| `DASHBOARD_TENANTS` | `customers` as JSON (no secrets) |
| `SESSION_SECRET` | `random_password`, kept in Terraform state |
| `DATA_DIR=/home/data`, `WEBSITES_PORT=7070` | App Service persistent storage and port |

## 3. Identities: who talks to what

Four kinds of identity. Only the customer apps use a secret, and that secret lives in the key vault.

![Identities and what each talks to](diagrams/arch-identities.png)

<sub>Source: [arch-identities.py](diagrams/arch-identities.py)</sub>

- **Shared SPN** = the web app's system-assigned identity. All home-tenant scans use it unless a tool has its own
  SPN override (`<TOOL_ID>_AZURE_CLIENT_ID`). History storage can have its own override too (`history-storage`).
- **SSO**: the sign-in app has a federated credential that trusts the user-assigned identity, so MSAL signs its token
  request with that identity's token instead of a client secret.
- **Customer tenants**: Entra does not let an app trust a managed identity of another tenant, so each customer has
  its own app registration with a client secret, entered only in Settings and kept in the key vault.

The app never uses a fifth one: with the module's `continuous_deployment` a user-assigned identity `id-<name>-deploy`
lets this repo's Promote to stable workflow restart the web app (GitHub OIDC through a federated credential, no
secret; a custom role that may only read and restart that web app). See [section 8](#8-build-and-release).

## 4. Signing in

![Sign-in sequence](diagrams/arch-sign-in.png)

<sub>Source: [arch-sign-in.mmd](diagrams/arch-sign-in.mmd)</sub>

The break-glass local account (`admin` + `DASHBOARD_ADMIN_PASSWORD`) skips Entra and always has the Admin role; ten
wrong passwords from one address lock that address for 15 minutes, and after 50 from all addresses together every
address that sent a wrong password in those 15 minutes is refused until they are over, even with the right password
(an address with no wrong password still gets in; SSO is not affected).

What each role may do (`src/access.js`):

| Role | Tenants it sees | Areas | Settings, audit log |
|---|---|---|---|
| `Admin` | all | all | yes |
| `User` | all | all | no |
| `Admin-<key>` | that customer | all | no |
| `User-<key>` | that customer | all | no |
| `<Area>.Read` | all | that area | no |
| `<Area>.Read-<key>` | that customer | that area | no |

Areas are Identity, Platform, Security and Cost (`TOOL_AREAS` in `access.js`; a scan can be in several). Anyone who
may see a scan in a tenant may run it (Run now) and accept or snooze its findings there. `<Area>.Run` roles from
older versions count as `<Area>.Read`.

## 5. A scan run

Each scan tool has a cron schedule (for example Accounts daily at 05:30), and anyone who may see a scan can press **Run now**. One
run covers the home tenant and every enabled customer tenant, one after another.

![A scan run](diagrams/arch-scan-run.png)

<sub>Source: [arch-scan-run.mmd](diagrams/arch-scan-run.mmd)</sub>

A tenant that fails keeps its last results, with the error noted on them; the other tenants still save. A tenant
whose scan failed shows as "partly checked" on the Compliance page. A run that takes longer than its deadline (45
minutes unless the tool or `SCAN_DEADLINE_MINUTES` says otherwise) counts as failed for that tenant, with "scan timed
out" as the error.

On read (`GET /api/tools/<id>/findings`) the app merges the tenants the person may see, adds subscription and tenant
names, and marks accepted or snoozed findings. Compliance tags are added in the browser (`public/compliance.js`), and so are the "How to fix" steps per kind
(`public/fixes.js`) and the Architecture drawing's reading of which firewall openings name what is picked (`public/openings.js`). These
three are plain scripts with a `module.exports` guard, so the tests and the docs generator load the same code the browser runs.

## 6. Customer tenants

![Customer tenants](diagrams/arch-customer-tenants.png)

<sub>Source: [arch-customer-tenants.py](diagrams/arch-customer-tenants.py)</sub>

- Terraform never touches a customer tenant; `terraform output customer_onboarding` prints the consent link and role
  commands an admin there runs once.
- Each customer's results go to its own container, so removing a customer is deleting one container. Settings →
  Remove does that and the rest in one go (`src/tenantRemoval.js`): the secret and notification link purged from
  the vault, the container, its settings and activity-log lines, the tenant entry; nothing is kept. Its Entra roles
  and groups go when the key is removed from `customers` in Terraform; until then the app ignores the tenant
  (`DATA_DIR/removed-tenants.json`).
- A tenant delegated with Azure Lighthouse can instead be scanned by the home identity like any other subscription.

## 7. Network

Default: the site is public on `https://<name>.azurewebsites.net` and storage and vault have public endpoints,
reached only with Entra tokens. Three optional layers:

- `allowed_ip_ranges` / `allowed_subnet_ids`: App Service access restrictions; everything else is refused before it
  reaches the app (the Kudu site follows the same rules).
- `private_network = true`: the web app joins a VNet. Storage and vault keep public access on, but their firewalls
  deny every network except the app's integration subnet, let in through service endpoints (no extra cost; module
  v1.9.0). `private_access = "private_endpoint"` uses private endpoints and private DNS zones instead (billed per
  endpoint and per GB).
- `app_private_endpoint = true` (needs `private_network`): the web app itself gets an inbound private endpoint and
  its public access stays on behind access restrictions that deny every network, so the site answers only inside the
  VNet and from networks joined to it (VPN, ExpressRoute or peering) that resolve `privatelink.azurewebsites.net`,
  plus any allowed IPs or subnets. The Kudu (scm) site follows the same rules (module v1.10.0, also with
  `continuous_deployment`).

![Network with private_network](diagrams/arch-network.png)

<sub>Source: [arch-network.py](diagrams/arch-network.py)</sub>

With `vnet_route_all = true` all outbound traffic goes through the VNet, so that VNet needs a NAT gateway or a
firewall to reach Docker Hub, ARM, Graph and `api.loganalytics.azure.com` (the Azure Monitor scan's heartbeat
query). Four scans also fetch public data once a day (no tenant data is sent).
The End of life scan fetches dates from `endoflife.date`; if it is blocked, the scan uses its last copy or the
built-in dates. The Vulnerabilities (CVEs) scan fetches CISA's Known Exploited Vulnerabilities list from
`www.cisa.gov` and EPSS scores from `api.first.org` (only CVE ids are sent); if they are blocked, the scan uses its
last kept copy, otherwise it ranks by Defender's severity only. `CVE_FEEDS = off` makes neither call. The Azure
updates and Microsoft 365 roadmap scans fetch Microsoft's release communications from `www.microsoft.com`
(`/releasecommunications/api/v2/azure` and `/m365`; the request holds only dates and fixed filters); if it is
blocked, the pages show the last kept copy. `RELEASE_FEEDS = off` makes neither call.

## 8. Build and release

![Build and release](diagrams/arch-build-release.png)

<sub>Source: [arch-build-release.mmd](diagrams/arch-build-release.mmd)</sub>

- Versions are `major.minor.revision.package` (feature, small change, docs only). The image tag and the git tag carry
  the same number. The Terraform module has its own versions (`v<major>.<minor>.<patch>` in its repo); set
  `image = ...:<version>` to pin the app.
- Every pushed image is signed with Sigstore cosign, keyless and by digest: GitHub's OIDC token gives `docker.yml` a
  short-lived certificate naming the repo, workflow and ref, and the signature goes to the public Rekor log. The
  job then checks that `:latest` and `:<version>` both name that signed digest. How to check it yourself is in
  [SECURITY.md](../SECURITY.md#check-the-image-signature).
- `stable` is moved by hand once a build has proven itself; nothing is rebuilt, the same image gets one more tag.
  The promote workflow first runs `cosign verify` on that digest (signed by `docker.yml` on `main` or a `v*` tag)
  and stops if it fails, so images up to 0.64.1.0 (unsigned) cannot be promoted.
- App Services deployed with the module's `continuous_deployment = true` then get the new stable at once: for each
  entry in the `STABLE_DEPLOYMENTS` repository variable (the module's `stable_deployment` output; IDs and names, no
  secret) a job in the GitHub environment `stable` signs in with `azure/login` (OIDC, as that app's deploy identity)
  and runs `az webapp restart`. App Service pulls the image again on every restart. The site's publishing password
  is never used.
- An hourly `docker.yml` check looks for a successful release of the exact `main` commit. If a bot merge skipped
  the push trigger or the release failed, the normal build runs. The Tuesday rebuild always runs to pick up Alpine
  fixes. Dependabot updates the pinned Node base image. After promotion, the workflow checks that `stable` points
  to the verified digest before any app restarts.
- The pushed image carries an SBOM and SLSA provenance as attestations (`sbom: true`, `provenance: mode=max`);
  `docker buildx imagetools inspect trozity/azure-ops-dashboard:<version> --format '{{ json .SBOM }}'` shows the SBOM.
- Every action in the workflows is pinned to a full commit SHA with its version as a comment (`# v7.0.1`);
  Dependabot moves the SHA and the comment together.
- Pull requests build the image but do not push it.
- `wiki.yml` mirrors `docs/` to the GitHub wiki after every change on main: `scripts/wiki-sync.mjs` makes one page per
  Markdown file (Home and the sidebar from `docs/README.md`) and turns the links between them into wiki links. Hand
  edits in the wiki are overwritten by the next run.

## 9. Inside the app (low-level design)

No build step: the server is plain Node.js (CommonJS), the front end is plain JavaScript files served as they are.

![Inside the app](diagrams/arch-inside-app.png)

<sub>Source: [arch-inside-app.mmd](diagrams/arch-inside-app.mmd)</sub>

### Tool contract

| Kind | Exports | Registered with | Routes |
|---|---|---|---|
| Scan | `{ id, label, schedule, run() }`, `run()` returns findings; optional `deadlineMinutes`, `replaces` | `registerScanTool` | `POST /api/tools/<id>/run`, `/accept`, `/unaccept`; `GET /findings`, `/history`, `/history/<ranAt>` |
| Action | `{ id, label, registerRoutes(app) }` | `registerActionTool` | its own (Access lookup) |

A finding is a plain object: `kind` (drives label, severity and compliance tags), `id` (stable across runs, used to
diff), `name`, `detail`, and where it applies `subscriptionId`, `resourceGroup`, `principalId`. The store adds
`firstSeen`, and `tenant` for customer findings.

A scan that took over older scans lists their ids in `replaces`. The first time its id is used in a tenant (a scan, a
page, a report) the store adopts the old data under the new id: the old latest results become one latest result
(`firstSeen` kept, so the first run reports only real changes), the old per-run indexes become one trend, snapshots
are written for the newest 60 run times (older runs stay in the trend but cannot be opened) and accepted findings
carry over. Finding kinds and ids stay the same across a merge. The old files are left in place; a replaced id
cannot be registered as a tool again.

Each tenant's `run()` has a deadline: `deadlineMinutes` when the tool sets it, else `SCAN_DEADLINE_MINUTES` (45).
Past it the registry stops waiting, records "scan timed out" for that tenant and frees it for the next run. ARM,
Log Analytics, Graph and storage requests give up after a timeout (`AZURE_REQUEST_TIMEOUT_SECONDS`, 60; storage 30)
and are tried again, as on 429, 500, 502, 503 and 504 (a Graph POST only on 429, 503 and 504): after the Retry-After
wait Azure asks for, else a random wait of half to all of 1, 2, 4 ... 60 seconds, and never past 15 minutes for one
request in all. Every request carries its own `x-ms-client-request-id` (Graph: `client-request-id`), named with
Microsoft's `request-id` in the error when it fails.

Adding a tool touches: `src/tools/<tool>.js`, `server.js` (register), `src/toolPermissions.js` (what it needs),
`src/settings.js` (SPN override and its settings), `public/app.js` (`TOOLS`, `KINDS`) and `public/compliance.js`
(controls per kind and `TOOL_KINDS`).

### Main API

| Route | Who | What |
|---|---|---|
| `GET /health` | anyone, no session | `{"status":"ok"}` (200) or `{"status":"stale"}` (503): no scheduled scan finished well in `HEALTH_SCAN_MAX_AGE_HOURS` (26) |
| `GET /auth/methods` | anyone | Which sign-in methods are set up and whether this browser is signed in; nothing else |
| `GET /api/me` | signed in | Name, roles, tenants, areas and the app version |
| `GET /api/tools` | signed in | Tools and the permissions each needs |
| `GET /api/tools/<id>/findings` | signed in | Latest results for the tenants the person sees |
| `POST /api/tools/<id>/run` | Anyone who may see the scan in that tenant | Start a scan (202, runs in the background) |
| `GET /api/report?month=` | signed in | Monthly report |
| `GET /api/cost/history[/<sub>]` | signed in | Cost history |
| `GET /api/certificates` | Anyone who may see the Certificates scan | Every certificate the last scan saw (In use) and every application gateway with its addresses, listeners and live checks (Application gateways), for the tenants the person sees |
| `GET /api/azure-updates` | Anyone who may see the Azure news scan | The kept Azure news, with In use marks from the tenants the person sees; `?count=1` answers only `{ count }` (the menu and the overview card) |
| `GET /api/m365-roadmap` | Anyone who may see the Microsoft 365 roadmap scan | The kept Microsoft 365 roadmap (the same list for every tenant); `?count=1` answers only `{ count }` |
| `GET/POST /api/settings`, `/api/tenants` | Admin | Settings and customer tenants (secrets go to the vault) |
| `POST /api/tenants/<key>/remove` | Admin | Delete a customer tenant and everything held for it (the body repeats the key); the reply lists what was deleted and what failed |
| `POST /api/tenants/<key>/restore`, `DELETE /api/tenants/<key>` | Admin | Undo a removed Terraform tenant (its data stays deleted); drop a Terraform tenant's Settings changes |
| `GET /api/audit` | Admin | Audit log |
| `GET /api/logs` | signed in | Activity log, filtered to the person's tenants |

## 10. Where data is kept

![Where data is kept](diagrams/arch-data.png)

<sub>Source: [arch-data.py](diagrams/arch-data.py)</sub>

| Data | Kept | How long |
|---|---|---|
| Scan results and history | Blob (or `DATA_DIR`) | `HISTORY_RETENTION_DAYS`, default 365 |
| Cost history | Blob (or `DATA_DIR`) | As long as you like |
| Secrets typed in Settings | Key vault (or the JSON files when no vault) | Until changed |
| Settings, sessions | `/home/data` | Sessions 8 h |
| Activity log, audit log | `/home/data/logs` | Audit: `AUDIT_RETENTION_DAYS`, default 365 |

`/home` on App Service is persistent shared storage (`WEBSITES_ENABLE_APP_SERVICE_STORAGE=true`), so settings,
sessions and logs survive restarts and new images. With more than one instance they would be shared, but the
scheduler is in-process (every instance would run every scan), so run **one instance**: scale the plan up, not out.

## 11. Security controls in short

| Area | Control |
|---|---|
| Secrets | None for the home tenant (managed identities, federated credential); customer secrets only in the key vault; storage account keys off |
| Least privilege | Read-only ARM roles and Graph permissions; Graph permissions beyond the default set only for the extra Graph checks (`EXTRA_GRAPH_CHECKS`, on by default, a tenant can turn them off; never inherited by a customer tenant); optional per-tool identities; the vault role is on that one vault |
| Sign-in | Entra with PKCE and state check; assignment required and an app role required; local admin limited per address and across all addresses; sign-in errors show a reference, the detail stays in the server log |
| Sessions | Server-side, httpOnly, Secure on HTTPS, SameSite=Lax, 8 hours, regenerated at sign-in |
| Browser | Strict Content-Security-Policy (own scripts only), no framing, nosniff, HSTS |
| Tenant isolation | One container per customer; every read and run checks the person's tenant scope |
| Traceability | Audit log of sign-ins, page views, lookups and changes (never secret values); activity log of every scan |
| Network | HTTPS only, TLS 1.2+, FTPS off; optional IP restrictions and private endpoints |
| Container | Alpine Node 26 with security updates, production dependencies only, no npm, runs as non-root `node`; Trivy scan before every push (results in the GitHub Security tab), SBOM and provenance attestations, cosign keyless signature checked before `stable` moves, actions pinned by commit SHA, Dependabot weekly |
| Deployment | Continuous deployment through GitHub OIDC with a restart-only role; publishing credentials (basic authentication) off, Kudu site behind the same access restrictions |
