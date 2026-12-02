# Where data is kept

What the dashboard stores, where, and for how long. Back-up and restore steps are in
[operations.md](operations.md#back-up-and-restore); the layout inside a container is in
[architecture.md](architecture.md#10-where-data-is-kept).

- **Scan results and run history, cost history, the Azure Virtual Desktop host pool list**: in an Azure Storage blob container when `STORAGE_ACCOUNT_URL` is
  set (reached with an Entra token; account keys can stay off), otherwise under `DATA_DIR` (default `./data`).
  Each customer tenant has its own container, `dashboard-<key>` (on disk `DATA_DIR/tenants/<key>`), so one
  customer's data never sits next to another's. Runs are kept for `HISTORY_RETENTION_DAYS` (default 365; the Terraform module sets 730).
  With Terraform's `private_network = true` the storage account's firewall denies every network except the web
  app's integration subnet (a service endpoint; with `private_access = "private_endpoint"` only its private
  endpoint); its public network access stays on.
- **Client secrets and notification links entered in Settings** (SPN overrides, customer tenants, notifications): in an Azure key vault when
  `SECRET_VAULT_URL` is set (Terraform creates one; the app reads and writes it with its managed identity, as
  secrets named `dashboard-…`), otherwise in `settings.json` / `tenants.json` under `DATA_DIR`. Secrets already in
  those files move to the vault at start-up, and are removed from the file once the vault has them. If the vault
  cannot be reached, the dashboard still starts, says so on the tools that need a secret, refuses to save new
  secrets and retries every minute. `GET /api/secret-store` (Admin) shows which store is in use.
- **Accepted and snoozed findings**: with each tenant's scan results (`suppressions/<tool>.json`).
- **The Azure Monitor inventory** (`azure-monitor/inventory.json`, with each tenant's scan results, rewritten by
  every scan): the machines with their agent, collection rules, destination workspaces and whether a log alert
  reads them (`machines[].alert`: `workspace`, `scope`, `none`, or null when not judged), the alert rules, the
  counts the page opens with (`summary`) and where the enabled log alerts look (`alertWorkspaces`: `source` is
  `rules`, `setting` or null, `names` the workspaces). A tenant with the check off gets only `off: true`.
- **The Log Analytics inventory** (`log-analytics/inventory.json`, with each tenant's scan results, rewritten by
  every scan): `workspaces` (retention, daily cap, solutions, counts, GB and the biggest tables), `sources` (one row
  per resource and workspace: how it is set up, tables, GB, last record, mode and status; the 5000 biggest, with
  `sourcesTotal` and `capped`), `rules` (each enabled log alert with the tables its query reads and whether they got
  data) and `diagnosticsAt` (when the diagnostic settings it used were saved). The Diagnostic settings scan saves
  `diagnostic-settings/workspaces.json` for it: each resource and subscription with the settings that send logs to
  a workspace, and their destination mode.
- **The certificate inventory** (`certificates/inventory.json`, with each tenant's scan results, rewritten by every
  scan): `certs`, every certificate the last scan saw with where it is used, expiry and state (the In use tab), and
  `gateways`, every running application gateway with its frontends (public IP and DNS name, private IP) and
  listeners (port, host names, certificate and its state, and `checks`: what each address answered live, or
  `unreachable` / `unchecked`) for the Application gateways tab.
- **Other Settings page overrides and sign-in sessions**: under `DATA_DIR`. A sign-in ends after 8 hours without use
  and at the latest 24 hours after signing in. In Docker, map `DATA_DIR` to a volume, or every image update signs
  everyone out.
- **Cleanup savings** (orphaned resources deleted after they were found): `savings/orphaned-resources.json` per tenant.
- **Public data copies**: `eol-dates.json` (end-of-support dates from endoflife.date) and `cve-feeds.json` (CISA's
  Known Exploited Vulnerabilities list and EPSS scores from FIRST) and `release-feeds.json` (Microsoft's Azure
  updates and Microsoft 365 roadmap) under `DATA_DIR`, refreshed at most once a day and used as they are when a source
  cannot be reached. They hold no tenant data.
- **Azure news in use**: `azure-updates/in-use.json` per tenant, the products from the Azure news list that the
  tenant's resources use (worked out from the Architecture scan's resource list at each run).
- **Activity log** (scan runs): JSON lines in `runs.jsonl`, under `DATA_DIR/logs` when `DATA_DIR` is set, otherwise `./logs`.
- **Audit log** (who opened and changed what): `audit.jsonl` next to it, kept `AUDIT_RETENTION_DAYS`.
- **A removed customer tenant** (Settings → Remove) leaves nothing behind: its secrets are purged from the vault,
  its container or folder deleted, its settings, notification link, queue and activity-log lines dropped. Only the
  audit line of the removal stays. A tenant Terraform still sets is listed in `DATA_DIR/removed-tenants.json` and
  ignored until it is removed from Terraform too ([Customer tenants](guides/customer-tenants.md#remove-a-customer)).

`.env`, `data/` and `logs/` are ignored by git; never commit real secrets.
