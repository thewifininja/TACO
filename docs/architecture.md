# Architecture and pilot scope

## Application

The proposed stack is Python, Django, and PostgreSQL. Use a modular monolith with separate services for identity sync, policy, credentials, infrastructure, reconciliation, jobs, and administrative access. Persist identity and policy state so a preview can identify the input revision it used.

## Operator interface

Every browser-facing screen belongs to the custom TACO interface, including sign-in, administrative workflows, and operator-facing errors. Django supplies internal services such as routing, authentication, authorization, sessions, CSRF protection, and database access. Leave `django.contrib.admin` uninstalled and register no Django admin routes in any environment.

Use server-rendered TACO templates with custom HTML and CSS for the pilot. They ship in the same application image and work with Django's session and form handling. Add small JavaScript enhancements where they simplify a workflow. The operator interface provides sign-in, directory connection status, sync history, and group membership and deployment previews in their respective workflows.

Use the Local Users screen as the design reference for operator lists. Keep the search field and submit icon on one line. Place a funnel beside each filterable column label and highlight active filters. Give table headers a distinct background and divider, and keep them visible as long lists scroll inside the table. Use compact buttons for row actions and reserve icon-only buttons for familiar actions such as editing. Style text links with the accent color and a visible keyboard focus indicator.

First startup prompts for an administrator username and password on the local console. Browser setup requires direct HTTPS, the loopback bind setting, and a localhost request. The application creates the administrator and records setup completion in one transaction. The database marker keeps browser setup closed even if the operator account is later deleted.

## Deployment

The Compose deployment uses one application image for web, workers, and one-time migrations. PostgreSQL uses a persistent volume and a private connection. Only the web service is exposed through the operator's HTTPS ingress. Mount deployment secrets separately from the image. The default deployment uses mock data. The workers have outbound connectivity. UI-managed Google credentials are encrypted with a local directory key mounted separately from the image. A Compose override supports deployment-managed Google credentials. The [release workflow](../CONTRIBUTING.md#versions-and-releases) verifies the stack on AMD64 and ARM64, publishes the tagged images, and creates the GitHub Release.

Portable backups stream PostgreSQL table data from one consistent snapshot into a passphrase-encrypted archive. The worker can publish that archive to an administrator-configured SFTP, SMB 3, or FTP/FTPS destination. It renames the completed remote file after upload and records the destination with the job. Restore verifies the schema and uses a single transaction on a fresh database. The recovery volume or directory holds imported key material separately from the database. Sessions, backup destinations, and schedules are established by the target installation. [Backup and restore workflow](deployment.md#portable-backups-and-disaster-recovery)

Bulk regeneration saves a preview of the selected identities, key revisions, and generation settings. An administrator approves that preview for immediate or one-off execution. The directory worker locks and revalidates it before replacing credentials and queuing FortiGate previews in the same transaction. An opt-in replacement email records the approved recipient and current managed placements. Verified deployment of the approved revision makes the message available to the mail worker, which rechecks the recorded placements, revision, and address before sending. Pending regeneration and replacement email approvals belong to the source installation. A restored instance needs fresh approval for a new replacement job. [Bulk regeneration workflow](deployment.md#regenerate-keys-in-bulk)

## External directory connections

Support independent external connections running side by side. A school could sync staff from Google Workspace and students from Microsoft Entra ID, then apply a distinct policy to each. Keep the connection identity, adapter type, provider tenant, secret reference, schedule, and sync health at the connection boundary. Each connection has its own last complete snapshot. An outage or deletion in one connection affects only its snapshot and policy scope.

Identify imported users, groups, and OUs by connection and provider object ID. Names and emails are display and search attributes. Where records overlap across connections, any account linking must be explicit. Adapters advertise the capabilities they support, so rules can use Google OUs where available and use groups for a provider that exposes a different organizational model.

Administrators can add and manage multiple Google Workspace and Microsoft Entra ID connections from the Remote User Sources table and source-type picker. A persistent connection has a stable UUID, an immutable Workspace customer ID or Entra tenant ID, and encrypted provider credentials. The worker dispatches queued work by connection and queues due syncs for enabled named sources. Remote Users reads the latest successful sync per source, with optional source and name/email filters. Sample data is selected explicitly and stays outside the configured-source list. Disabling a connection or editing its credentials invalidates active syncs and retains the last successful snapshot.

## Microsoft Entra ID

The Entra adapter uses Microsoft Graph v1.0 application permissions to page through users and groups. It reads direct group membership in groups of up to 20 Graph subrequests and retries throttled reads within the sync deadline. The same complete-snapshot publish path and connection-specific IDs drive mapping, key issuance, and FortiGate previews. Entra has a synthetic root organization because administrative units and nested memberships are outside the connector’s scope. [Microsoft Graph JSON batching](https://learn.microsoft.com/en-us/graph/json-batching)

## Google Workspace pilot

Google Workspace is the first identity provider. The initial workflow is read-only directory sync and an eligibility preview.

- Import users, groups, memberships, and OUs. Scope identifiers to the provider connection. Resolve user OU paths against the imported OU hierarchy and store policy selections by Google resource ID.
- Support group-only and OU-only policies and explicit any/all matching when both are present. Make inclusion of child OUs an explicit setting. Exclude suspended users by default.
- Operators request manual full syncs from the custom UI and can schedule recurring syncs. The worker claims durable requests with a 35-minute lease that another worker can reclaim on expiry. Google reads have a 30-minute deadline and retry selected throttling and server responses. Publish the normalized snapshot and any opted-in membership reconciliation and missing PSK issuance in one transaction. Keep the last successful data available when a sync fails and surface the failed run.
- The pilot evaluates direct group membership. Confirm whether the intended access groups require nested membership before enabling downstream access changes.
- The Google adapter uses read-only Directory API scopes and a service account with domain-wide delegation. Keep the service account key outside the image and repository. See the [deployment guide](deployment.md) for setup.
- Use mocks to exercise policy previews and failure handling before connecting a live directory.

## Local directory

Store manually managed network identities and local groups in their own tables. Local usernames and group names are unique regardless of case. Local group memberships are editable and disabled local identities remain available for review. Local previews evaluate enabled status and direct group membership from current records. Administrator accounts and external directory snapshots have separate lifecycles.

## User groups

Local groups have manually managed membership through the Local Users editor. Remote group definitions reference one persistent remote directory connection. TACO-defined remote groups are separate from groups imported in directory snapshots. Each remote group can save one source group or OU mapping, using a provider object ID. Preview lists changes to membership, and applying a signed preview updates only the selected group with an audit event. Application requires the latest sync to have succeeded and rejects stale previews or missing selectors. A named sample connection exercises the same workflow without a live tenant.

## Credentials

The credentials module stores one current WPA2 key per enabled local identity in the pilot, either manually entered or randomly generated from operator-selected length bounds and character sets. It binds authenticated ciphertext to that identity and stores the encryption key outside PostgreSQL. Only the web process receives the key mount. Key writes compare the submitted revision under a lock to prevent stale or duplicate replacements. An explicit reveal writes an audit event before sending the uncached response.

Wi-Fi delivery runs in the SMTP worker. A queued job stores the recipient, placement, and revision. Bulk delivery rechecks a signed preview against current recipient and deployment state, queues eligible revisions once, and records the approving administrator. A single-user edit can register an email intent in the same transaction as the key revision. Both paths reuse the existing mail worker. The worker revalidates those references before decrypting the passphrase in memory and rendering the text and optional HTML parts. Automatic onboarding is a separate per-policy option. Administrator previews and test sends use a sample passphrase.

## Later milestones

The remote issuance pilot below defines credential scope. Confirm secure handoff and removal timing before enabling automatic delivery or revocation. Validate FortiGate capabilities, API write boundaries, ownership, and revocation behavior in a lab before enabling infrastructure writes. Keep deployment mappings separate from credential issuance so changing a destination can reuse an existing credential.

### Wi-Fi key schedules

Each FortiGate connection keeps its last complete schedule scan, scoped to its management origin and VDOM. Deployment policies select a schedule name or implicit Always. A credential can inherit that default, choose Always, or name a different schedule. The preview resolves the effective schedule against each target’s inventory, and provisioning checks the live schedule catalog and confirms assignment in the key read-back. Existing-key schedule changes require a signed preview and explicit approval.

### Scheduled FortiGate previews

The worker claims due schedules backed by PostgreSQL. Each schedule belongs to a FortiGate connection, management address, VDOM, and selected MPSK profile. A row lock advances the next run atomically with creating a run record. A uniqueness constraint prevents overlapping claims for the same schedule. Timed-out runs are marked failed, and their workers can no longer publish.

A successful source import compares a normalized snapshot digest and checks only groups used by active FortiGate policies for changes to projected membership or applied identities. Equivalent snapshots preserve applied mappings. Applied membership, local user edits, credential changes, and deployment policy edits also mark affected profiles in the same database transaction. The worker coalesces pending changes per profile and records whether each preview was triggered by an input change, a periodic drift check, or both.

Scheduled runs read live inventory and reuse the interactive planner without an operator or approval token. They store action counts and non-secret proposal details while preserving the last successful result through failures. Manual changes use a fresh interactive preview and the existing server-side approval checks.

An administrator can opt a profile into remote key automation. A successful scheduled preview queues a separate worker claim. The worker rechecks the target scope, source snapshots, applied mappings, policy precedence, capacity, and live inventory. It applies one verified batch per claim and reevaluates before continuing. A committed claim marks work that may have reached FortiGate even if the process exits before committing the placement updates. The worker leaves such profiles paused for operator review. Previously held removals cannot become automatic solely because a later preview shows a smaller percentage.

### Proposed FortiGate placement

Map a TACO access policy to an infrastructure target and access settings. The FortiGate adapter resolves those settings to a controller, VDOM, wireless profile, and one or more MPSK groups with the assigned VLAN. TACO user group membership and logical credential identity stay independent of physical placement. If Staff and Students both match for the same Wi-Fi scope, policy precedence selects one access result before placement.

For the pilot, discover administrator-created profiles and groups, then require the operator to select their write scope. Let TACO manage only attributable entries inside that scope. Explore opt-in creation of additional TACO-owned groups under an approved profile once creation, permissions, and update granularity are validated against the target FortiOS. Existing groups discovered during onboarding do not automatically grant write permission. [FortiOS MPSK profile CLI reference](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/172620/config-wireless-controller-mpsk-profile)

If one logical access class needs multiple physical groups, persist the per-credential placement. Use existing capacity for new entries and propose additional groups when necessary. Keep the same VLAN across a class’s groups and avoid moving existing entries during routine syncs. Capacity checks should combine pending reservations, existing entries, operator headroom, and applicable limits for the parent, VDOM, and system. Validate actual model and firmware limits before making assumptions about scale. When capacity is exhausted or unknown, report it in the preview and leave the proposed entries pending. [FortiOS table limits](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/618565/print-tablesize)

Read-only inventory discovery and the offline placement estimator are available for lab validation. Discovery reads the FortiOS profile collection and emits group names, VLANs, and counts. The estimator accepts confirmed capacity constraints and models additional entries in approved groups and optionally proposed new groups. Infrastructure stores FortiGate connections, selected profiles, and deployment policies. Each policy binds one local or remote TACO group to an address, VDOM, profile, and VLAN with operator-selected placement constraints. Dry-run inputs are separate from saved policy values. Its setup separates connection settings from profile discovery or explicit empty profile creation. Profile selection leads to deployment policies. Capacity planning is an optional tool outside the setup flow. API tokens are encrypted with a separate deployment key. The live profile creation flow uses a create-only request after scanning for name collisions. The one-key lab flow uses explicit approval and a targeted FortiGate group creation request with one existing local PSK. It checks current policy and credential revisions before the write and verifies the new entry by reading inventory back. Existing-group writes, rotation, revocation, and profile attachment remain pending.

### Remote PSK generation

- In the pilot, issue one current WPA2 PSK per remote identity in this TACO instance. Identify the user by their directory connection and stable provider user ID. A name, email, group, VLAN, or FortiGate profile change does not require a different key. Connections remain independent. Separate key scopes for distinct networks can be introduced if required.
- Administrators use **Generate missing PSKs** in Remote Users. It covers the selected named source or all named Workspace and Entra sources when none is selected. An active user needs a successful latest sync on an enabled source. Search and pagination do not limit issuance. Group mapping and infrastructure policy are independent of issuance.
- Reuse the local WPA2 password generator and authenticated encryption. Generate 32 random alphanumeric characters. Bind ciphertext to the directory connection and stable provider user ID, keep plaintext out of previews and logs, and record the issuing operator and time. Retries preserve existing keys.
- Keep generation, delivery, and FortiGate deployment as separate actions. Start with audited administrator reveal. A routine directory sync does not issue or rotate a key. Suspension or disappearance blocks new issuance and reveal. Flag already provisioned entries for revocation review once placement ownership is tracked.
