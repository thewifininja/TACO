# Project continuity

Read this when resuming TACO after a break, chat handoff, or context compaction. Update it after each meaningful milestone. Record verified outcomes and keep the next step current.

## Current state

- The development repository is `thewifininja/TACO`. The README covers a fresh checkout and the deployment guide covers recovery of existing application data. Preserve the PostgreSQL backup and matching secret files separately when moving hosts.
- The user delegated ongoing project management, repository hygiene, and documentation to Codex. All browser-facing screens must be custom TACO views. Keep Django internal and leave the Django admin app and routes disabled.
- The pilot includes custom sign-in, directory status and sync history, and group and OU eligibility previews. Policies support direct group membership, exact OU or subtree matching, and any/all logic. Suspended and archived Google accounts are ineligible.
- The operator interface uses a custom dark layout with responsive navigation. New Compose installations prompt for a one-time administrator setup on the local console before sign-in. The first administrator is signed in automatically. Setup stays closed after successful provisioning, including after deletion of the administrator.
- Local users are editable in the operator UI. User Groups manages local group definitions and remote groups scoped to named connections. Local membership remains manual. Remote membership supports one group or OU mapping, an additions/removals preview, and explicit application after a successful sync. Local policy preview works on enabled status and direct membership. Local identities exist separately from administrator logins and external snapshots.
- Administrators can configure generation bounds, enter a manual key, and explicitly reveal the current encrypted WPA2 PSK per enabled local user. Key changes and reveal are audited. Replacements require confirmation and a current revision. FortiGate provisioning and revocation remain manual.
- Multiple simultaneous external directory connections are a design requirement. Google Workspace staff and Microsoft Entra ID students are a representative case. Remote User Sources supports adding, editing, disabling, and syncing multiple Google Workspace connections. Entra ID remains a future adapter.
- The default Compose configuration uses mocks. The optional Google Workspace adapter uses read-only Directory API scopes and domain-wide delegation. Provider setup is in the [deployment guide](deployment.md).
- A worker claims durable sync requests. Completed snapshots publish atomically, and a failed sync leaves the last successful snapshot usable. Google connection settings are operator-managed through Compose and secret files.

## Verification and limits

- Fifty-three tests passed on SQLite and on a temporary local PostgreSQL 18.6 instance. PostgreSQL migrations, worker execution, Gunicorn readiness, and static asset serving were exercised outside Docker. Inspected the rendered first-run page in the in-app browser on a loopback mock instance.
- Both Compose configurations validated. The Docker daemon denied access to its socket when asked to build the image. The Docker image, PostgreSQL 17 container, and GHCR workflow still need a live run. A GitHub Actions workflow is configured to smoke-test Compose and publish versioned images after tag verification.
- FortiGate inventory discovery and placement planning are implemented. Discovery is read-only and must be verified on live firmware. Operator-supplied capacity and the existing profile inventory drive the planner. The Infrastructure UI supports encrypted FortiGate connection setup, discovery and selection, and explicit empty profile creation. Both live discovery and creation still need a lab test. Deployment policies save a TACO group, destination, VLAN, and placement controls and can prefill dry runs. Automatic key issuance, group and key provisioning, and VAP attachment remain pending.
- The Google adapter was tested with simulated Directory API responses. Live tenant authorization, directory contents, and throughput still need verification.
- Direct group membership is implemented. Nested groups, additional provider adapters, scheduled imports, and directory snapshot retention controls remain open. Credential issuance for synced identities and FortiGate group and key writes are later milestones.

## Next milestone

Build and start the Compose stack on a Docker-enabled runner. Then run a read-only Google Workspace sync using an approved test tenant and compare group and OU mappings with the Admin console. Run discovery against a representative FortiGate using a read-only token and confirm its limits before attempting a live placement review. Confirm nested membership requirements, credential handoff, and FortiGate ownership and revocation behavior before adding infrastructure writes.

### Provisioning design to resume

- Save each credential's physical placement by stable identity, FortiGate, VDOM, profile, and MPSK group. Track the expected entry and the last confirmed controller state so routine syncs can reuse placements and retries can reconcile safely. The current preview resolves policy overlap but does not save per-user placement.
- Record directory sync outcomes, proposed changes, approvals, and per-entry deployment results. Preserve the last good state after failed or incomplete syncs. If a valid plan proposes unusually broad removals, alert administrators by email and require approval of the specific plan before applying it. Keep credentials out of logs.
- Plan a reusable email subject and body editor with placeholders, preview, and test delivery for Wi-Fi onboarding. Track delivery outcomes. Decide how users receive their credentials before enabling email delivery.
- Validate FortiGate's firmware-specific concurrent-client settings in the lab before adding a per-key limit option to deployment policies. [FortiOS MPSK profile CLI reference](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/172620/config-wireless-controller-mpsk-profile)

## Progress log

| Date | Milestone | Verification |
|---|---|---|
| 2026-12-02 | Reviewed project brief and chose Google Workspace as the first integration. | Consulted official Google Directory API documentation for users, groups, and OUs. |
| 2026-12-02 | Established repository guidance, ignore rules, pilot architecture, and this handoff. | Checked local Git tracking, Markdown links, and representative ignored paths. |
| 2026-12-02 | Recorded the custom frontend requirement and Django admin exclusion. | Checked that the architecture, agent guidance, and milestone agreed. |
| 2026-12-02 | Implemented the pilot UI, sync worker, Google adapter, deployment, and release workflow. | Passed application and PostgreSQL smoke checks. Parsed both Compose configurations. Docker daemon access blocked the image build. |
| 2026-12-02 | Redesigned the custom UI and added protected first-run administrator setup. | Verified token and CSRF enforcement, one-time completion, existing administrator handling, and the rendered setup page. |
| 2026-12-02 | Simplified first-run administrator setup to username and password. | Verified local access restrictions, CSRF, and one-time completion. |
| 2026-12-02 | Signed in newly created administrators directly after setup. | Exercised setup, sign-out, and sign-in again with test credentials. |
| 2026-12-02 | Added local user and group management with immediate eligibility previews. | Verified create, edit, disable, membership changes, duplicate prevention, permissions, and source separation. |
| 2026-12-02 | Added local PSK generation, masked display, audited reveal, and separate encryption key storage. | Tested role and CSRF checks, disabled users, stable generated keys, and key recovery errors. |
| 2026-12-03 | Added manual PSK entry and configurable generation with explicit replacement. | Verified length and character-set validation, manual key round trips, and stale replacement rejection. |
| 2026-12-03 | Recorded simultaneous external directory support as an architectural requirement. | Verified that separate source identifiers isolate queued work and published snapshots. |
| 2026-12-03 | Added UI-managed Google Workspace connections and visible PSK replacement forms. | Verified encrypted upload, independent sync and preview, in-flight invalidation, and administrator permissions. |
| 2026-12-03 | Separated external connection management from synced user browsing. | Tested source-type selection, latest-snapshot aggregation, sample isolation, and remote user filters. |
| 2026-12-03 | Added a dedicated User Groups page with local and source-scoped remote definitions. | Verified manual local membership, remote namespace uniqueness, and source binding. |
| 2026-12-03 | Documented proposed FortiGate ownership, capacity checks, and persistent key placement. | Confirmed the profile and group hierarchy in Fortinet documentation. Model-specific limits and API write behavior need lab validation. |
| 2026-12-03 | Implemented source-scoped remote membership reconciliation with offline sample support. | Tested overlap, stale previews, missing selectors, and failure safety. |
| 2026-12-03 | Added read-only FortiGate inventory discovery and an offline placement planner. | Tested response sanitization, VLAN and ownership checks, group and aggregate capacity, and a 6,000-key scenario. |
| 2026-12-03 | Built the three-step FortiGate onboarding UI. | Tested token storage, profile scan and selection, explicit creation, and invalidation after connection edits with simulated FortiOS responses. |
| 2026-12-03 | Added an explicit per-FortiGate override for certificate validation. | Verified that the default validates certificates and the saved override applies to both read and create requests. |
| 2026-12-03 | Added saved FortiGate deployment policies with editable settings and reusable previews. | Verified VLAN validation, profile-scoped policies, stale form rejection, and missing-group detection. |
| 2026-12-03 | Added a PSK sync preview with per-profile policy priority and overlap reporting. | Tested one result per stable identity, equal-priority conflicts, and source isolation. |
| 2026-12-03 | Investigated a transient policy-save screen error. | The save redirected successfully. Nearby logs showed an idle-connection worker timeout, so switched the preview server to threaded workers. |
| 2026-12-03 | Moved capacity planning out of FortiGate setup. | Verified that profile selection and policy saves land on Deployment Policies. |
| 2026-12-03 | Integrated optional PSK generation into local user creation. | Verified administrator permissions, generation bounds, masked display, and rollback on encryption failure. |
| 2026-12-03 | Added custom PSKs and mode-specific fields to local user creation. | Verified manual validation, preservation of the submitted key, hidden error values, and independent generator inputs. |
| 2026-12-03 | Added inline PSK reveal to the local users table. | Verified masked-by-default rendering, admin POST and CSRF requirements, no-store responses, and re-masking. |
| 2026-12-03 | Reduced inline reveal to one click and compacted the user creation PSK modes. | Checked direct reveal and clear behavior and responsive radio sizing. |
| 2026-12-03 | Kept revealed keys on one line and added common-word PSK generation. | Checked same-line reveal in the browser and tested the approved vocabulary, word counts, separators, and both generation screens. |
| 2026-12-03 | Added a fixed-width PSK field with a visibility toggle. | Measured matching field bounds before and after reveal in the browser. |
| 2026-12-04 | Prepared the pilot development checkpoint for a new workstation. | Reviewed tracked files and excluded runtime configuration, secrets, and database backups from Git. |
