# Project continuity

Read this when resuming TACO after a break, chat handoff, or context compaction. Update it after each meaningful milestone. Record verified outcomes and keep the next step current.

## Current state

- The development repository is `thewifininja/TACO`. The README covers a fresh checkout and the deployment guide covers recovery of existing application data. Preserve the PostgreSQL backup and matching secret files separately when moving hosts.
- The user delegated ongoing project management, repository hygiene, and documentation to Codex. All browser-facing screens must be custom TACO views. Keep Django internal and leave the Django admin app and routes disabled.
- The pilot includes custom sign-in, directory status and sync history, and group and OU mapping previews. Policies support direct group membership, exact OU or subtree matching, and any/all logic. Suspended and archived Google accounts are ineligible.
- The operator interface uses a custom dark layout with responsive navigation. New Compose installations prompt for a one-time administrator setup on the local console before sign-in. The first administrator is signed in automatically. Setup stays closed after successful provisioning, including after deletion of the administrator.
- Local users are editable in the operator UI. User Groups manages local group definitions and remote groups scoped to named connections. Local membership remains manual. Remote membership supports one group or OU mapping, an additions/removals preview, and explicit application after a successful sync. Local policy preview works on enabled status and direct membership. Local identities exist separately from administrator logins and external snapshots.
- Administrators can configure generation bounds, enter a manual key, and explicitly reveal the current encrypted WPA2 PSK per enabled local user. Key changes and reveal are audited. Replacements require confirmation and a current revision. The FortiGate lab flow can create one new MPSK group with one existing local PSK. Existing-group additions and revocation remain manual.
- Multiple simultaneous external directory connections are a design requirement. Google Workspace staff and Microsoft Entra ID students are a representative case. Remote User Sources supports adding, editing, disabling, and syncing multiple Google Workspace connections. Entra ID remains a future adapter.
- The default Compose configuration uses mocks. The optional Google Workspace adapter uses read-only Directory API scopes and domain-wide delegation. Provider setup is in the [deployment guide](deployment.md).
- A worker claims durable sync requests. Completed snapshots publish atomically, and a failed sync leaves the last successful snapshot usable. Google connection settings can be managed in the operator UI or supplied through the optional Compose configuration.

## Verification and limits

- Sixty-nine tests passed on SQLite and on a project-local PostgreSQL 18.6 instance. PostgreSQL migrations, worker execution, Gunicorn readiness, and static asset serving were exercised outside Docker. Inspected the rendered first-run page in the in-app browser on a loopback mock instance.
- Both Compose configurations validated. The Docker daemon denied access to its socket when asked to build the image. The Docker image, PostgreSQL 17 container, and GHCR workflow still need a live run. A GitHub Actions workflow is configured to smoke-test Compose and publish versioned images after tag verification.
- FortiGate discovery, placement previews, and new-group provisioning were exercised on FortiOS 7.6.6. The pilot provisioned and read back two local and two remote keys. Deployment policies drive VLAN selection, placement, capacity, and client limits. Confirmed ownership records, existing-group reconciliation, and VAP attachment remain pending.
- The Google adapter succeeded against a pilot Workspace tenant, and TACO generated encrypted keys for the active remote users. Larger directory throughput remains unverified.
- Direct group membership is implemented. Nested groups, additional provider adapters, scheduled imports, and directory snapshot retention controls remain open. Existing-entry updates, revocation, rotation, and scheduled writes remain open.

## Next milestone

All four pilot placements have been recorded, and an approved client-limit update succeeded on an existing remote entry. Approved remote revocation, on-demand replacement, and per-profile removal thresholds are implemented and verified. Scheduled reconciliation is next. Start with scheduled previews, then carry the removal guard into the write path. Run the Compose smoke test on a Docker-enabled runner, and validate client association and VLAN assignment when a test SSID is available.

### Provisioning design to resume

- Save each credential's physical placement by stable identity, FortiGate, VDOM, profile, and MPSK group. Track the expected entry and the last confirmed controller state so routine syncs can reuse placements and retries can reconcile safely. The current preview resolves policy overlap but does not save per-user placement.
- Record directory sync outcomes, proposed changes, approvals, and per-entry deployment results. Preserve the last good state after failed or incomplete syncs. If a valid plan proposes unusually broad removals, alert administrators by email and require approval of the specific plan before applying it. Keep credentials out of logs.
- Plan a reusable email subject and body editor with placeholders, preview, and test delivery for Wi-Fi onboarding. Track delivery outcomes. Decide how users receive their credentials before enabling email delivery.
- Verify live read-back of a newly provisioned key with an explicit concurrent-client limit before rolling out non-default limits. [FortiOS MPSK profile CLI reference](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/172620/config-wireless-controller-mpsk-profile)

## Operator wish list

1. **Dashboard.** Add a landing page with directory and FortiGate sync status, recent failures, pending approvals, and links to the relevant operator screens.
2. **Logging.** Add a searchable activity view for administrator actions, sync runs, key generation and reveals, provisioning results, and approvals. Record actor, time, target, and outcome. Define retention and protect passphrases and credentials from log exposure.
3. **Scoped administrators.** Let administrators add operator accounts and grant specific permissions, including key reveal and key reset independently. Define which sources or targets each role can manage and enforce those permissions server-side.
4. **Remote source schedules.** Configure an optional sync cadence per source. Show the last outcome and next run, retain manual sync, and prevent overlapping runs for the same source.
5. **FortiGate schedules.** Configure a cadence per FortiGate target or profile. Define how scheduled reconciliation treats stale directory data, pending approvals, and retries. Scheduled sync may deploy an explicitly approved replacement. It never generates a replacement for an existing key on a timer. Add unattended writes after TACO can track ownership and safely reconcile existing keys.
6. **Large-change approval.** Let administrators set absolute and percentage thresholds for changes such as removals, rotations, and VLAN moves. Notify designated administrators and hold execution until an authorized operator approves the exact plan. Require a new review if the plan changes.
7. **SMTP and customizable PSK delivery.** Configure SMTP, sender and reply-to addresses, and test delivery. Design reusable subject and body templates with placeholders, previews, and per-policy selection. Decide whether to support direct PSK email, an expiring retrieval link, or both. Track delivery outcomes without logging PSKs.

8. **Bulk key regeneration.** Let an administrator select users and review the affected keys, then run regeneration immediately or schedule it once for a specific date and time. Recheck the selection before execution and require a fresh approval if it changes. Coordinate replacement-key delivery with deployment. Recurring rotation is outside the pilot and can be reconsidered if a concrete use case comes up.

Carry the removal guard into scheduled reconciliation before enabling unattended FortiGate writes. Design administrator notifications and PSK delivery together so they can share SMTP settings while retaining separate permissions, templates, and audit events.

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
| 2026-12-04 | Started a native development instance on the new workstation. | Applied migrations on project-local PostgreSQL 18.6. All 53 tests passed, no migrations were missing, and the worker published five sample identities. Verified loopback health, first-run setup, and CSS. |
| 2026-12-04 | Consolidated Local Users editing into one per-user editor with Wi-Fi PSK controls. | All 53 tests passed on SQLite and PostgreSQL, including the unified editor, administrator permissions, and inline reveal. |
| 2026-12-04 | Added Local Users bulk editing, search, column filters, and viewport-aware scrolling. | Verified bulk status, group and key changes, stale key protection, and the filter and selection UI at desktop and narrow widths. |
| 2026-12-04 | Adopted the Local Users layout as the standard for operator lists. | Verified the inline search, filter icons, and distinct header in Chrome at desktop and narrow widths. |
| 2026-12-04 | Applied the shared operator-list layout to User Groups, Infrastructure, Remote Users, and Remote User Sources. | Checked search and filter combinations, selected source behavior, and sticky scrolling at desktop and narrow widths. |
| 2026-12-04 | Removed the standalone Policy Preview page. | Preserved rule evaluation for remote group mappings and the workflow-specific previews for local access and deployment. |
| 2026-12-04 | Added a read-only, single-key FortiGate lab check to PSK sync preview. | All 61 tests passed on SQLite and PostgreSQL. Read-only discovery reached FortiOS 7.6.6 and confirmed the selected MPSK profile contains zero groups. A targeted write still needs a confirmed lab group and firmware-specific verification. |
| 2026-12-04 | Provisioned one local key in a new MPSK group on the FortiOS 7.6.6 lab target. | Read back the new group and one key entry on its expected VLAN, blocked replay, and passed all 63 tests on SQLite and PostgreSQL. Client association and VLAN assignment still need a device test. |
| 2026-12-04 | Added readable usernames to new FortiGate MPSK entry names. | Duplicate checks recognize the stable suffix after a username change and still detect entries from the original pilot format. |
| 2026-12-04 | Updated the original lab key entry to the username-based label. | Sent the same passphrase in a scoped update to the one-key group. FortiGate returned success and read-back confirmed one key under the new label on its expected VLAN. |
| 2026-12-04 | Added per-key concurrent-client constraints to FortiGate deployment policies. | Tests cover inherited, unlimited, and specified modes, and the approval flow checks the configured limit on read-back. A live constrained key has not been provisioned. |
| 2026-12-04 | Simplified the deployment policy editor with expandable placement settings and conditional fields. | Verified desktop and narrow layouts in Chrome and checked that placement errors reopen the advanced section. |
| 2026-12-04 | Added audited per-key client limit overrides to the local Wi-Fi key editor. | The provisioning preview identifies overrides, signed approvals become stale after changes, and migrated keys inherit their deployment policy. Existing FortiGate entries are revised separately. |
| 2026-12-04 | Added a read-only whole-policy PSK sync preview. | All 65 tests passed on SQLite and PostgreSQL. The live local policy reported one entry with matching VLAN and client limit. Next, persist confirmed placements and verify scoped writes for existing groups before batch apply. |
| 2026-12-04 | Added remote PSK generation independent of infrastructure policies. | Tested source-scoped identity, repeated generation, encrypted storage, and audited reveal. |
| 2026-12-04 | Added per-source PSK generation settings for Google Workspace. | Verified saved common-word settings and default character generation on different sources. Existing keys are preserved. |
| 2026-12-04 | Added per-user remote key editing and replacement. | Verified inherited generator settings, manual entry, audited changes, explicit replacement, and stale-revision rejection. |
| 2026-12-04 | Added remote deployment policies to the read-only FortiGate sync preview. | Tests cover applied group membership, existing encrypted keys, source freshness, and destination planning. Remote preview sends no keys to FortiGate. |
| 2026-12-04 | Completed FortiGate provisioning for both local pilot users. | Enabled group creation on the second local policy and added its key, and read back both local entries. Both local policy previews show No change for the observed VLAN and client limit. |
| 2026-12-04 | Provisioned both remote pilot keys in a new MPSK group on the policy VLAN. | FortiOS confirmed both entries and their client limits. Repeating the preview showed two No change rows, replay was blocked, and both local groups matched the prior inventory. All 69 tests passed on SQLite and PostgreSQL. |
| 2026-12-04 | Added remote per-key client-limit overrides. | Verified that overrides appear in the preview, invalidate earlier approval, and can differ per key in one FortiGate group. Existing remote keys inherit their policy unless configured otherwise. |
| 2026-12-04 | Added FortiGate ownership records and scoped client-limit updates. | Recorded all four existing pilot entries. The live update was denied by the FortiGate configuration-script endpoint with HTTP 403. |
| 2026-12-04 | Verified a targeted client-limit update on the live FortiGate. | Read-back confirmed the selected remote key’s two-client limit and unchanged neighboring entries. The remote policy preview showed No change for both users. |
| 2026-12-04 | Ran a disposable FortiGate lifecycle test with sample identities and generated dummy keys. | Verified group creation, addition to an existing group, scoped client-limit changes, isolated removal, and cleanup. FortiGate accepted the rotation script, but inventory did not expose a changed credential. Automated reconciliation remains unverified. For this pilot, an operator can confirm rotation by comparing the expected dummy PSK with the value revealed in the FortiGate GUI. A Wi-Fi association test is outside that acceptance check. |
| 2026-12-04 | Verified an approved existing-group addition through TACO using a sample directory and a live disposable FortiGate profile. | Synced changed membership, generated keys, added one key, and confirmed the neighbor and two No change rows. Removed the disposable profile, rolled back local fixtures, and verified the original inventory. |
| 2026-12-04 | Verified approved remote-key removal with a sample directory and a disposable live FortiGate profile. | An unapplied mapping and a failed sync blocked removal. The approved change removed only the intended key, preserved its neighbor, and recorded the event. Cleaned up the fixture and verified the original inventory. All 72 tests passed on SQLite and PostgreSQL. |
| 2026-12-04 | Added on-demand replacement for managed FortiGate keys. | Verified a dummy remote replacement on live FortiOS. The new revision marker appeared, neighboring entries stayed intact, and both preview rows showed No change. The operator revealed the dummy passphrase in the FortiGate GUI and confirmed it matched the replacement stored in TACO. All 73 tests passed on SQLite and PostgreSQL. |
| 2026-12-04 | Added per-profile approval thresholds for removals. | Dummy-user app tests cover count and percentage holds, failed syncs, stale approvals, and replay. A disposable FortiGate profile verified routine and batch removals, preservation of the neighboring key, and cleanup without changes to the original inventory. |
| 2026-12-04 | Redesigned PSK sync preview around the full FortiGate profile. | Verified cross-policy placement and capacity, remote batch revalidation, optional filters, and the Matched users view. All 75 tests passed on SQLite and PostgreSQL. Chrome verified search, filters, and table scrolling at desktop and mobile widths using a 50-user dummy fixture. A read-only live preview returned four pilot entries. |
| 2026-12-04 | Moved removal threshold configuration to the FortiGate’s MPSK profile screen. | Verified the settings link and save destination alongside the existing removal approval workflow. All 75 tests passed on SQLite and PostgreSQL. |
| 2026-12-04 | Clarified removal threshold settings with examples. | The settings page explains what counts as a managed key, when either limit triggers batch approval, and how exact limits and zero are handled. |
| 2026-12-04 | Added an Unlimited option for profile removal thresholds. | Verified that it overrides both limits, invalidates a held approval, and preserves the entered values. All 75 tests passed on SQLite and PostgreSQL, and the development database migration applied. |

## Workstation development

Docker was unavailable on the new workstation, so this checkout uses pinned Python dependencies and a project-local PostgreSQL server. From the checkout root, run `./secrets/dev/start` to start the database, web app, and worker, apply migrations, and collect static files. Open [TACO on localhost](http://localhost:8000) and complete first-run administrator setup. For management commands, run `source .env.dev` and use `.venv/bin/python manage.py`. The database, secrets, logs, and startup helper are local to this machine and ignored by Git. The Docker and live-provider checks in the next milestone remain open.
