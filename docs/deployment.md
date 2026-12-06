# Deploy the TACO pilot

## Start with mock data

Use a host with Docker Engine, the Compose plugin, and OpenSSL. From the repository root:

```sh
cp .env.example .env
./scripts/init-secrets.sh
docker compose build web
docker compose up -d --no-build --wait
```

Open [TACO on localhost](https://localhost:8000). On first startup, TACO prompts for an administrator username and password. Complete setup on the deployment host over direct HTTPS with the default loopback binding. Once the account is created, TACO signs you in and closes the setup screen permanently for this database. From **Remote User Sources**, open the sample source and select **Sync directory**. Refresh the status, then select **View synced users**. The sample snapshot contains five identities. Use **User Groups** to preview a remote group mapping, or **Infrastructure → Deployment policies** to preview a PSK sync.

| Mapping | Default |
|---|---|
| Host to web | `127.0.0.1:8000` on the host maps to port `8000` in `web`. Set `TACO_PORT` to change the host port. |
| Data | The `postgres` named volume holds accounts, directory revisions, and sync history across container replacements. |
| Database connection | Only containers on the internal database network connect to `db:5432`. The Django processes use the `taco` database role. |
| Secrets | Host files under `secrets/` are mounted into the services that need them. The initialization script makes each file readable by its service user while restricting the directory on the host. Treat the directory as private. |
| Application image | Build the image once. Compose reuses it for `web`, `worker`, and `migrate`. The migration service runs and exits before the UI and worker start. |

### HTTPS

TACO serves HTTPS on port 8000 by default. Run `./scripts/init-secrets.sh` before upgrading an existing Compose deployment to create the missing certificate and key while preserving existing secrets. The generated certificate covers `localhost`, `127.0.0.1`, and `::1` for one year. Trust `secrets/tls.crt` in your browser for this host, and keep `secrets/tls.key` private. Command-line clients can verify the server with `curl --cacert secrets/tls.crt https://localhost:8000/healthz/`. To renew, replace the certificate and key as a pair and restart the web service. If you install your own certificate, set `TACO_TLS_HEALTH_HOST` to a name on that certificate if it does not cover localhost.

For an HTTPS reverse proxy on the same host, finish first-run setup in direct mode. Then set `TACO_TLS_MODE=proxy`, leave the app bound to loopback, set `TACO_ALLOWED_HOSTS` to the public hostname, and set `TACO_TRUSTED_ORIGINS` to its full HTTPS origin. The proxy terminates TLS, forwards requests to the local HTTP upstream, preserves the external host, and overwrites `X-Forwarded-Proto` with the actual scheme. Replace the old `TACO_HTTPS` setting with `TACO_TLS_MODE`. Restrict access at the proxy or network layer and rate-limit sign-in before exposing the service to other networks.

## Manage local users

Open **User Groups → Add group → Local** if you want a group-scoped preview. Then open **Local users** and add a user with a username and display name, optionally enter their email, and choose their groups. Select **Edit** on a user’s row to edit their details, change membership, or clear **Enabled**. Use **Preview access** to check all local users or one local group. Disabled users remain visible and are always ineligible.

Search by name, username, email, or group from the search bar. Use the funnel icons to filter individual columns. The table scrolls independently and keeps its headers visible. Select rows, or select all displayed results from the header, then choose **Bulk edit**. You can enable or disable the selection, add or remove local group memberships, or generate individual Wi-Fi keys as an administrator. Bulk key generation skips disabled users and keeps existing keys unless you select **Replace existing keys too**.

Local users are network identities. TACO operator sign-in uses separate administrator accounts. Local identities and groups work alongside the synced directory, and a Google sync leaves records in the local manager intact.

## Define remote user groups

Open **User Groups → Add group → Remote** and choose a named connection from **Remote User Sources**. The group starts empty. In the group editor, use **Membership mapping** to save a mapping from one imported group or OU. Review additions, removals, and retained members, then choose **Apply membership**. Use the pencil on a remote group row to return to its editor. A changed mapping or snapshot invalidates the previous preview. A failed sync or missing source selector blocks application and preserves applied membership.

For a complete offline rehearsal, choose **Add source → Sample directory**, sync the new named connection, and use it for a remote group. Map `wifi-eligible@example.test` to get two eligible members. The built-in sample remains available for earlier demos. Membership application updates TACO’s group only. Key issuance for remote users is still a separate milestone.


## Dashboard

TACO opens the **Dashboard** after sign-in for administrators and existing general operators. It shows each remote source’s latest sync status, last successful sync, and next scheduled sync. Administrators also see the latest FortiGate preview and next periodic drift check for each selected profile. Times use the browser’s local time.

Use **Needs review** to open failed runs, pending membership mappings, and saved FortiGate previews with proposed changes or held removals. After a failed FortiGate preview, the last successful report remains available. Applying changes requires opening a fresh live FortiGate preview and approving the proposed action there.

## Activity

Open **Activity** for a newest-first timeline of directory syncs, saved FortiGate previews, and operator actions. Use search or the event type and status filters to narrow the timeline. Syncs and previews link to their run details. Administrators can also see FortiGate and Wi-Fi key activity.

The timeline reads existing history, so earlier syncs and saved previews appear immediately. Newly tracked actions, including policy and schedule edits, are recorded from this release onward. FortiGate preview entries follow the existing preview retention rules. Activity shows operation details without storing or displaying passphrases, tokens, or signed approvals.

## Settings and operator accounts

Open **Settings** at the bottom of the sidebar to reach **Operators**. Select **Add administrator** to create another full-access TACO account. To update your own administrator password, select **Change password** on your account row and enter your current password and the replacement. The current session stays signed in, and other sessions for that account expire. TACO records administrator creation and password changes in Activity.

Use **Disable** beside an administrator to revoke their access and end their active sessions. TACO records who disabled the account and requires at least one enabled system administrator.

To delegate key access, select **Add operator**. Set a username and password, then choose any combination of **Reveal local Wi-Fi keys**, **Reset local Wi-Fi keys**, **Reveal remote Wi-Fi keys**, and **Reset remote Wi-Fi keys**. These are TACO sign-ins. One grant covers that user type across the deployment. Edit an account to change grants or clear **Account enabled** to revoke sign-in.

Scoped operators land on the first user list they can access. The eye reveals an existing key, and **Reset key** generates a replacement after confirmation. Local resets use the default generator and remote resets use the user source’s saved settings. A reset saves the replacement in TACO. The administrator still reviews and applies it through a live FortiGate preview. Manual entry, bulk actions, client limits, user and group editing, and infrastructure settings require separate access.

Administrators can review operator account changes, key reveals, and individual resets in **Activity**. Entries show the actor, time, and target.

## SMTP and removal approval alerts

Open **Settings → Email** and enter the SMTP host, port, connection security, sender, and recipient addresses. Select **STARTTLS** or **TLS from connection start** to match the server. Enter SMTP credentials if required. TACO encrypts the SMTP password using a key derived from the deployment's Django secret. Preserve that secret with the other recovery files.

Set **TACO base URL** to the address recipients use to open the app. Save the settings, then select **Send test email** to test the saved configuration. Enable **Email administrators about removal holds** when ready. The web service needs SMTP access for the test and the worker needs it for automatic alerts.

When a live or scheduled FortiGate preview exceeds a profile's removal thresholds, the worker emails the configured recipients. The message shows the device, profile, and removal count, with links to the saved preview when available and the live approval screen. A repeated preview of the same held batch does not send another email. A changed batch or a hold that clears and later returns can trigger a new alert. Delivery failures retry after one, five, and twenty minutes. Successful delivery to the SMTP server and exhausted retries appear in Activity. Administrators still review and approve removals in TACO.

### Deliver a key by email

Configure **Settings → Email** first. Its HTTPS base URL must be reachable by recipients and use a certificate they trust. In **Settings → Wi-Fi delivery**, edit the subject and message, use **Preview**, save the template, and send a test to the configured administrator addresses. The test uses a dummy link. Enable Wi-Fi delivery once the test is successful.

To send one key, open a local or remote user's key editor and choose **Send Wi-Fi key**. Review the deployed profile and the recipient's current directory email address, then queue the email. TACO requires a verified placement of the current key. **Recent deliveries** reports when the SMTP relay accepted the message and when the recipient retrieved it.

For automatic onboarding, select **Email newly deployed remote users their Wi-Fi key link** on a remote deployment policy. A confirmed placement queues the first email for that remote key. Further placements on other FortiGates do not queue additional emails. Scheduled previews, imported users without a deployment, and later key replacements do not send onboarding mail. Use an individual send for a replacement or an expired link.

The email contains a one-time HTTPS link that expires after 48 hours. The recipient presses **Show Wi-Fi key** to retrieve it. An expired link, an obsolete revision, or a user who loses access cannot reveal the key. Disabling delivery cancels the remaining queued emails and revokes unused links. Keep the deployment's Django secret when restoring a backup so signing and encrypted configuration remain consistent.

The Compose mail worker handles delivery and removal alerts separately from provider sync and FortiGate operations. If SMTP delivery fails or its outcome is uncertain, review the relay and queue an explicit resend.

## Generate and view Wi-Fi PSKs

When adding a user, administrators can choose **No key yet**, **Generate a key**, or **Custom key**. The form shows the fields for the selected option. Either key option saves the user and key together. TACO opens the **Wi-Fi PSK** section of the user editor after saving. For an existing user, select **Edit** on their row and open **Wi-Fi PSK**. Choose **Generate PSK** with a minimum and maximum length between 8 and 63. Every selected character set contributes at least one character, and only selected sets are used. Set equal bounds for a fixed length. **Save manual PSK** accepts 8–63 printable ASCII characters or exactly 64 hexadecimal digits.

**Common words** is another generation style. It draws independently from TACO’s reviewed neutral-word list. Choose 3–8 words and a dash, dot, underscore, or space as the separator. The default is 7 words with dashes. The word length and count keep the passphrase within the WPA2 limit.

In **Local users** or **Edit → Wi-Fi PSK**, use the eye beside the masked key to reveal or hide it in place. To replace a key, open **Replace Wi-Fi key** and confirm the replacement. TACO stores the new key, and the controller starts using it after you provision the replacement. Key changes and reveals appear in **Key activity** with the operator, time, and action.

TACO stores the passphrase encrypted. The web container reads its encryption key from `secrets/psk_key`. On upgrade from a release that predates PSKs, run `./scripts/init-secrets.sh` before starting Compose. Back up the PSK key separately from the database backup. If it is lost, restore the original key before starting the stack or trying to generate more credentials. A replacement cannot decrypt existing PSKs.

This workflow leaves FortiGate configuration to the operator. A generated key takes effect on Wi-Fi only after provisioning on the controller. Disabling a local user blocks reveal and preview eligibility. Remove any manually deployed key from the controller to revoke network access.

## Connect Google Workspace

1. Enable the Admin SDK API in a dedicated Google Cloud project. Create a service account and arrange domain-wide delegation for its **numeric client ID** in the Workspace Admin console. Use a delegated Workspace user with read privileges for Users, Groups, group memberships, and Organizational Units. Check your organization's key policy before creating a key. [Google credentials setup](https://developers.google.com/workspace/guides/create-credentials) · [Domain-wide delegation](https://developers.google.com/identity/protocols/oauth2/service-account#delegatingauthority)
2. Authorize exactly these read-only scopes for that client. [Directory API scopes](https://developers.google.com/workspace/admin/directory/v1/guides/authorizing)

   ```text
   https://www.googleapis.com/auth/admin.directory.user.readonly
   https://www.googleapis.com/auth/admin.directory.group.readonly
   https://www.googleapis.com/auth/admin.directory.group.member.readonly
   https://www.googleapis.com/auth/admin.directory.orgunit.readonly
   ```

3. In TACO, open **Remote User Sources → Add source** and select **Google Workspace**. Give the connection a name, enter the explicit Workspace customer ID and delegated administrator email, then upload the Google service account JSON file. Save the connection and choose **Sync directory**. Use a private local console or HTTPS to upload the key.
4. Check the first result under **Sync history**. Repeat the setup for additional Google Workspace connections. Choose a connection from the Remote User Sources table, then open **Edit connection** to rename it, change its delegated email, replace the JSON key, or pause sync. The customer ID stays tied to that connection. Create a separate connection for a different customer.

The web service encrypts the uploaded JSON with `secrets/directory_key`. The worker uses that key to decrypt the credentials during a sync and contacts Google over verified TLS. Back up this key separately from the database. On an existing Compose installation, run `./scripts/init-secrets.sh` before upgrading to create the directory key file.

Sync is customer-wide and fetches direct membership for every imported group. Large directories may hit the 30-minute import window. A failed connection keeps its last complete snapshot and leaves other connection histories untouched. A disabled connection retains its history and previous snapshot for review. Nested group membership is outside the current preview policy.

Existing deployments can still use the environment-configured Google source and `compose.google.yaml`. Its history is shown under **Google Workspace (deployment)**. Connections created in the UI have their own histories.


### Generate keys for remote users

Under **Remote User Sources → Edit connection → Wi-Fi PSK generation**, choose characters with length and character sets, or common words with a word count and separator. These settings apply to new keys for that source.

As a TACO administrator, open **Remote Users** and select **Generate missing PSKs**. With a named Google Workspace or sample source selected, the action covers that source. With no source selected, it covers all named Google Workspace sources. Each enabled source must have a successful latest sync. Generation covers active users across all pages and preserves any key they already have. Use the visibility toggle to reveal a key. Choose the pencil next to an active remote user’s key to regenerate it or enter a manual PSK. The generation form starts with the source’s settings. Replacing an existing key requires confirmation. The same editor lets you override the deployment policy’s concurrent-client limit for that key. Edits and reveals are audited.

## Set up a FortiGate

1. Open **Infrastructure → Add FortiGate**. Enter the management FQDN or IP, optional port, VDOM, and REST API token. Paste a PEM CA certificate for private trust if needed. By default, the FortiGate certificate must match the management address. For a specific connection, **Skip certificate validation** keeps HTTPS and turns off server identity verification. Re-scan after changing the setting. Only TACO administrators can manage live destinations.
2. Choose **Scan FortiGate**, select a discovered MPSK profile, and continue. To create one instead, enter its name, confirm, and choose **Create profile on FortiGate**. Creation requires profile write permission. Scan again to pick the new profile. Creation does not attach it to an SSID or add groups or keys.
3. The profile selection is saved when you continue to **Deployment policies**. Choose **Add policy** to save a TACO user group, VLAN, approved FortiGate groups, and capacity settings. **Capacity planning** is an optional link below the policy list.

The token is encrypted in PostgreSQL with `secrets/fortigate_key`. Back up the key separately. For an upgrade, run `./scripts/init-secrets.sh` before starting Compose. Use a FortiGate REST API administrator scoped to the intended VDOM and the minimum permissions for your workflow. [FortiGate API administrator guidance](https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/940602/using-apis)

### Reopen a saved deployment policy

In **Infrastructure**, choose **Deployment policies** for a FortiGate. The list shows policies for its selected profile. To test room for new keys, open the **Capacity planning** link and load a saved policy; enter a hypothetical new-key count to test capacity. **Edit** changes the saved policy. Changing preview inputs applies only to that preview. If a fresh scan no longer returns an approved MPSK group, review the saved policy before previewing again.

Policies are bound to the original management address, VDOM, and profile. They store deployment intent for review. Remote credential issuance and PSK provisioning remain separate milestones.

### Preview policy matches

Set a **Priority** on each policy. Lower numbers win among policies for the same profile, and equal top priorities produce a conflict for overlapping users. In **Infrastructure**, choose **Preview PSK sync** for the FortiGate. Use **Matched users** to see which policies each user matches, which one takes priority, and whether a key is available. A remote source with a failed or pending sync is flagged. This preview changes no credentials or FortiGate settings.

### Preview a FortiGate profile

Open **Preview PSK sync** to see changes for the selected FortiGate profile across all deployment policies. Search by user, MPSK group, or entry name, or filter by result and policy. Use **Refresh preview** to check FortiGate again. For a remote policy, first apply the source mapping under **User Groups**. Only applied members with a stored key and a current successful sync qualify. TACO reads live inventory once for the preview, resolves overlapping policies, and allocates available slots in policy priority order against shared profile capacity. Each row shows the proposed action, destination, and effective key limit. A matching key name is evidence for review. The preview compares the VLAN and client limit and never reads the local passphrase or changes FortiGate.

### Schedule a read-only preview

In **Infrastructure**, open the FortiGate with its pencil, then choose **MPSK profile → Scheduled previews**. Choose a frequency for periodic drift checks and save. The first drift check becomes due after one interval. Daily and weekly mean elapsed intervals of 24 hours and seven days. TACO displays times in the browser’s local time.

The worker previews the profile currently selected for that FortiGate connection. After downtime it runs one overdue drift check and schedules the next from the new start time. Input changes also queue read-only previews for affected profiles, even when periodic checks are off. **Run history** identifies the trigger and records successes and failures. TACO keeps the 20 most recent runs and preserves the last successful result through a series of failures. Saved results show proposals and any removal hold. Choose **Open live preview** to verify current inventory and manually approve changes. Choose **Off** to pause periodic drift checks.

The worker needs network access to the FortiGate management interface and the same `fortigate_key` secret as the web service to read the saved API token. The standard Compose configuration mounts that secret on both services.

### Enable remote key automation

1. In a named remote source's **Schedule sync** settings, enable **Apply group mappings and generate missing keys after each sync**. The source prepares active identities using its saved mappings and generator settings. Preparation and the directory snapshot publish together. A failed import, missing mapped selector, or key-generation failure leaves the previous snapshot and keys available.
2. Open the target's **Scheduled previews**. On a test profile, check the proposed placement, VLAN, capacity, and removals. Set **Removal thresholds** on the profile and configure Email if you want removal hold notifications. Complete any ownership confirmations for existing entries.
3. Enable **Apply eligible remote key changes automatically** for that profile. The worker prepares a fresh plan against live inventory, then adds eligible remote keys, redeploys changed revisions and client limits for confirmed managed entries, and removes confirmed remote placements within the configured thresholds. If a removal is held, it stays subject to operator review even if the removal percentage later falls. Verified groups created under an opted-in policy become approved destinations for later keys under that policy.

Profiles remain in preview mode until an administrator opts in. Local-key provisioning, ownership adoption, VLAN migrations, and recovery of ambiguous controller changes remain manual. If controller read-back does not match the proposed operation, review the live profile before using **Resume automation**. Use generation settings compatible with FortiOS targeted scripts, such as the default alphanumeric generator, for keys that will be added to existing groups or redeployed. Keep each device's actual profile and key limits in its deployment policies.

Compose starts separate directory, FortiGate, and mail workers so a slow provider import or mail server does not block controller work. On a local installation, run `manage.py runworker` for all roles or use `--role directory`, `--role fortigate`, and `--role mail` in separately supervised processes.

Optional **Compact directory snapshots older than the last two successful syncs** runs bounded cleanup on that source. It preserves run and mapping audit history, the stored keys, the two latest complete snapshots, and old identity records that a current membership still references. Enable it for large recurring workloads when the older raw snapshots are no longer needed.

Run the synthetic PostgreSQL scale test from a configured development shell with `TACO_TEST_POSTGRES=1 TACO_RUN_SCALE_TEST=1 python manage.py test infrastructure.test_scale --settings=taco.test_settings`. Add `TACO_SCALE_DEPLOY_ALL=1` to exercise every deployment batch. The test uses a disposable database and simulated FortiGates.

### First live rollout

Start with a single existing profile and a small, known group. Verify a successful source sync, current mappings, ownership, capacity, and a clean preview before enabling automatic applies. Test the SMTP relay and open a dummy delivery link from a recipient device using the configured HTTPS address. Verify a real Wi-Fi association and VLAN for the pilot, and confirm a controlled removal hold sends the expected administrator notification. Review at least one scheduled sync and drift check before adding other profiles.

Keep a database backup and its matching secrets before upgrading or enabling production automation. The container release workflow checks a clean install, PostgreSQL upgrade and restore, and restart with the application state preserved. Use versioned release image tags with the matching Compose file for production upgrades.

### Schedule a remote source

In **Remote User Sources**, open **Sync details** for a named source, then choose **Schedule sync**. The schedule starts off. Choose a frequency and save to run the first sync after one interval. A disabled source pauses scheduled syncs, and an existing queued or running sync covers an interval that becomes due.

A successful sync queues a preview if it changes the proposed group membership or the identity details used by a FortiGate policy. Unchanged imports preserve the current applied mapping. Group membership updates still require review and application in **User Groups**, which queues another preview when those changes take effect. Local user, key, and deployment policy edits can also queue previews. A failed sync keeps the last good snapshot and blocks removal proposals based on that source.

### Apply a new remote MPSK group

Open **Remote additions ready to apply** to review eligible batches. **Apply remote additions** creates one new group with the listed policy’s approved keys in one request. A batch can also add one key to an approved existing group. TACO checks the policy, sync, key revisions, and live inventory again before applying. Afterward it reads back the group, VLAN, entries, and per-key client limits. Existing-group additions use the FortiOS configuration-script endpoint and reject passphrases containing characters the script cannot safely encode. Use the approved removal workflow below when a remote user loses access.

### Update a managed key’s client limit

A successful TACO provision records the FortiGate target, profile, group, entry, VLAN, and associated key. To bring an existing pilot entry under management, verify its identity and location in the policy preview and select **Confirm ownership**. This records the placement in TACO.

After changing a policy limit or per-key override, open **Profile changes**. Review the existing and proposed limits, then choose **Apply client limit** for the managed entry. TACO rechecks placement, policy, and live inventory before sending a FortiOS configuration script that sets only the client limit for that key. The FortiGate API account needs permission to run the configuration-script upload endpoint. TACO reports success only if inventory confirms the targeted limit and the other entries on the profile match their prior state.

### Deploy a replacement PSK

After you explicitly regenerate or enter a replacement PSK in TACO, open **Profile changes** and review **Replace key** for the managed entry. TACO records the deployed revision for new placements. Older placements with an unknown deployed revision can establish it by explicitly applying the current stored key.

FortiGate receives only the selected entry’s passphrase and a non-secret revision marker in its comment. TACO checks that marker and the surrounding inventory before recording the deployment. The marker does not contain the PSK. Compare the actual passphrase in the FortiGate GUI when validating a pilot key. Existing-entry replacement uses the targeted FortiOS script, which rejects characters it cannot safely encode.

### Remove a managed remote key

Complete a successful source sync and apply the updated group mapping. **Profile changes** shows a **Remove** row when a user is absent from the applied group and has no other matching policy on the profile. Choose **Remove key** to approve that individual change. TACO verifies the remaining entries and records the removal. The encrypted PSK stays in TACO for potential future use.

The recorded placement must belong to the policy. For pilot entries recorded before policy association was added, use **Confirm ownership** while the user is still eligible. A failed sync, stale mapping, or conflicting policy prevents a removal proposal.

In **Infrastructure**, open the FortiGate’s **MPSK profile** using its edit button, then choose **Removal thresholds**. Set the maximum count and percentage for ordinary removals. The defaults are five keys and 25% of the TACO-managed keys present on the selected profile. A value of zero holds every removal. TACO counts proposed removals across all policies on that profile. Exceeding either limit holds the entire removal batch, and the preview lists each affected key.

Review the list and choose **Approve and apply all listed removals**. The approval is tied to the operator, exact plan, thresholds, and live inventory. It expires after ten minutes. If any of those inputs change, open a fresh preview before approving. TACO checks the resulting inventory and audits each verified removal. If FortiGate returns an ambiguous result, inspect live inventory before issuing a new approval.

Choose **Unlimited** to turn off both thresholds for the selected profile. The count and percentage values are saved for when you turn Unlimited off. Removals then use the normal per-key approval flow.

### Check one local key for the FortiGate lab

Use a lab SSID with an existing MPSK profile. In the deployment policy for your test user’s local group, set the test VLAN. Under **Advanced placement**, enter the capacity limits and allow proposed group creation with a prefix. Open **Preview PSK sync → Matched users** and choose **Check FortiGate** on the row for an enabled local user with a stored key and a winning policy. The check reads live inventory and shows the proposed group, VLAN, and entry name. New entry names include a shortened local username and a suffix tied to the TACO user and FortiGate.

In the deployment policy’s **Wi-Fi key constraints** section, choose **Use profile default**, **Unlimited**, or **Set a maximum**. A custom limit allows 1–65,535 concurrent clients per key. The setting applies to keys created from the policy and appears in the approval preview. To make an exception, open the user’s **Wi-Fi PSK → Wi-Fi key constraints** and save a per-key limit. Choose **Inherit deployment policy** to clear the exception. TACO uses the effective value when creating the FortiGate entry.

For a proposed new group, choose **Apply one group and key** to approve the change. Approval expires after ten minutes and TACO checks the policy, credential revision, and live inventory again before sending one group creation request to FortiGate. TACO confirms the group, VLAN, and key entry by reading the inventory back. Verify a test client joins the intended SSID and lands on the assigned VLAN. Adding keys to an existing group, rotation, and revocation are outside this lab flow.

## Offline FortiGate discovery and placement

Use a least-privilege read-only FortiGate REST API administrator scoped to the intended VDOM. Run discovery from the deployment host or a local development environment that can reach the management interface. Verify the TLS hostname and use `--ca-file /path/to/trusted-ca.pem` with a private CA. The command prompts privately for the API token and emits a JSON summary with profile names, group names, VLANs, and key counts. It discards any passphrases in the response. [FortiGate API administrator guidance](https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/940602/using-apis)

```sh
export TACO_SECRET_KEY_FILE=secrets/django_key POSTGRES_PASSWORD_FILE=secrets/database_password
(umask 077; .venv/bin/python manage.py discover_fortigate --url https://fortigate.example.net --vdom root > secrets/fortigate-inventory.json)
```

On **Infrastructure → Offline capacity planning**, upload that inventory and choose one profile. For an empty-profile dry run, leave the upload blank. Enter validated capacity values and the number of **additional** keys to place. The effective group and key limits must account for remaining capacity across the relevant profile, VDOM, and device, including other profiles. Approve specific existing groups by name and enter the target VLAN. Enable proposed new groups if you want to model expansion. The planner shows which existing groups would receive entries, which new groups would be needed, and how many keys stay unplaced. It makes no infrastructure changes.

## Operate and recover

- If you lose access to the administrator account, use `docker compose exec web python manage.py changepassword <username>` on the deployment host. If every administrator was deleted, create one with `docker compose exec web python manage.py createsuperuser`.
- Run `docker compose ps` to see service status and `docker compose logs --tail=100 worker web migrate` for troubleshooting. Use the same `-f` arguments on installations with the Google override. Sync errors appear in the custom UI.
- Use `docker compose down` to stop the stack while retaining the database. The `--volumes` flag deletes the database volume.
- Before upgrades, make a logical backup with `docker compose exec -T db pg_dump -U postgres -d taco -Fc > taco.dump`. Treat it as private and back up the secret files and Compose settings separately with restricted access. Test recovery on a fresh deployment before relying on a backup. Initialize the target database with matching credentials, stop web and worker, and restore the backup into an empty database from the same PostgreSQL major version before restarting TACO.
- For tagged builds, the repository's GitHub workflow verifies the Compose stack and publishes `ghcr.io/thewifininja/taco:<tag>`. Once the tag is published, set `TACO_IMAGE` to the full tag and use `docker compose pull web db` followed by `docker compose up -d --no-build --wait`. For a private package, authenticate to GHCR with appropriate package-read access. The Compose files, database initialization script, secret initialization script, and example environment file are deployable separately from the source.
