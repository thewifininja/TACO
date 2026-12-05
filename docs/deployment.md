# Deploy the TACO pilot

## Start with mock data

Use a host with Docker Engine, the Compose plugin, and OpenSSL. From the repository root:

```sh
cp .env.example .env
./scripts/init-secrets.sh
docker compose build web
docker compose up -d --no-build --wait
```

Open [TACO on localhost](http://localhost:8000). On first startup, TACO prompts for an administrator username and password. Complete setup on the deployment host with the default loopback binding before enabling an HTTPS proxy or changing the bind address. Once the account is created, TACO signs you in and closes the setup screen permanently for this database. From **Remote User Sources**, open the sample source and select **Sync directory**. Refresh the status, then select **View synced users**. The sample snapshot contains five identities. Use **User Groups** to preview a remote group mapping, or **Infrastructure → Deployment policies** to preview a PSK sync.

| Mapping | Default |
|---|---|
| Host to web | `127.0.0.1:8000` on the host maps to port `8000` in `web`. Set `TACO_PORT` to change the host port. |
| Data | The `postgres` named volume holds accounts, directory revisions, and sync history across container replacements. |
| Database connection | Only containers on the internal database network connect to `db:5432`. The Django processes use the `taco` database role. |
| Secrets | Host files under `secrets/` are mounted into the services that need them. The initialization script makes each file readable by its service user while restricting the directory on the host. Treat the directory as private. |
| Application image | Build the image once. Compose reuses it for `web`, `worker`, and `migrate`. The migration service runs and exits before the UI and worker start. |

Keep the pilot on a trusted host. If using an HTTPS reverse proxy on that host, leave the app bound to loopback. Set `TACO_HTTPS=1`, `TACO_ALLOWED_HOSTS` to the public hostname, and `TACO_TRUSTED_ORIGINS` to its full HTTPS origin. The proxy must preserve the external host and overwrite `X-Forwarded-Proto` with the actual scheme. Restrict access at the proxy or network layer and rate-limit the sign-in endpoint before exposing the service to other networks.

## Manage local users

Open **User Groups → Add group → Local** if you want a group-scoped preview. Then open **Local users** and add a user with a username and display name, optionally enter their email, and choose their groups. Select **Edit** on a user’s row to edit their details, change membership, or clear **Enabled**. Use **Preview access** to check all local users or one local group. Disabled users remain visible and are always ineligible.

Search by name, username, email, or group from the search bar. Use the funnel icons to filter individual columns. The table scrolls independently and keeps its headers visible. Select rows, or select all displayed results from the header, then choose **Bulk edit**. You can enable or disable the selection, add or remove local group memberships, or generate individual Wi-Fi keys as an administrator. Bulk key generation skips disabled users and keeps existing keys unless you select **Replace existing keys too**.

Local users are network identities. TACO operator sign-in uses separate administrator accounts. Local identities and groups work alongside the synced directory, and a Google sync leaves records in the local manager intact.

## Define remote user groups

Open **User Groups → Add group → Remote** and choose a named connection from **Remote User Sources**. The group starts empty. In the group editor, use **Membership mapping** to save a mapping from one imported group or OU. Review additions, removals, and retained members, then choose **Apply membership**. Use the pencil on a remote group row to return to its editor. A changed mapping or snapshot invalidates the previous preview. A failed sync or missing source selector blocks application and preserves applied membership.

For a complete offline rehearsal, choose **Add source → Sample directory**, sync the new named connection, and use it for a remote group. Map `wifi-eligible@example.test` to get two eligible members. The built-in sample remains available for earlier demos. Membership application updates TACO’s group only. Key issuance for remote users is still a separate milestone.


## Dashboard

TACO opens the **Dashboard** after sign-in. It shows each remote source’s latest sync status, last successful sync, and next scheduled sync. Administrators also see the latest FortiGate preview and next periodic drift check for each selected profile. Times use the browser’s local time.

Use **Needs review** to open failed runs, pending membership mappings, and saved FortiGate previews with proposed changes or held removals. After a failed FortiGate preview, the last successful report remains available. Applying changes requires opening a fresh live FortiGate preview and approving the proposed action there.

## Activity

Open **Activity** for a newest-first timeline of directory syncs, saved FortiGate previews, and operator actions. Use search or the event type and status filters to narrow the timeline. Syncs and previews link to their run details. Administrators can also see FortiGate and Wi-Fi key activity.

The timeline reads existing history, so earlier syncs and saved previews appear immediately. Newly tracked actions, including policy and schedule edits, are recorded from this release onward. FortiGate preview entries follow the existing preview retention rules. Activity shows operation details without storing or displaying passphrases, tokens, or signed approvals.

## Generate and view Wi-Fi PSKs

When adding a user, administrators can choose **No key yet**, **Generate a key**, or **Custom key**. The form shows the fields for the selected option. Either key option saves the user and key together. TACO opens the **Wi-Fi PSK** section of the user editor after saving. For an existing user, select **Edit** on their row and open **Wi-Fi PSK**. Choose **Generate PSK** with a minimum and maximum length between 8 and 63. Every selected character set contributes at least one character, and only selected sets are used. Set equal bounds for a fixed length. **Save manual PSK** accepts 8–63 printable ASCII characters or exactly 64 hexadecimal digits.

**Common words** is another generation style. It draws independently from TACO’s reviewed neutral-word list. Choose 3–8 words and a dash, dot, underscore, or space as the separator. The default is 7 words with dashes. The word length and count keep the passphrase within the WPA2 limit.

In **Local users** or **Edit → Wi-Fi PSK**, use the eye beside the masked key to reveal or hide it in place. To replace a key, open **Replace Wi-Fi key** and confirm the replacement. Replacing a key in TACO leaves the controller unchanged until you provision the replacement. Key changes and reveals require an administrator and appear in **Key activity** with the operator, time, and action.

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

Sync is customer-wide and fetches direct membership for every imported group. Large directories may hit the pilot’s five-minute import window. A failed connection keeps its last complete snapshot and leaves other connection histories untouched. A disabled connection retains its history and previous snapshot for review. Nested group membership is outside the current preview policy.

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
