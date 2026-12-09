# Deploy TACO with Docker Compose

- [Install a tagged image](#install-a-tagged-image)
- [Install from Docker Desktop](#install-from-docker-desktop)
- [Start a Docker Desktop sandbox](#start-a-docker-desktop-sandbox)
- [Configure the host and HTTPS](#configure-the-host-and-https)
- [Configure operators and SMTP](#settings-and-operator-accounts)
- [Connect Google Workspace](#connect-google-workspace)
- [Connect Microsoft Entra ID](#connect-microsoft-entra-id)
- [Set up the FortiGate](#set-up-a-fortigate)
- [Run the first live pilot](#first-live-rollout)
- [Portable backups and disaster recovery](#portable-backups-and-disaster-recovery)
- [Choose an upgrade path](#choose-an-upgrade-path)
- [Operate, back up, upgrade, and recover](#operate-and-recover)

## Install a tagged image

Use a Linux host with Docker Engine, the Docker Compose plugin, Git, OpenSSL, and curl. Make sure the host has persistent storage for PostgreSQL and access to GitHub Container Registry. The bundled stack runs PostgreSQL 17. Before connecting live integrations, confirm that the host can reach your directory provider, the FortiGate management addresses, and your SMTP relay.

This example uses the published Phase 1 release candidate. Use the same tag for the deployment files and the container image. [TACO v0.1.0-rc.1](https://github.com/thewifininja/TACO/tree/v0.1.0-rc.1)

```sh
git clone --depth 1 --branch v0.1.0-rc.1 https://github.com/thewifininja/TACO.git taco
cd taco
sed 's|^TACO_IMAGE=.*|TACO_IMAGE=ghcr.io/thewifininja/taco:v0.1.0-rc.1|' .env.example > .env
./scripts/init-secrets.sh
docker compose config --quiet
docker compose pull db web
docker compose up -d --no-build --wait
docker compose ps -a
curl --fail --silent --show-error --cacert secrets/tls.crt https://localhost:8000/healthz/
```

For a private image, sign in to `ghcr.io` with package-read access before pulling. The `web` image is shared by the migration service and all three workers. The migration service should exit successfully, the web health check should return `OK`, and all workers should stay running.

Open [TACO on localhost](https://localhost:8000) on the deployment host and trust the generated `secrets/tls.crt` certificate before entering credentials. Create the first administrator while the app uses direct HTTPS and the default loopback binding. Successful setup signs you in and closes the bootstrap screen permanently for that database.

In **Remote User Sources**, select the sample source and run **Sync directory**. **View synced users** should show five sample identities. Keep the live integrations in preview mode while you verify setup.

## Install from Docker Desktop

The TACO extension starts PostgreSQL, TACO, and its background workers. Enable **Docker Extensions** in Docker Desktop settings, open the TACO installer shared by the project, and choose **Install**. Select **TACO** in the Docker Desktop sidebar and click **Open TACO**. Accept the local HTTPS certificate for [localhost:8043](https://localhost:8043) and create the first administrator.

The same installer selects the native app image on x86-64 and ARM64, including Apple Silicon. GitHub Actions builds and runs the installation checks on both architectures before publishing a new Desktop build.

The extension creates named volumes for PostgreSQL, local keys and the TLS certificate, and recovery data. Container recreation and extension updates reuse these volumes. Export a portable backup before uninstalling, because Docker Desktop can delete the volumes. The extension starts a fresh database with its own volumes if you have already used the separate Compose launcher.

To inspect the services, enable **Settings → Extensions → Show Docker Extensions system containers** in Docker Desktop. Expand the TACO group in **Containers** to see its ports and mounts. The extension publishes `127.0.0.1:8043` to port `8000` in the web container. PostgreSQL stays on its private Docker network. The recovery volume holds browser-created backup files and credential keys imported during a restore. You can inspect all three volumes in **Volumes**. The extension defines these mappings in its packaged Compose file. Use a regular Compose deployment for custom mappings. [Docker Desktop extension visibility](https://docs.docker.com/extensions/settings-feedback/#see-containers-created-by-extensions)

The [Docker Desktop extension workflow](../.github/workflows/desktop-extension.yml) tests builds on pull requests and publishes versioned updates from `main` and the current development branch. It stores the versioned app image in GHCR and the installable package in the public `thewifininja/taco-desktop` Docker Hub repository. Publishing requires the `DOCKERHUB_TOKEN` GitHub Actions secret with Docker Hub write access.

Get the installer link for each version from the summary of its successful [Docker Desktop extension run](https://github.com/thewifininja/TACO/actions/workflows/desktop-extension.yml). A shared link allows first-time installation if Docker Desktop settings allow extensions outside the Marketplace. Use the [shared extension update command](#update-a-shared-docker-desktop-extension) for existing installations. [Docker extension sharing](https://docs.docker.com/extensions/extensions-sdk/extensions/share/)

## Start a Docker Desktop sandbox

Start Docker Desktop. From a TACO checkout, run the launcher with `sh scripts/start-desktop.sh`. For a standalone installation, download the launcher and run it in a shell with curl and OpenSSL.

```sh
curl -fsSLo start-desktop.sh https://raw.githubusercontent.com/thewifininja/TACO/refs/heads/codex/fortigate-key-ownership/scripts/start-desktop.sh
sh start-desktop.sh
```

Open [TACO on port 8001](https://localhost:8001) from the Docker Desktop host. Trust the certificate at the path the launcher prints, then create the first administrator. Docker Desktop groups the stack under **Containers → taco-desktop**. Rerun the launcher to start the same installation again.

The installer creates and mounts the `taco-desktop_postgres` volume for you. The database survives reboot and container recreation. Keep that volume and the setup folder, which defaults to `~/.local/share/taco-desktop` or `$XDG_DATA_HOME/taco-desktop` if set. The folder contains the keys TACO needs to read the database. Removing the volume erases the database.

This sandbox uses the published `linux/amd64` image. On ARM hosts, the launcher selects the AMD64 image for Docker Desktop to emulate. For an alternate setup folder or initial port, set `TACO_DESKTOP_DIR` or `TACO_DESKTOP_PORT` before launch. If you already installed the `taco-desktop` project using Compose, point `TACO_DESKTOP_DIR` to the original folder so the named volume is reopened with its existing keys.

For code changes, use the [source build workflow](#build-from-source-for-development).

## Configure the host and HTTPS

| Setting | Default and purpose |
|---|---|
| `TACO_IMAGE` | Use the exact published tag for deployments. `taco:local` is the source-build default. |
| `TACO_BIND_IP` and `TACO_PORT` | Bind the web port to `127.0.0.1:8000` on the host. The container listens on port 8000. |
| `TACO_ALLOWED_HOSTS` | Set the hostnames clients use, with commas between entries. The default serves localhost and `127.0.0.1`. |
| `TACO_TLS_MODE` | Use `direct` for HTTPS in TACO or `proxy` for HTTPS terminated by a reverse proxy on the host. |
| `TACO_TLS_HEALTH_HOST` | The default container health check validates the certificate for `localhost`. Use a name covered by your certificate when replacing it. |
| `TACO_TRUSTED_ORIGINS` | Space-separated full origins for trusted browser requests, including HTTPS scheme and a nonstandard port when used. |

| Service | Responsibility and dependencies |
|---|---|
| `db` | PostgreSQL on the private database network only. The `postgres` volume persists accounts, snapshots, credentials, settings, and audit history. |
| `migrate` | One-shot database migrations. Web and workers wait for it to succeed. |
| `web` | TACO pages, setup, health check, and test email. Web needs FortiGate management access for interactive discovery and approvals. |
| `worker` | Directory sync, optional preparation of remote users, and snapshot compaction. It needs access to configured directory providers. |
| `fortigate-worker` | Scheduled previews and opted-in PSK applies. It needs access to the configured management endpoints. |
| `mail-worker` | Approval alerts and Wi-Fi delivery. It needs access to the SMTP relay. |

Keep the Compose project name stable through upgrades. Compose derives the default from the checkout directory. Use a consistent `COMPOSE_PROJECT_NAME` in `.env` if you intend to move the checkout. Check the expected project and volume before starting a moved deployment.

### Local HTTPS

The generated self-signed certificate covers `localhost`, `127.0.0.1`, and `::1` for one year. Keep the private key in `secrets/`. To renew or install your own certificate, replace `secrets/tls.crt` and `secrets/tls.key` as a pair, configure the matching health-check hostname, then recreate the web container so Compose remounts the files. Use a complete server chain for a certificate issued by a CA.

```sh
docker compose up -d --no-build --force-recreate --wait web
```

### HTTPS for operators

After first-run setup, configure an HTTPS reverse proxy on the deployment host for the hostname operators will use. Keep the TACO port bound to loopback. Set the following in `.env`, replacing the example hostname with the real one.

```dotenv
TACO_TLS_MODE=proxy
TACO_BIND_IP=127.0.0.1
TACO_PORT=8000
TACO_ALLOWED_HOSTS=wifi.example.com
TACO_TRUSTED_ORIGINS=https://wifi.example.com
```

Configure the proxy to forward requests to `http://127.0.0.1:8000`, preserve the external `Host`, and overwrite `X-Forwarded-Proto` with the actual request scheme. Put a certificate trusted by operator devices on the proxy and apply the variables with `docker compose up -d --no-build --wait`. Verify `https://wifi.example.com/healthz/` and sign-in from a client on the intended network. Restrict administration to the intended networks and rate-limit sign-in at the proxy. If removal approval alerts are enabled, set **TACO base URL** in **Settings → Email** to the same HTTPS origin.

### Build from source for development

Use the source build when changing code. Set `TACO_IMAGE=taco:local` in `.env`, build `web`, and start the stack from the resulting image.

```sh
docker compose build web
docker compose up -d --no-build --wait
```

## Manage local users

Open **User Groups → Add group → Local** if you want a group-scoped preview. Then open **Local users** and add a user with a username and display name, optionally enter their email, and choose their groups. Select **Edit** on a user’s row to edit their details, change membership, or clear **Enabled**. Use **Preview access** to check all local users or one local group. Disabled users remain visible and are always ineligible.

Search by name, username, email, or group from the search bar. Use the funnel icons to filter individual columns. The table scrolls independently and keeps its headers visible. Select rows, or select all displayed results from the header, then choose **Bulk edit**. You can enable or disable the selection, add or remove local group memberships, or generate individual Wi-Fi keys as an administrator. Bulk key generation skips disabled users and keeps existing keys unless you select **Replace existing keys too**.

Local users are network identities. TACO operator sign-in uses separate administrator accounts. Local identities and groups work alongside the synced directory, and a Google sync leaves records in the local manager intact.

## Define remote user groups

Open **User Groups → Add group → Remote** and choose a named connection from **Remote User Sources**. The group starts empty. In the group editor, use **Membership mapping** to save a mapping from one imported group or OU. Review additions, removals, and retained members, then choose **Apply membership**. Use the pencil on a remote group row to return to its editor. A changed mapping or snapshot invalidates the previous preview. A failed sync or missing source selector blocks application and preserves applied membership.

For an offline rehearsal, choose **Add source → Sample directory**, sync the new named connection, and use it for a remote group. Map `wifi-eligible@example.test` to get two eligible members. Membership application updates TACO’s group. Issue keys separately in **Remote Users**, or enable automatic key issuance in the named source’s sync settings.


## Dashboard

TACO opens the **Dashboard** after sign-in for administrators and existing general operators. It shows each remote source’s latest sync status, last successful sync, and next scheduled sync. Administrators also see the latest FortiGate preview and next periodic drift check for each selected profile. Times use the browser’s local time.

Use **Needs review** to open failed runs, pending membership mappings, paused automation, and live FortiGate previews with proposed changes or held removals. A verified manual apply queues a fresh preview to update the Dashboard. After a failed preview, the last successful report remains available in run history.

## Activity

Open **Activity** for a newest-first timeline of directory syncs, saved FortiGate previews, and operator actions. Use search or the event type and status filters to narrow the timeline. Syncs and previews link to their run details. Administrators can also see FortiGate and Wi-Fi key activity.

The timeline reads existing history, so earlier syncs and saved previews appear immediately. Newly tracked actions, including policy and schedule edits, are recorded from this release onward. FortiGate preview entries follow the existing preview retention rules. Activity shows operation details without storing or displaying passphrases, tokens, or signed approvals.

## Settings and operator accounts

Open **Settings** at the bottom of the sidebar to reach **Operators**. Select **Add administrator** to create another full-access TACO account. To update your own administrator password, select **Change password** on your account row and enter your current password and the replacement. The current session stays signed in, and other sessions for that account expire. TACO records administrator creation and password changes in Activity.

Use **Disable** beside an administrator to revoke their access and end their active sessions. TACO records who disabled the account and requires at least one enabled system administrator.

To delegate key access, select **Add operator**. Set a username and password, then choose any combination of **Reveal local Wi-Fi keys**, **Reset local Wi-Fi keys**, **Reveal remote Wi-Fi keys**, and **Reset remote Wi-Fi keys**. These are TACO sign-ins. One grant covers that user type across the deployment. Edit an account to change grants or clear **Account enabled** to revoke sign-in.

Scoped operators land on the first user list they can access. The eye reveals an existing key, and **Reset key** generates a replacement after confirmation. Local resets use the default generator and remote resets use the user source’s saved settings. A reset saves the replacement in TACO. The administrator still reviews and applies it through a live FortiGate preview. Manual entry, bulk actions, client limits, user and group editing, and infrastructure settings require separate access.

Administrators can review operator account changes, key reveals, and individual resets in **Activity**. Entries show the actor, time, and target.

### Regenerate keys in bulk

In **Local Users** or **Remote Users**, select users and choose **Actions → Preview regeneration**. When a remote list spans multiple pages, **Preview all matching keys** includes every match for the current search and filters. By default, local replacements use TACO’s standard format and remote replacements use each source’s saved generation settings.

Review the affected users. To change the passphrase format for this batch, choose **Customize for this run** under **Generation settings**. Set the length range and character sets, or choose the number and separator for common words. The approved format applies only to that run. Choose **Approve and run now**, or enter a future date and time and choose **Approve and schedule**. A one-off run uses the browser’s local time. The worker rechecks the approved users and key revisions before replacing keys. A changed selection or invalid source puts the entire job in **Needs review** so an administrator can create a fresh preview. Review, cancel, and track jobs under **Actions → Key regeneration jobs** from either user list.

Choose **Cancel preview** before approving a batch or **Cancel run** while an approved job is still pending. Canceling leaves the selected keys unchanged.

Regeneration saves replacements in TACO and queues a FortiGate preview for affected profiles. Deployment follows each profile’s approval and automation settings. To deliver the new passphrases automatically, enable **Wi-Fi delivery** and select **Email replacement keys after FortiGate confirms deployment** when approving the batch. This works for immediate and scheduled jobs. TACO waits for the exact approved revision on every profile known to manage the key when the job runs. For a key with no recorded deployment, TACO waits for its first verified deployment. Users need a valid email address at approval and delivery. Each opted-in key revision produces at most one automatic message, and the job page shows delivery progress.

## SMTP and removal approval alerts

Open **Settings → Email** and enter the SMTP host, port, connection security, sender, and administrator recipient addresses. Match the relay's TLS mode. A relay configured for STARTTLS on port 587 requires **STARTTLS** in TACO. Use **TLS from connection start** for implicit TLS. Enter SMTP credentials if required. TACO encrypts the SMTP password using a key derived from the deployment's Django secret. Preserve that secret with the other recovery files.

Set **TACO base URL** to the address recipients use to open the app. Save the settings, then select **Send test email** to test the saved configuration. Enable **Email administrators about removal holds** when ready. The web service needs SMTP access for the test and the worker needs it for automatic alerts.

When a live or scheduled FortiGate preview exceeds a profile's removal thresholds, the worker emails the configured recipients. The message shows the device, profile, and removal count, with links to the saved preview when available and the live approval screen. A repeated preview of the same held batch does not send another email. A changed batch or a hold that clears and later returns can trigger a new alert. Delivery failures retry after one, five, and twenty minutes. Successful delivery to the SMTP server and exhausted retries appear in Activity. Administrators still review and approve removals in TACO.

### Deliver a key by email

Configure the SMTP relay in **Settings → Email** and enter at least one administrator address for test emails. Wi-Fi email delivery can use a local TACO installation with an empty **TACO base URL**. Removal approval alerts still need a URL for their operator links.

In **Settings → Wi-Fi delivery**, edit the subject and plain-text body, and optionally provide a styled HTML body with inline CSS. Use `${name}` for the recipient and `${key}` for the passphrase. **Preview** uses sample values. Save the template, then use **Send test email** to check its rendering in your mail client. The test sends a sample passphrase to the administrator addresses.

To send one key, open a local or remote user's key editor and choose **Send Wi-Fi key**. Review the deployed profile and current email address, then queue the message. TACO checks the verified placement, current revision, and recipient before decrypting the passphrase for SMTP. **Recent deliveries** records relay acceptance, and Activity records the outcome without logging the passphrase.

For a local account, enable **Email the Wi-Fi key after its first FortiGate deployment** on the user form. The option is also available when editing a user who has no verified placement. TACO queues the email after verifying deployment and uses the saved address. Automatic first-time email for remote keys is configured per deployment policy. A delivered passphrase remains in the recipient’s mailbox and has the same lifetime as the deployed Wi-Fi key. Replace the deployed key to invalidate a passphrase already emailed.

To send existing keys in bulk, select users in **Local Users** or **Remote Users**, and choose **Actions → Preview key email**. In **User Groups**, select groups and choose **Preview key email**. The preview shows who can receive a key, who already received or requested one, and who is missing a valid address or confirmed deployment. Group selection includes members across all pages. Approve to queue one email per eligible revision. If the recipients, current revisions, or verified placements changed, review and approve the updated preview. Delivery history is in **Settings → Wi-Fi delivery**. Check failed deliveries there before deliberately resending from the user’s key editor.

On an individual key editor, choose **Email this key after deployment** while generating or saving a manual passphrase. TACO waits for all managed placements recorded when the key was saved. If the key has no managed placement yet, TACO waits for its first verified deployment. Delivery requires the approved email address and a current key.

First-time delivery is tracked per key across infrastructure definitions. A separate profile using the same key does not send a second onboarding email. Use **Send Wi-Fi key** for a deliberate resend. For opted-in bulk replacements, TACO waits for the current revision at the placements recorded when the regeneration runs.

When upgrading from the retrieval-link implementation, review and re-enable delivery in Settings. The migration preserves the subject and custom plain-text wording, replaces the link placeholder with the passphrase placeholder, and cancels old pending emails. Review any custom retrieval instructions before resending. Previously issued retrieval links stop working after the upgrade.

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

Use **Add source → Google Workspace** for named connections managed in the UI. An installation that provisions Google Workspace credentials outside TACO can use the optional `compose.google.yaml` override. Set `TACO_GOOGLE_CUSTOMER` and `TACO_GOOGLE_SUBJECT` in `.env`, put the matching service account JSON at `secrets/google-workspace.json`, and make it readable to the container service user within the private `secrets/` directory. This source appears under **Google Workspace (deployment)**.

```sh
chmod 0444 secrets/google-workspace.json
docker compose -f compose.yaml -f compose.google.yaml config --quiet
docker compose -f compose.yaml -f compose.google.yaml up -d --no-build --wait
```


## Connect Microsoft Entra ID

1. In the Microsoft Entra admin center, register a single-tenant application and note the **Directory (tenant) ID** and **Application (client) ID**.
2. In **API permissions**, choose **Microsoft Graph → Application permissions**. Add `User.Read.All` and `GroupMember.Read.All`, then grant tenant-wide admin consent. If you have groups with hidden membership, also grant `Member.Read.Hidden`. [Microsoft Graph authentication](https://learn.microsoft.com/en-us/graph/auth-v2-service) · [List group members](https://learn.microsoft.com/en-us/graph/api/group-list-members?view=graph-rest-1.0)
3. Create a client secret under **Certificates & secrets**. Copy its **Value**. In TACO, open **Remote User Sources → Add source → Microsoft Entra ID**, enter both IDs and the secret value, then save.
4. Choose **Sync directory**. Check **Sync history** before mapping groups. Use the same group mapping, key generation, and sync scheduling controls as for other named sources.

TACO imports direct users and group memberships from the Microsoft public cloud. Groups without email addresses appear by name. Accounts without a valid `mail` attribute can receive a deployed Wi-Fi key, but TACO excludes them from email delivery. Disabled directory accounts are ineligible for Wi-Fi deployment. Nested memberships and administrative units are outside this connector’s scope.

TACO encrypts the client secret with the directory encryption key. To rotate the secret, save a new value in **Edit connection** and run a sync. The tenant ID stays fixed for a connection. For a different tenant, add a second source. An incomplete import leaves the last successful snapshot in place.

### Generate keys for remote users

Under **Remote User Sources → Edit connection → Wi-Fi PSK generation**, choose characters with length and character sets, or common words with a word count and separator. These settings apply to new keys for that source.

As a TACO administrator, open **Remote Users** and select **Actions → Generate missing PSKs**. With a named source selected, the action covers that source. With no source selected, it covers all named Google Workspace and Microsoft Entra ID sources. Each enabled source must have a successful latest sync. Generation covers active users across all pages and preserves any key they already have. Use the visibility toggle to reveal a saved key for an active user from the last successful sync on an enabled source. Editing and resetting keys require the source’s latest run to have succeeded. Choose the pencil next to an active remote user’s key to regenerate it or enter a manual PSK. The generation form starts with the source’s settings. Replacing an existing key requires confirmation. The same editor lets you override the deployment policy’s concurrent-client limit for that key. Edits and reveals are audited.

## Set up a FortiGate

1. Open **Infrastructure → Add FortiGate**. Enter the management FQDN or IP, optional port, VDOM, and REST API token. Paste a PEM CA certificate for private trust if needed. By default, the FortiGate certificate must match the management address. For a specific connection, **Skip certificate validation** keeps HTTPS and turns off server identity verification. Re-scan after changing the setting. Only TACO administrators can manage live destinations.
2. Choose **Scan FortiGate**, select a discovered MPSK profile, and continue. To create one instead, enter its name, confirm, and choose **Create profile on FortiGate**. Creation requires profile write permission. Scan again to pick the new profile. Creation does not attach it to an SSID or add groups or keys.
3. The profile selection is saved when you continue to **Deployment policies**. Choose **Add policy** to save a TACO user group, VLAN, approved FortiGate groups, and capacity settings. **Capacity planning** is an optional link below the policy list.

The token is encrypted in PostgreSQL with `secrets/fortigate_key`. Back up the key separately. For an upgrade, run `./scripts/init-secrets.sh` before starting Compose. Use a FortiGate REST API administrator scoped to the intended VDOM and the minimum permissions for your workflow. [FortiGate API administrator guidance](https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/940602/using-apis)

### Delete users, groups, and sources

System administrators can choose **Delete user** in either user editor, **Delete group** in a group editor, or **Delete source** under **Remote User Sources → Edit connection**. Remote users whose keys cannot be edited also have **Delete user** in their row. The confirmation lists the affected deployment policies and tracked key placements before you approve.

To remove several records at once, select the rows in Local Users, Remote Users, User Groups, or Remote User Sources, then choose **Delete selected**. The header checkbox selects the displayed rows. Review the selected names and affected placements before confirming. If the deployment changes during review, TACO asks you to check the updated plan.

Deleting a user removes their TACO memberships and stored Wi-Fi key. A deleted remote account stays excluded from future syncs for that source. The external directory keeps the account. Deleting a group removes its memberships and deployment policies. Its users and stored Wi-Fi keys remain available. Deleting a named remote source removes its connection settings, sync runs and history, imported users, mapped groups, and deployment policies. A source defined in the deployment environment is managed by that deployment.

Approval queues removal of the tracked placements shown in the confirmation. The FortiGate worker checks the recorded scope, ownership and VLAN before acting, then verifies the removal in live inventory. If removal fails, the deleted TACO record stays deleted and **Dashboard → Review retirements** shows the affected FortiGate, profile, entry, and error. Resolve the issue and choose **Retry failed retirements**. TACO records confirmed removals in Activity. Other deployment policies can still apply to users who remain eligible after a group is deleted.

### Reopen a saved deployment policy

In **Infrastructure**, choose **Deployment policies** for a FortiGate. The list shows policies for its selected profile. To test room for new keys, open the **Capacity planning** link and load a saved policy; enter a hypothetical new-key count to test capacity. **Edit** changes the saved policy. Changing preview inputs applies only to that preview. If a fresh scan no longer returns an approved MPSK group, review the saved policy before previewing again.

Policies are bound to the original management address, VDOM, and profile. Issue keys for users, then review the policy's proposed placement before applying changes or enabling automated applies.

### Limit when Wi-Fi keys can connect

Create a recurring schedule, one-time schedule, or schedule group on the FortiGate in the VDOM used by the deployment. TACO reads these objects during profile discovery. To pick up a new or renamed schedule, open **Infrastructure → MPSK profile → Wi-Fi key schedules** and choose **Scan FortiGate schedules**. The policy editor also links to the scan page. A failed scan keeps the last successful list.

In a deployment policy, choose **Wi-Fi access schedule**. **Always** is the default and leaves the key without a schedule on FortiGate. In a local or remote user’s Wi-Fi key editor, open **Client limit and schedule** to inherit the policy, choose **Always** explicitly, or select a different schedule. An override uses the selected schedule by name on every FortiGate and VDOM where the user is deployed. Create the corresponding schedule on each appliance that needs it.

The FortiGate enforces the schedule on the key. TACO shows the effective selection in the sync preview. A missing schedule blocks the affected key, and TACO checks that the named schedule still exists before writing it. For a key already on the controller, use **Apply key settings** in the preview to approve a schedule change. New keys use the effective schedule when provisioned, including through existing opt-in automation. TACO verifies the assignment by reading the key back. [FortiOS MPSK schedule reference](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/172620/config-wireless-controller-mpsk-profile)

### Preview policy matches

Set a **Priority** on each policy. Lower numbers win among policies for the same profile, and equal top priorities produce a conflict for overlapping users. In **Infrastructure**, choose **Preview PSK sync** for the FortiGate. Use **Matched users** to see which policies each user matches, which one takes priority, and whether a key is available. A remote source with a failed or pending sync is flagged. This preview changes no credentials or FortiGate settings.

### Preview a FortiGate profile

Open **Preview PSK sync** to see changes for the selected FortiGate profile across all deployment policies. Search by user, MPSK group, or entry name, or filter by result and policy. Use **Refresh preview** to check FortiGate again. For a remote policy, make sure the source mapping is current. Apply it in **User Groups** or let an automated source sync apply it. Applied members with a stored key and a current successful sync qualify. TACO reads live inventory once for the preview, resolves overlapping policies, and allocates available slots in policy priority order against shared profile capacity. Each row shows the proposed action, destination, and effective key limit. Review a matching name before confirming ownership. The preview uses inventory metadata such as VLAN and client limit.

### Schedule a read-only preview

In **Infrastructure**, open the FortiGate with its pencil, then choose **MPSK profile → Scheduled previews**. Choose a frequency for periodic drift checks and save. The first drift check becomes due after one interval. Daily and weekly mean elapsed intervals of 24 hours and seven days. TACO displays times in the browser’s local time.

The worker previews the profile currently selected for that FortiGate connection. After downtime it runs one overdue drift check and schedules the next from the new start time. Input changes also queue read-only previews for affected profiles, even when periodic checks are off. **Run history** identifies the trigger and records successes and failures. TACO keeps the 20 most recent runs and preserves the last successful result through a series of failures. Saved results show proposals and any removal hold. Choose **Open live preview** to verify current inventory and manually approve changes. Choose **Off** to pause periodic drift checks.

The worker needs network access to the FortiGate management interface and the same `fortigate_key` secret as the web service to read the saved API token. The standard Compose configuration mounts that secret on both services.

### Enable remote key automation

1. In a named remote source's **Schedule sync** settings, enable **Apply group mappings and generate missing keys after each sync**. The source prepares active identities using its saved mappings and generator settings. Preparation and the directory snapshot publish together. A failed import, missing mapped selector, or key-generation failure leaves the previous snapshot and keys available.
2. Open the target's **Scheduled previews**. On a test profile, check the proposed placement, VLAN, capacity, and removals. Set **Removal thresholds** on the profile and configure Email if you want removal hold notifications. Complete any ownership confirmations for existing entries.
3. Enable **Apply eligible remote key changes automatically** for that profile. The worker prepares a fresh plan against live inventory, then adds eligible remote keys, redeploys changed revisions and client limits for confirmed managed entries, and removes confirmed remote placements within the configured thresholds. If a removal is held, it stays subject to operator review even if the removal percentage later falls. Verified groups created under an opted-in policy become approved destinations for later keys under that policy.

To automate just key replacements, enable **Deploy replacements for managed Wi-Fi keys automatically** in the profile’s **Scheduled previews** settings. A single key save or bulk regeneration triggers the update for eligible local and remote users with a confirmed placement. Remote users need a successful sync and current applied mapping. Review first-time provisioning and other changes separately when only replacements are enabled. If controller read-back does not match the proposed operation, review the live profile before using **Resume automation**. Use generation settings compatible with FortiOS targeted scripts, such as the default alphanumeric generator, for keys that will be added to existing groups or redeployed.

For first-time local provisioning, enable **Automatically deploy new local Wi-Fi keys** on the selected deployment policy. Creating an eligible local user with a key or saving their first key triggers deployment. TACO uses the policy’s approved FortiGate groups, VLAN, and capacity settings. If group creation is allowed, TACO can create a group using the policy prefix and reuse it after verification. A first-key email requested on the user form queues after confirmed deployment. Review failures from the Dashboard before resuming automation.

Compose starts separate directory, FortiGate, and mail workers so a slow provider import or mail server does not block controller work. On a local installation, run `manage.py runworker` for all roles or use `--role directory`, `--role fortigate`, and `--role mail` in separately supervised processes.

Optional **Compact directory snapshots older than the last two successful syncs** runs bounded cleanup on that source. It preserves run and mapping audit history, the stored keys, the two latest complete snapshots, and old identity records that a current membership still references. Enable it for large recurring workloads when the older raw snapshots are no longer needed.

Run the synthetic PostgreSQL scale test from a configured development shell with `TACO_TEST_POSTGRES=1 TACO_RUN_SCALE_TEST=1 python manage.py test infrastructure.test_scale --settings=taco.test_settings`. Add `TACO_SCALE_DEPLOY_ALL=1` to exercise every deployment batch. The test uses a disposable database and simulated FortiGates.

### First live rollout

Start with a single existing profile and a small, known group. Verify a successful source sync, current mappings, ownership, capacity, and a clean preview before enabling automatic applies. Send a sample Wi-Fi email through the SMTP relay and verify its formatting in a mail client. Verify a real Wi-Fi association and VLAN for the pilot, and confirm a controlled removal hold sends the expected administrator notification. Review at least one scheduled sync and drift check before adding other profiles.

Keep a database backup and its matching secrets before upgrading or enabling production automation. The container release workflow checks a clean install, PostgreSQL upgrade and restore, and restart with the application state preserved. Use versioned release image tags with the matching Compose file for production upgrades.

### Schedule a remote source

In **Remote User Sources**, open **Sync details** for a named source, then choose **Schedule sync**. The schedule starts off. Choose a frequency and save to run the first sync after one interval. A disabled source pauses scheduled syncs, and an existing queued or running sync covers an interval that becomes due.

A successful sync queues previews for affected profiles. With automatic preparation enabled, TACO applies saved group mappings and issues missing keys before publishing the sync. With preparation off, review and apply mapping changes in **User Groups**. Unchanged imports preserve the current mapping. Local user, key, and deployment policy edits can also queue previews. A failed sync keeps the last good snapshot and blocks removal proposals based on that source.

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

Choose **Unlimited** to turn off both thresholds for new removal plans on the selected profile. TACO saves the previous values, and existing automatic holds still require operator review. When automatic applies are enabled, eligible removals without a hold can proceed unattended.

### Check one local key for the FortiGate lab

Use a lab SSID with an existing MPSK profile. In the deployment policy for your test user’s local group, set the test VLAN. Under **Advanced placement**, enter the capacity limits and allow proposed group creation with a prefix. In **Preview PSK sync → Profile changes**, choose **Review key addition** on the proposed local entry. Check the group, VLAN, and entry name, then choose **Apply one group and key**. If Wi-Fi email is enabled and the user has a valid address, you can choose **Email the Wi-Fi key after FortiGate verifies it** on the same confirmation. The **Matched users** view also offers **Check FortiGate** for enabled local users with stored keys and a winning policy. New entry names include a shortened local username and a suffix tied to the TACO user and FortiGate.

In the deployment policy’s **Wi-Fi key constraints** section, choose **Use profile default**, **Unlimited**, or **Set a maximum**. A custom limit allows 1–65,535 concurrent clients per key. The setting applies to keys created from the policy and appears in the approval preview. To make an exception, open the user’s editor and expand **Client limit** in the **Wi-Fi key** card. Choose **Inherit deployment policy** to clear the exception. TACO uses the effective value when creating the FortiGate entry.

For a proposed new group, choose **Apply one group and key** to approve the change. Approval expires after ten minutes and TACO checks the policy, credential revision, and live inventory again before sending one group creation request to FortiGate. TACO confirms the group, VLAN, and key entry by reading the inventory back. Verify a test client joins the intended SSID and lands on the assigned VLAN. Adding keys to an existing group, rotation, and revocation are outside this lab flow.

## Offline FortiGate discovery and placement

Use a least-privilege read-only FortiGate REST API administrator scoped to the intended VDOM. Run discovery from the deployment host or a local development environment that can reach the management interface. Verify the TLS hostname and use `--ca-file /path/to/trusted-ca.pem` with a private CA. The command prompts privately for the API token and emits a JSON summary with profile names, group names, VLANs, and key counts. It discards any passphrases in the response. [FortiGate API administrator guidance](https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/940602/using-apis)

```sh
export TACO_SECRET_KEY_FILE=secrets/django_key POSTGRES_PASSWORD_FILE=secrets/database_password
(umask 077; .venv/bin/python manage.py discover_fortigate --url https://fortigate.example.net --vdom root > secrets/fortigate-inventory.json)
```

On **Infrastructure → Offline capacity planning**, upload that inventory and choose one profile. For an empty-profile dry run, leave the upload blank. Enter validated capacity values and the number of **additional** keys to place. The effective group and key limits must account for remaining capacity across the relevant profile, VDOM, and device, including other profiles. Approve specific existing groups by name and enter the target VLAN. Enable proposed new groups if you want to model expansion. The planner shows which existing groups would receive entries, which new groups would be needed, and how many keys stay unplaced. It makes no infrastructure changes.

## Portable backups and disaster recovery

In **Settings → Backups**, choose a passphrase and select **Create backup**. Refresh the page and download the encrypted `.tacobak` file when it is ready. Store a copy and its passphrase in separate places outside the TACO machine. This file includes the PostgreSQL application data and the keys needed to decrypt Wi-Fi passphrases, directory credentials, FortiGate tokens, and the SMTP password.

The same page can schedule daily or weekly backups. The worker encrypts each backup with the passphrase saved for that schedule. Keep the passphrase independently so you can restore after losing the server. The page reports completed and failed backups.

### Store scheduled backups off the machine

Native Python, Docker Compose, and Docker Desktop can connect directly to a backup server. Open **Settings → Backups → Connect a remote server** and choose a protocol. Enter the server, an existing folder, and a dedicated account with permission to create, read, rename, and delete files in that folder. TACO checks those permissions with a disposable test file before saving. After saving, select **Daily** and enter the backup passphrase under **Scheduled backups**. Use **Create backup** once to verify an encrypted archive appears on the server.

| Protocol | Destination details |
| --- | --- |
| SFTP | TACO uses password login. By default, enter the server’s OpenSSH public host key from a trusted source, such as the server’s `ssh_host_ed25519_key.pub` file. To connect without a key, select **Skip SFTP host-key verification**. The transfer stays encrypted, but a server impersonating the destination could receive the login password. |
| SMB 3 | Set the folder to the share name and optional subfolder, such as `Backups/TACO`. For a domain account use `DOMAIN\backup-user`. The server must support SMB 3 encryption and NTLM authentication. |
| FTP over TLS | Uses explicit TLS and verifies the server certificate against the operating system’s trusted roots. Allow the server’s passive data ports from TACO. |
| FTP | Use for legacy servers on trusted networks. The archive is encrypted by TACO, while the server login and FTP commands travel in cleartext. |

Manual and scheduled jobs both use the active destination. Each job keeps its original destination so its browser download continues to use that location after a change. If a remote write fails, TACO marks the job failed and reports it in Activity. Retry by creating another backup once the server is available. Apply retention rules on the server. The destination and its credentials are specific to the installation and must be set up again after recovery.

### Use a host-mounted backup share

On native Python, mount a writable backup share and export `TACO_BACKUP_DIR=/mnt/backups/taco` in the environment shared by the web app and directory worker. Restart both services to pick up the environment. On Docker Compose, mount the share on both services and set the same destination in each. The container user has UID `10001`.

```yaml
services:
  web:
    environment:
      TACO_BACKUP_DIR: /offsite
    volumes:
      - /mnt/backups/taco:/offsite
  worker:
    environment:
      TACO_BACKUP_DIR: /offsite
    volumes:
      - /mnt/backups/taco:/offsite
```

Mount the network share before starting these services. Docker Desktop schedules write to `taco-desktop-extension-recovery` by default. Download the files or have your host backup software copy the encrypted files from that volume to independent storage. Schedule retention on the backup destination.

### Restore or move an installation

1. Deploy a fresh native Python, Docker Compose, or Docker Desktop instance using the same TACO version as the source. Keep a note of the source version with your backups. The PostgreSQL data is portable across supported deployments with the same TACO schema.
2. Before creating an administrator, open the fresh instance over its local HTTPS address. Select **Restore from a backup**, upload the `.tacobak` file, and enter its passphrase. From the deployment host, `python manage.py taco_backup restore /path/to/backup.tacobak` uses the same restore path and prompts for the passphrase.
3. Sign in with an administrator account from the backup. Check directory connections, deployment policies, recently issued keys, and mail settings. Background work is paused after restore. If moving systems, stop the old instance and choose **Resume background work** in **Settings → Backups** after verification. Set up your backup schedule again for the new destination.

Database passwords, TLS certificates, browser sessions, deployment environment variables, and the backup schedule belong to the destination installation. Reconfigure any external Google credential file, custom CA, or HTTPS hostname there. Keep the recovery state directory or volume with your PostgreSQL database after restore. It stores the restored credential keys. Allow temporary disk space for an additional copy of the archive during backup and restore.

## Operate and recover

### Daily checks and troubleshooting

```sh
docker compose ps -a
docker compose logs --tail=100 web migrate
docker compose logs --tail=100 worker fortigate-worker mail-worker
```

Use the same Compose files and project name for every command. Deployments that use the optional Google override should include `-f compose.yaml -f compose.google.yaml` on each command. Enable the Docker service at host boot if the installation should come back automatically. The database, web app, and workers use the Compose restart policy. The migration service is a one-shot job.

| Symptom | Check |
|---|---|
| Web or workers fail to start | Inspect `migrate` and `db` logs. Check that the matching secret files are readable inside the relevant service and that the Compose project is using the intended volume. |
| First administrator setup is blocked | Open the app from the host over direct HTTPS with the default loopback binding. An initialized database uses normal sign-in. |
| Browser rejects the hostname, certificate, or form submission | Check DNS and certificate names, `TACO_ALLOWED_HOSTS`, `TACO_TRUSTED_ORIGINS`, and forwarded host and scheme. Test from the same network as operators. |
| Directory sync fails | Read the run error and confirm the delegated identity, numeric service account ID, granted scopes, and network access. TACO retains the last complete snapshot. |
| FortiGate scan or apply fails | Verify the target address, VDOM, certificate, API permissions, selected profile, and available capacity. If an apply is paused, compare current inventory and recorded ownership before using **Resume automation**. |
| Test email or Wi-Fi delivery fails | Check the relay port, TLS mode, sender, saved credentials, and recipient address. Check **Recent deliveries** and `mail-worker` logs before resending. |

To recover a known administrator password from the deployment host, run `docker compose exec web python manage.py changepassword operator-name` with the account's username. To create a replacement full administrator if no active one remains, run `docker compose exec web python manage.py createsuperuser`.

Use `docker compose stop` to stop containers and keep their state, or `docker compose down` to remove containers and retain the database volume. Adding `--volumes` deletes the database volume.

### Back up the deployment

Record the running image tag and Compose project name. Save the database dump, `.env`, and any Compose overrides. Back up the original secret files to restricted storage separate from the database dump.

```sh
umask 077
backup_dir="$HOME/taco-backups/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$backup_dir"
docker compose exec -T db pg_dump --username=postgres --dbname=taco --format=custom > "$backup_dir/taco.dump"
test -s "$backup_dir/taco.dump"
cp -p .env "$backup_dir/deployment.env"
```

Preserve `django_key`, `psk_key`, `directory_key`, and `fortigate_key` with the backup so TACO can verify or decrypt its stored data. Also preserve the database passwords and any optional Google JSON credentials. Preserve the TLS certificate and private key if clients rely on that certificate. Keep backups, passwords, and private keys out of Git. Treat `.env` and local overrides as private configuration. If the installation was restored from a portable backup, also preserve its recovery state directory or volume, which contains the restored credential keys.

### Choose an upgrade path

| Installation | How to upgrade |
|---|---|
| Local Python checkout | Use **Settings → Updates** with the Linux user services, or follow the manual upgrade procedure below. |
| Docker Compose with published images | Use the [matching tagged deployment files and image](#upgrade-a-tagged-deployment). |
| Docker Compose built from source | Follow the tagged deployment backup and verification steps. After updating the checkout, run `docker compose build web` with `TACO_IMAGE=taco:local`, then `docker compose up -d --no-build --wait`. |
| Docker Desktop extension | Export an encrypted backup, then use `docker extension update thewifininja/taco-desktop:VERSION` with the new numeric version. The update reuses the volumes. **Uninstall** can delete them. |

#### Update from GitHub on a local Python installation

Use a Linux Git checkout that tracks its matching branch in the official TACO GitHub repository. Set up `.venv`, the local `.env.dev`, and PostgreSQL first. Install a compatible `pg_dump` client or export its path as `TACO_PG_DUMP` in `.env.dev`. The default user services run in that checkout and read `.env.dev`. If you use another loopback port, export `TACO_LOCAL_PORT` there so the web service and health check agree.

Install the persistent web and worker units once. For a fresh setup, apply migrations and collect static files with the local Python environment first. Stop any existing web and worker processes before starting the new units, and leave PostgreSQL running.

```sh
./scripts/install-local-services.sh
systemctl --user start taco-local-web.service taco-local-worker.service
```

In **Settings → Updates**, select **Check GitHub**, then **Install update** to apply the displayed commit. The upgrader prepares dependencies before stopping services, backs up PostgreSQL, advances the clean Git checkout, runs migrations, collects static files, and restarts the services. It verifies HTTPS health before starting the worker. The same operation is available at the host with `./scripts/upgrade-local.sh check`, `apply`, or `status`.

The updater follows your tracked branch and accepts fast-forward changes on a clean checkout. For custom service names, export `TACO_UPGRADE_WEB_UNIT` and `TACO_UPGRADE_WORKER_UNIT` in `.env.dev`. Both services must use the checkout as their working directory and launch via `scripts/run-local.sh`. The updater keeps each database dump, commit record, and newly prepared virtual environment under `secrets/local-upgrade/`. The services use the active environment selected there.

If the app does not return, check `secrets/local-upgrade/status.json` and `journalctl --user -u taco-local-upgrade.service` on the host. If the checkout or schema changed, recover with the recorded previous commit, matching database dump, and original keys. Point `secrets/local-upgrade/python` to the recorded previous virtual environment, or remove that symlink to return to the initial `.venv`. Archive the status file after the restored web and worker services are healthy to allow another update.

#### Update a shared Docker Desktop extension

The shared installer opens Docker Desktop for a first install. Docker Desktop does not show update notifications for extensions distributed this way. Use the next version from a successful [Desktop build](https://github.com/thewifininja/TACO/actions/workflows/desktop-extension.yml) and run the update in place. For example, to update an older installation to 0.1.11:

```sh
docker extension update thewifininja/taco-desktop:0.1.11
docker extension ls
```

Open **TACO → Open TACO** and verify sign-in. If you use filesystem snapshots, keep the PostgreSQL, key, and recovery volumes together. [Docker Desktop’s shared extension update instructions](https://docs.docker.com/extensions/non-marketplace/#update-an-extension)

#### Upgrade a local Python checkout

1. Record the running commit or tag. Pause writes and email delivery, allow active jobs to finish, and stop the web app and all workers using the service or launcher that started them. Leave PostgreSQL running to take the backup.
2. Use your local PostgreSQL connection to save a custom-format `pg_dump`. Keep the dump and a restricted backup of the matching `.env.dev` or equivalent configuration, original encryption keys, and local TLS material. Update to the target commit or tag while keeping the same database and key paths.
3. Activate the existing virtual environment or recreate it if the target version requires a different Python version. Load the same environment as the running service, then run the following from the updated checkout.

   ```sh
   python -m pip install -r requirements.txt
   python manage.py migrate --noinput
   python manage.py collectstatic --noinput
   ```

4. Restart the web app and workers. On a checkout already using the workstation helper, use `./secrets/dev/start` after stopping the old processes. Verify HTTPS sign-in, the dashboard, and a sample email before re-enabling automation. If the update changed the schema and must be rolled back, restore the matching pre-upgrade database and keys with the previous code.

### Upgrade a tagged deployment

1. Review the release notes and backup instructions. Pause automatic writes and delivery through Settings and wait for any active controller work to finish. Stop the writer services before taking your pre-upgrade backup.

   ```sh
   docker compose stop -t 90 web worker fortigate-worker mail-worker
   ```

2. From a tagged deployment checkout, fetch and switch to the desired release's deployment files. Keep the same Compose project name, `.env`, `secrets/`, and volume. Update `TACO_IMAGE` in `.env` to the matching tag. Run the secret initialization script to add any newly required files. It preserves existing files.

   ```sh
   git fetch --tags origin
   git switch --detach RELEASE_TAG
   ./scripts/init-secrets.sh
   docker compose config --quiet
   docker compose pull db web
   docker compose up -d --no-build --wait
   docker compose ps -a
   ```

3. Verify HTTPS sign-in, the migration result, a representative source sync, a fresh preview, and test SMTP as applicable. Resume only the profiles and delivery settings that should run.

To roll back after a schema upgrade, restore the pre-upgrade database and its matching secrets with the previous image and Compose files. Review current FortiGate inventory before resuming writes because database recovery cannot reverse changes already made on a controller.

### Restore or rehearse recovery

Use the matching release files and original secrets. Start with an empty database volume on the same PostgreSQL major version. For a rehearsal, use a separate checkout, a distinct project name, and an unused host port. The example launches the web service alone for verification and leaves all background workers stopped.

```sh
backup=/path/to/taco.dump
docker compose -p taco-recovery up -d --wait db
docker compose -p taco-recovery exec -T db pg_restore --username=postgres --dbname=taco --exit-on-error < "$backup"
TACO_PORT=8001 docker compose -p taco-recovery up -d --no-build --wait web
docker compose -p taco-recovery ps -a
```

Use the recovery hostname and matching certificate settings for the web check. Verify sign-in, directory state, policy mappings, and that a dummy or designated recovery key decrypts with the restored secret. If restoring production, review or cancel pending deliveries and alerts, compare saved placements with a live read-only preview, and verify enabled automation settings before starting the workers. Start the normal project only after checking the restored state and removing any isolated verification instance from the production route.

## Mirror releases to Docker Hub

Create the public repository `thewifininja/taco` in Docker Hub for search visibility. Create a Docker Hub token with repository write access and store it as the GitHub Actions repository secret `DOCKERHUB_TOKEN`. The tagged release workflow publishes one tag for both AMD64 and ARM64 to GHCR and mirrors it to Docker Hub when the secret is configured. GitHub publishes the Release after the image publication jobs succeed. Keep the token out of source files and chat. [Development release workflow](../CONTRIBUTING.md#versions-and-releases) · [Docker Hub repository setup](https://docs.docker.com/docker-hub/repos/create/) · [GitHub Actions credentials](https://docs.docker.com/build/ci/github-actions/)

To mirror the original single-architecture release candidate manually, log in to Docker Hub with your token at the Docker password prompt, then copy the image using the same tag.

```sh
docker login --username thewifininja
docker pull ghcr.io/thewifininja/taco:v0.1.0-rc.1
docker tag ghcr.io/thewifininja/taco:v0.1.0-rc.1 thewifininja/taco:v0.1.0-rc.1
docker push thewifininja/taco:v0.1.0-rc.1
```
