# TACO

Trusted Access and Credential Orchestration is a self-hosted application for turning identity policy into managed network access. The first workflow imports Google Workspace users and manages WPA2 multiple pre-shared keys (MPSKs) on FortiGate.

TACO supports scheduled directory sync, scoped operators, group and OU mappings, FortiGate previews, and opt-in provisioning with removal approval holds. Administrators can deliver verified keys through emailed one-time HTTPS links. The install starts with a sample directory, so you can test the UI before connecting real infrastructure.

## Run locally

From a new workstation, clone the repository and open it:

```sh
git clone https://github.com/thewifininja/TACO.git
cd TACO
```

For a fresh installation with Docker Engine and the Compose plugin installed:

```sh
cp .env.example .env
./scripts/init-secrets.sh
docker compose build web
docker compose up -d --no-build --wait
```

Open [TACO on localhost](https://localhost:8000) and create the administrator account. The setup script generates a self-signed certificate at `secrets/tls.crt`. Trust that local certificate in your browser before signing in. Once signed in, open the sample source under **Remote User Sources** and select **Sync directory**. The [deployment guide](docs/deployment.md) covers certificate setup, service and storage mappings, Google setup, and the pilot workflow.

To move an existing installation, use the [recovery instructions](docs/deployment.md#operate-and-recover) with your PostgreSQL backup, matching secret files, and local Compose configuration.

- [Architecture and pilot scope](docs/architecture.md)
- [Progress and handoff](docs/continuity.md)
- [Repository guidance](AGENTS.md)
