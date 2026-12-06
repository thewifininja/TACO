# TACO

<a href="https://open.docker.com/extensions/marketplace?extensionId=thewifininja/taco-desktop&amp;tag=latest"><img src="https://img.shields.io/badge/Install%20in%20Docker%20Desktop-0B57D0?style=for-the-badge&amp;logo=docker&amp;logoColor=white" width="320" alt="Install in Docker Desktop"></a>

Trusted Access and Credential Orchestration is a self-hosted project for turning identity policy into managed network access. Google Workspace is the first directory integration. WPA2 multiple pre-shared keys (MPSKs) on FortiGate are the first planned network workflow.

The pilot provides a custom operator interface for directory sync and previews for group and OU membership mappings. The Local Users screen manages identities and group memberships directly and lets administrators generate and reveal Wi-Fi PSKs. External sync starts with mock data. Add named Google Workspace connections from Remote User Sources for read-only sync, or use a named sample connection to test remote group mappings. Infrastructure includes a FortiGate placement preview and read-only inventory discovery.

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

Open [TACO on localhost](http://localhost:8000), create the administrator account. Once signed in, open the sample source under **Remote User Sources** and select **Sync directory**. The [deployment guide](docs/deployment.md) covers the service and storage mappings, Google setup, and the pilot workflow.

To move an existing installation, use the [recovery instructions](docs/deployment.md#operate-and-recover) with your PostgreSQL backup, matching secret files, and local Compose configuration.

- [Architecture and pilot scope](docs/architecture.md)
- [Progress and handoff](docs/continuity.md)
- [Repository guidance](AGENTS.md)
