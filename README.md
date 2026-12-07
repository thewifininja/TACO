# TACO

<a href="https://open.docker.com/extensions/marketplace?extensionId=thewifininja/taco-desktop&amp;tag=latest"><img src="https://img.shields.io/badge/Install%20in%20Docker%20Desktop-0B57D0?style=for-the-badge&amp;logo=docker&amp;logoColor=white" width="320" alt="Install in Docker Desktop"></a>

Trusted Access and Credential Orchestration is a self-hosted application for turning identity policy into managed network access. TACO imports Google Workspace and Microsoft Entra ID users and manages WPA2 multiple pre-shared keys (MPSKs) on FortiGate.

TACO supports scheduled directory sync, scoped operators, group and OU mappings, FortiGate previews, and opt-in provisioning with removal approval holds. Administrators can email verified Wi-Fi passphrases using customizable plain-text and HTML templates. A fresh install starts with no imported users. You can run a sample directory sync if you want to explore the UI first.

## Deploy with Docker Compose

For a fresh Linux host with Docker Engine, Compose, Git, OpenSSL, and curl, use the matching release files and prebuilt container.

```sh
git clone --depth 1 --branch v0.1.0 https://github.com/thewifininja/TACO.git taco
cd taco
sed 's|^TACO_IMAGE=.*|TACO_IMAGE=ghcr.io/thewifininja/taco:v0.1.0|' .env.example > .env
./scripts/init-secrets.sh
docker compose pull db web
docker compose up -d --no-build --wait
```

Open [TACO on localhost](https://localhost:8000) from the deployment host. Trust the generated `secrets/tls.crt` certificate before creating the first administrator. The deployment guide covers operator HTTPS, directory providers, FortiGate, SMTP, and recovery. [Docker Compose deployment guide](docs/deployment.md)

For a local install with automatic storage setup, see the [Docker Desktop extension](docs/deployment.md#install-from-docker-desktop).

- [Development and automated releases](CONTRIBUTING.md)
- [Upgrade local, Compose, or Docker Desktop installs](docs/deployment.md#choose-an-upgrade-path)
- [Architecture and pilot scope](docs/architecture.md)
- [Progress and handoff](docs/continuity.md)
- [Repository guidance](AGENTS.md)
