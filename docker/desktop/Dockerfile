FROM --platform=$BUILDPLATFORM postgres:17-bookworm AS configuration
ARG TACO_APP_IMAGE=ghcr.io/thewifininja/taco:v0.1.0-rc.1
COPY docker/desktop/compose.yaml /compose.yaml
RUN sed -i "s|ghcr.io/thewifininja/taco:v0.1.0-rc.1|$TACO_APP_IMAGE|" /compose.yaml

FROM postgres:17-bookworm
ARG TACO_ICON_URL=https://raw.githubusercontent.com/thewifininja/TACO/refs/heads/codex/fortigate-key-ownership/docker/desktop/icon.svg

LABEL org.opencontainers.image.title="TACO" \
      org.opencontainers.image.description="Run TACO with a local database and persistent keys." \
      org.opencontainers.image.vendor="thewifininja" \
      org.opencontainers.image.source="https://github.com/thewifininja/TACO" \
      com.docker.desktop.extension.api.version=">= 0.3.3" \
      com.docker.desktop.extension.icon="$TACO_ICON_URL" \
      com.docker.extension.publisher-url="https://github.com/thewifininja" \
      com.docker.extension.detailed-description="Install TACO, PostgreSQL and background workers together. Docker manages the database and encryption key volumes automatically." \
      com.docker.extension.screenshots="[]" \
      com.docker.extension.categories="networking,security" \
      com.docker.extension.changelog="https://github.com/thewifininja/TACO/commits/"

COPY docker/desktop/metadata.json docker/desktop/icon.svg /
COPY docker/desktop/ui /ui
COPY --from=configuration /compose.yaml /compose.yaml
COPY --chmod=0555 docker/desktop/init-storage.sh /usr/local/bin/taco-init-storage
COPY --chmod=0555 docker/init-db.sh /docker-entrypoint-initdb.d/taco.sh
