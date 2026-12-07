#!/bin/sh
set -eu

TACO_DATABASE_PASSWORD=$(cat "${TACO_DATABASE_PASSWORD_FILE:-/run/secrets/database_password}")
export TACO_DATABASE_PASSWORD
psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set ON_ERROR_STOP=1 <<'SQL'
\getenv taco_password TACO_DATABASE_PASSWORD
CREATE ROLE taco LOGIN PASSWORD :'taco_password';
ALTER DATABASE taco OWNER TO taco;
SQL
unset TACO_DATABASE_PASSWORD
