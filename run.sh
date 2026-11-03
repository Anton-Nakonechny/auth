#!/bin/bash
# Start auth-service (port 9997). Needs Postgres (`docker compose up -d`) and the
# gitignored .env.key (Google client id/secret, token pepper), which Spring loads
# itself via spring.config.import in application.yml.
set -euo pipefail
cd "$(dirname "$0")"

echo "Starting auth-service ..."
# `spring-boot:run` is a direct CLI goal, so `-am` would also run it on auth-parent
# (no main class). Build the reactor once with `-am install`, then run ONLY auth-service.
mvn -pl auth-service -am -DskipTests clean install
exec mvn -pl auth-service spring-boot:run
