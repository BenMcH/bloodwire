#!/bin/bash
# Run only on disposable CI VMs. No ports or resources shared with a deployment.
set -euo pipefail
export COMPOSE_PROJECT_NAME="bwtest-$$"
export BLOODWIRE_IMAGE=${BLOODWIRE_IMAGE:-bloodwire:local}
export BLOODWIRE_ADMIN_PASSWORD=compose-test-password
trap 'docker compose down -v' EXIT
docker compose run --rm --no-deps -e BLOODWIRE_ADMIN_PASSWORD bloodwire init /data/state vpn.example:51820 10.33.0.0/24,fd42:1234::/64 - 10.33.0.1/24,fd42:1234::1/64
docker compose up -d --wait --wait-timeout 60
docker compose exec -T bloodwire /bloodwire check /data/state
[[ $(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:51821/) == 401 ]]
[[ $(curl --noproxy '*' -sS -u "admin:$BLOODWIRE_ADMIN_PASSWORD" -o /dev/null -w '%{http_code}' http://127.0.0.1:51821/health) == 200 ]]
docker compose cp bloodwire:/data/state/admin - | tar -xO | grep -Eq '^\$argon2id\$'
