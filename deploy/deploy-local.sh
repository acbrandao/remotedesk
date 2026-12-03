#!/usr/bin/env bash
# Builds and (re)starts the stack on this host, with automatic rollback.
#
# Docker here is a snap that cannot read /opt, so the image is built from a
# streamed context and the live compose project lives in /root/remotedesk
# (compose file + override + .env).
#
# Safety: the running image is kept as remotedesk:previous; containers left
# half-created by an interrupted earlier run are removed; and if the new
# version is not healthy within 90 s, the previous image is put back.
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
LIVE=/root/remotedesk
COMPOSE=(docker compose --project-directory "$LIVE" -f "$LIVE/docker-compose.yml" -f "$LIVE/docker-compose.override.yml")

mkdir -p "$LIVE"
[ -f "$LIVE/.env" ] || { echo "missing $LIVE/.env (copy .env.example and fill it in)"; exit 1; }

# Roll back to what is actually running, not to whatever "latest" points at
# (after a failed deploy those differ).
running=$("${COMPOSE[@]}" ps -q remotedesk 2>/dev/null || true)
if [ -n "$running" ] && [ "$(docker inspect -f '{{.State.Health.Status}}' "$running" 2>/dev/null)" = healthy ]; then
  docker tag "$(docker inspect -f '{{.Image}}' "$running")" remotedesk:previous
elif docker image inspect remotedesk:latest >/dev/null 2>&1 && ! docker image inspect remotedesk:previous >/dev/null 2>&1; then
  docker tag remotedesk:latest remotedesk:previous
fi

echo "==> building image"
tar -C "$SRC" --exclude-from="$SRC/.dockerignore" --exclude='./web/node_modules' -cf - . | docker build -q -t remotedesk:latest - >/dev/null

cp "$SRC/docker-compose.yml" "$LIVE/docker-compose.yml"
cp "$SRC/deploy/docker-compose.snap-override.yml" "$LIVE/docker-compose.override.yml"

# A recreate that was interrupted leaves "<id>_remotedesk-remotedesk-1" in
# state Created and the real container stopped; clear it so compose can proceed.
docker ps -a --filter status=created --filter name=remotedesk-remotedesk-1 -q | xargs -r docker rm >/dev/null

wait_healthy() {
  local id state
  for _ in $(seq 1 45); do
    id=$("${COMPOSE[@]}" ps -q remotedesk 2>/dev/null || true)
    state=$([ -n "$id" ] && docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || echo missing)
    [ "$state" = healthy ] && return 0
    sleep 2
  done
  return 1
}

echo "==> starting"
"${COMPOSE[@]}" up -d --no-build --remove-orphans
if wait_healthy; then
  "${COMPOSE[@]}" ps
  echo "==> deployed"
  exit 0
fi

echo "!! new version did not become healthy; last log lines:" >&2
docker logs --tail 30 "$("${COMPOSE[@]}" ps -aq remotedesk)" >&2 || true
if docker image inspect remotedesk:previous >/dev/null 2>&1; then
  echo "!! rolling back to the previous image" >&2
  docker tag remotedesk:previous remotedesk:latest
  "${COMPOSE[@]}" up -d --no-build --force-recreate remotedesk
  wait_healthy && echo "!! rollback complete; the site is on the previous version" >&2
fi
exit 1
