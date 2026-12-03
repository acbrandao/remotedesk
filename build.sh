#!/usr/bin/env bash
# Builds the frontend, embeds it in the Go binary, and writes ./bin/remotedesk.
set -euo pipefail
cd "$(dirname "$0")"
(cd web && npm ci --no-audit --no-fund >/dev/null 2>&1 || npm install --no-audit --no-fund >/dev/null && npm run build)
rm -rf server/internal/webui/dist && mkdir -p server/internal/webui/dist
cp -r web/dist/. server/internal/webui/dist/ && touch server/internal/webui/dist/.keep
mkdir -p bin
(cd server && GOTOOLCHAIN=auto CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../bin/remotedesk .)
echo "built bin/remotedesk"
