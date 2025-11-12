#!/usr/bin/env bash
set -euo pipefail
mkdir -p logs acl webgui-db
chmod 777 logs acl webgui-db || true
touch webgui-db/users.db
chmod 666 webgui-db/users.db || true
docker compose up -d --build
echo "Started. Web GUI: https://localhost:8443  (Admin / Admin123)"
