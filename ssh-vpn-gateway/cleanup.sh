#!/usr/bin/env bash
set -euo pipefail
echo "SSH VPN Gateway Cleanup Utility"
read -rp "This will STOP containers and DELETE all logs, ACLs, and the web GUI database. Continue? (y/N): " ans
if [[ ! "$ans" =~ ^[Yy]$ ]]; then echo "Cleanup aborted."; exit 0; fi
docker compose down || true
for tbl in iptables ip6tables; do echo "Cleaning ACL chains from $tbl..."; if $tbl -S SSH_ACL >/dev/null 2>&1; then for chain in $($tbl -S | awk '/^-N USER_/ {print $2}'); do $tbl -F "$chain" || true; $tbl -X "$chain" || true; done; $tbl -F SSH_ACL || true; $tbl -D OUTPUT -j SSH_ACL 2>/dev/null || true; $tbl -X SSH_ACL || true; else echo "No SSH_ACL chain found in $tbl."; fi; done
#rm -rf ./logs ./acl ./webgui-db
#mkdir -p logs acl webgui-db
#chmod 777 logs acl webgui-db
#touch webgui-db/users.db
#chmod 666 webgui-db/users.db
echo "Cleanup complete."
