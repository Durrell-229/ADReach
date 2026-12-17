#!/usr/bin/env bash
# Spin up a disposable Samba Active Directory lab for ADReach integration tests.
# Usage: ./lab/lab_setup.sh [image]
set -euo pipefail

IMAGE="${1:-instrumentist/samba-ad-dc:latest}"
NAME="${ADREACH_LAB_NAME:-adreach-lab}"
DOMAIN="${ADREACH_LAB_DOMAIN:-CORP.LOCAL}"
REALM="${ADREACH_LAB_REALM:-CORP.LOCAL}"
ADMIN_PASS="${ADREACH_LAB_ADMIN_PASS:-AdReach-Lab-2026!}"

if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  docker rm -f "$NAME" >/dev/null
fi

docker run -d --name "$NAME" --hostname dc01 --cap-add NET_ADMIN \
  -p 1389:389 -p 1636:636 \
  -e DOMAIN="$DOMAIN" \
  -e REALM="$REALM" \
  -e ADMIN_PASSWORD="$ADMIN_PASS" \
  "$IMAGE"

echo "Started $NAME (domain $DOMAIN, LDAP 127.0.0.1:1389)"
echo "Waiting for Samba AD DC to come online..."
for i in $(seq 1 60); do
  if docker logs "$NAME" 2>&1 | grep -qiE 'samba|smbd|started|ready' && nc -z 127.0.0.1 1389; then
    echo "LDAP port is up after ${i}s"
    exit 0
  fi
  sleep 1
done
echo "error: LDAP port did not come up" >&2
docker logs "$NAME" | tail -30 >&2
exit 1
