#!/usr/bin/env bash
set -euo pipefail
net="portal-$$"
db="$net-db"
app="$net-app"
cleanup() {
  docker logs "$app" 2>/dev/null || true
  docker rm -fv "$app" "$db" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null
}
docker network create "$net" >/dev/null
trap cleanup EXIT
password=$(openssl rand -hex 24)
docker run -d --network "$net" --name "$db" -e POSTGRES_PASSWORD="$password" postgres:17
for i in {1..45}; do
  if docker exec "$db" pg_isready -h 127.0.0.1 -U postgres; then break; fi
  sleep 1
done
gateway=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$net")
origin=http://127.0.0.1:18080
docker run -d --name "$app" --network "$net" -p 127.0.0.1:18080:8080 \
  -e DATABASE_URL="postgres://postgres:$password@$db/postgres" \
  -e PORTAL_ORIGIN="$origin" -e TRUSTED_PROXY="$gateway" dns-controller:test
ready() { curl -fsS --retry 15 --retry-all-errors --retry-delay 1 "$origin/health/ready"; }
ready
url="$origin/api/device"
one='X-Real-IP: 10.0.0.11'
two='X-Real-IP: 10.0.0.12'
curl -fsS -H "$one" "$url" | jq -e '.preferences==null and .address=="10.0.0.11"'
[[ $(curl -s -o /dev/null -w '%{http_code}' "$url") == 403 ]]
write=(-X PUT -H "$one" -H 'Content-Type: application/json')
[[ $(curl -s -o /dev/null -w '%{http_code}' "${write[@]}" -d '{"block_ads":true}' "$url") == 403 ]]
write+=(-H "Origin: $origin")
[[ $(curl -s -o /dev/null -w '%{http_code}' "${write[@]}" -d '{"address":"10.0.0.12","block_ads":true}' "$url") == 422 ]]
curl -fsS "${write[@]}" -d '{"block_ads":true}' "$url" | jq -e '.status=="pending"'
docker restart "$app"
ready
curl -fsS -H "$one" "$url" | jq -e '.preferences.block_ads==true'
curl -fsS -H "$two" "$url" | jq -e '.preferences==null'
docker rm -f "$app"
docker run -d --name "$app" --network "$net" -p 127.0.0.1:18080:8080 \
  -e DATABASE_URL="postgres://postgres:$password@$db/postgres" \
  -e PORTAL_ORIGIN="$origin" dns-controller:test
ready
google-chrome --headless --disable-gpu --virtual-time-budget=8000 --dump-dom "$origin" > /tmp/portal-dom.html
grep -F 'No preference saved yet.' /tmp/portal-dom.html
