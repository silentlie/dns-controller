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
curl -fsS "$origin/health/live"
curl -fsSI "$url" -H "$one" | grep -i '^cache-control: no-store'
curl -fsSI "$origin/" | grep -i "frame-ancestors 'none'"
[[ $(curl -s -o /dev/null -w '%{http_code}' "${write[@]}" -H "Origin: $origin" -d '{"block_ads":true}' "$url") == 403 ]]
[[ $(curl -s -o /dev/null -w '%{http_code}' "${write[@]}" -H 'X-Expected-Address: 10.0.0.12' -d '{"block_ads":true}' "$url") == 409 ]]
curl -fsS -H "$one" "$url" | jq -e '.preferences==null'
[[ $(head -c 131073 /dev/zero | curl -s -o /dev/null -w '%{http_code}' "${write[@]}" --data-binary @- "$url") == 413 ]]
write+=(-H 'X-Expected-Address: 10.0.0.11')
[[ $(curl -s -o /dev/null -w '%{http_code}' "${write[@]}" -d '{"address":"10.0.0.12","block_ads":true}' "$url") == 422 ]]
for invalid in '{"block_ads":true,"bypass_minutes":1440}' '{"block_ads":true,"block":["https://invalid.example"]}' '{"block_ads":true,"allow":["a.test"],"block":["A.test"]}'; do
  [[ $(curl -s -o /dev/null -w '%{http_code}' "${write[@]}" -d "$invalid" "$url") == 400 ]]
done
curl -fsS "${write[@]}" -d '{"block_ads":true}' "$url" | jq -e '.status=="pending"'
# Recover into an empty database, leaving the source intact.
docker exec "$db" createdb -U postgres recovered
docker exec "$db" pg_dump -U postgres -Fc postgres |
  docker exec -i "$db" pg_restore -U postgres --exit-on-error -d recovered
docker stop "$db"
[[ $(curl -s --max-time 12 -o /dev/null -w '%{http_code}' "$origin/health/ready") == 503 ]]
curl -fsS "$origin/health/live"
docker start "$db"
ready
docker rm -f "$app"
docker run -d --name "$app" --network "$net" -p 127.0.0.1:18080:8080 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e DATABASE_URL="postgres://postgres:$password@$db/recovered" \
  -e PORTAL_ORIGIN="$origin" -e TRUSTED_PROXY="$gateway" dns-controller:test
ready
curl -fsS -H "$one" "$url" | jq -e '.preferences.block_ads==true'
curl -fsS -H "$two" "$url" | jq -e '.preferences==null'
docker rm -f "$app"
docker run -d --name "$app" --network "$net" -p 127.0.0.1:18080:8080 \
  -e DATABASE_URL="postgres://postgres:$password@$db/postgres" \
  -e PORTAL_ORIGIN="$origin" -e HAGEZI_BASE_URL=http://dns-feeds:8080 dns-controller:test
ready
# Interact with the compiled SPA using the W3C WebDriver API.
chromedriver --port=9515 >/tmp/dns-browser.log 2>&1 &
driver=$!
wd=http://127.0.0.1:9515
session=$(curl -fsS --retry 5 --retry-connrefused --retry-delay 1 "$wd/session" --json \
  '{"capabilities":{"alwaysMatch":{"browserName":"chrome","goog:chromeOptions":{"args":["--headless","--window-size=390,844"]}}}}' | jq -er .value.sessionId)
wd="$wd/session/$session"
post() { curl -fsS "$wd/$1" --json "$2"; }
element() { post element "$(jq -nc --arg s "$1" '{using:"css selector",value:$s}')" | jq -er '.value|to_entries[0].value'; }
click() { post "element/$(element "$1")/click" '{}'; }
wait_text() {
  for i in {1..30}; do
    if curl -fsS "$wd/source" | jq -er '.value' | grep -F "$1" >/dev/null; then return 0; fi
    sleep 1
  done
  curl -fsS "$wd/source"
  return 1
}
post url "{\"url\":\"$origin\"}"
wait_text 'No preference saved yet.'
wait_text 'Light mode'
click 'header button'
wait_text 'Dark mode'
click '[aria-label="Ads & Trackers"]'
wait_text 'Preview mode.'
post "element/$(element 'label:last-of-type textarea')/value" '{"text":"news.example.org"}'
wait_text 'Unsaved domain changes'
click '.grid > section .actions button:first-child'
wait_text 'Preview mode.'
click '.grid > div section:last-child .actions button:first-child'
wait_text 'Resume now'
post refresh '{}'
wait_text 'Resume now'
wait_text 'Dark mode'
curl -fsS "$wd/element/$(element 'label:last-of-type textarea')/property/value" | jq -e '.value=="news.example.org"'
click '.grid > div section:last-child .actions button'
wait_text '15 minutes'
curl -fsS -X DELETE "$wd"
kill "$driver"
if [[ ${WITH_PWA:-0} == 1 ]]; then
  python3 tests/pwa.py "$origin" "$app"
fi
