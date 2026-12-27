#!/usr/bin/env bash
# Disposable Linux Docker lab only. No host ports, persistent volumes or external API targets.
set -euo pipefail
tls=""
net="dns-test-$$"
server="$net-server"
upstream="$net-upstream"
cleanup() {
  docker logs "$net-controller" 2>/dev/null || true
  docker rm -fv "$net-controller" "$net-db" "$net-tls" "$net-feeds" >/dev/null 2>&1 || true
  if [[ -n ${tls:-} ]]; then rm -f "$tls"/{ca.key,ca.srl,ca.pem,server.crt,server.csr,server.key,site.conf,ext}; rmdir "$tls"; fi
  docker rm -fv "$upstream" "$server" "$net-a" "$net-b" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null || true
}
docker network create "$net" >/dev/null
trap cleanup EXIT
password=$(openssl rand -hex 24)
ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
docker run -d --name "$upstream" --network "$net" -e DNS_SERVER_DOMAIN=source.test \
  -e DNS_SERVER_ADMIN_PASSWORD="$password" technitium/dns-server:latest
docker run -d -e DNS_SERVER_FORWARDERS="$(ip "$upstream")" --name "$server" --network "$net" -e DNS_SERVER_DOMAIN=lab.test \
  -e DNS_SERVER_ADMIN_PASSWORD="$password" technitium/dns-server:latest
for client in a b; do
  docker run -d --name "$net-$client" --network "$net" alpine:3.22 sleep 900
done
dns=$(ip "$server")
a=$(ip "$net-a")
b=$(ip "$net-b")
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net")
curl_opts=(-fsS --noproxy '*' --max-time 60)
login() {
  token=$(curl "${curl_opts[@]}" --retry 10 --retry-delay 2 --retry-connrefused \
  "$base/user/login" -d user=admin -d "pass=$password" | jq -er '.token')
}
api() {
  local path=$1
  shift
  curl "${curl_opts[@]}" -H "Authorization: Bearer $token" "$base/$path" "$@" |
    jq -ec 'if .status=="ok" then .response else error(.errorMessage // .status) end'
}
base="http://$(ip "$upstream"):5380/api"
login
# A local record makes positive answers independent of public DNS.
api zones/create -d 'zone=policy.example.net&type=Primary' >/dev/null
for host in optional enforced analytics custom; do
  api zones/records/add -d "zone=policy.example.net&domain=$host.policy.example.net&type=A&ipAddress=192.0.2.10&ttl=30" >/dev/null
done
base="http://$dns:5380/api"
login
# Unsigned synthetic records exist only on the lab's upstream.
api settings/set -d "dnssecValidation=false&forwarders=$(ip "$upstream")" >/dev/null
name='Advanced Blocking'
app=$(api apps/listStoreApps | jq -ec '.storeApps[] | select(.name=="Advanced Blocking")')
echo "Testing $name $(jq -r .version <<<"$app")"
url=$(jq -er '.url | select(startswith("https://download.technitium.com/"))' <<<"$app")
api apps/downloadAndInstall --data-urlencode "name=$name" --data-urlencode "url=$url"
get() { api apps/config/get --data-urlencode "name=$name" | jq -ec '.config|fromjson'; }
put() {
  api apps/config/set --data-urlencode "name=$name" --data-urlencode "config=$1" >/dev/null || return 1
  jq -e --argjson want "$1" '.==$want' <<<"$(get)" >/dev/null
}
baseline=$(get | jq -c --arg net "$subnet" '
  .enableBlocking=true | .localEndPointGroupMap={} | .networkGroupMap={($net):"default"} |
  .groups=[.groups[0] | .name="default" | .enableBlocking=true | .blockAsNxDomain=true |
  .blocked=["enforced.policy.example.net"] | .allowed=[] | .blockedRegex=[] | .allowedRegex=[] |
  with_entries(if (.key|endswith("Urls")) then .value=[] else . end)]')
put "$baseline"
probe() {
  local pid result
  pid=$(docker inspect -f '{{.State.Pid}}' "$net-$1")
  result=$(sudo nsenter -t "$pid" -n dig @"$dns" "$2.policy.example.net." A +time=2 +tries=1 +noall +comments +answer +authority)
  echo "$1 $2 expected $3: $result"
  grep -q "status: $3," <<<"$result"
  if [[ $3 == NOERROR ]]; then
    grep -q '192\.0\.2\.10$' <<<"$result"
  else
    grep -Fq "source=advanced-blocking-app; group=$4; domain=$2.policy.example.net)" <<<"$result"
  fi
}
check() {
  local group=default
  if [[ $1 == NXDOMAIN ]]; then group=device-a; fi
  probe a optional "$1" "$group"
  probe b optional NOERROR
  probe a enforced NXDOMAIN "$group"
  probe b enforced NXDOMAIN default
}
check NOERROR
with_override() {
  jq -c --arg ip "$a" '
  .networkGroupMap[$ip]="device-a" |
  .groups += [ .groups[0] | .name="device-a" | .blocked+=["optional.policy.example.net"] ]'
}
desired=$(with_override <<<"$baseline")
# Simulate an administrator committing a change after our read.
admin=$(jq -c '.blockingAnswerTtl=41' <<<"$baseline")
put "$admin"
apply_if_current() {
  local current
  current=$(get) || return 1
  jq -e --argjson expected "$1" '.==$expected' <<<"$current" >/dev/null || return 2
  put "$2"
}
status=0
apply_if_current "$baseline" "$desired" || status=$?
[[ $status == 2 ]]
jq -e --argjson want "$admin" '.==$want' <<<"$(get)" >/dev/null
desired=$(with_override <<<"$admin")
apply_if_current "$admin" "$desired"
check NXDOMAIN
# Require an explicit API error, not just a failed transport or JSON parser.
rejection=$(curl "${curl_opts[@]}" -H "Authorization: Bearer $token" "$base/apps/config/set" \
  --data-urlencode "name=$name" --data-urlencode 'config={invalid')
jq -e '.status=="error" and (.errorMessage | length>0)' <<<"$rejection" >/dev/null
put "$admin"
check NOERROR
put "$baseline"
echo "Verified $a override, $b subnet default, enforced filtering and restore"

# Optional Phase 2 test: drive the actual application through its HTTP API.
if [[ ${WITH_CONTROLLER:-0} == 1 ]]; then
  tls=$(mktemp -d)
  openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=LabCA -days 1 \
    -keyout "$tls/ca.key" -out "$tls/ca.pem" 2>/dev/null
  openssl req -new -newkey rsa:2048 -nodes -subj /CN=api.lab \
    -keyout "$tls/server.key" -out "$tls/server.csr" 2>/dev/null
  echo 'subjectAltName=DNS:api.lab' > "$tls/ext"
  openssl x509 -req -in "$tls/server.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" \
    -CAcreateserial -out "$tls/server.crt" -days 1 -extfile "$tls/ext"
  cat > "$tls/site.conf" <<EOF
server {
  listen 443 ssl;
  ssl_certificate /etc/nginx/server.crt;
  ssl_certificate_key /etc/nginx/server.key;
  location / { proxy_pass http://$dns:5380; }
}
EOF
  docker run -d --network "$net" --network-alias api.lab --name "$net-tls" \
    -v "$tls/server.crt:/etc/nginx/server.crt:ro" -v "$tls/server.key:/etc/nginx/server.key:ro" \
    -v "$tls/site.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine
  docker run -d --network "$net" --name "$net-db" -e POSTGRES_PASSWORD="$password" postgres:17
  for i in {1..40}; do
    if docker exec "$net-db" pg_isready -h 127.0.0.1 -U postgres; then break; fi
    sleep 1
  done
  gateway=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$net")
  docker run -d --network "$net" --name "$net-controller" \
    -e DATABASE_URL="postgres://postgres:$password@$net-db/postgres" \
    -e PILOT_IPV4="$a" -e TRUSTED_PROXY="$gateway" -e PORTAL_ORIGIN=https://portal.lab \
    -e TECHNITIUM_URL=https://api.lab -e TECHNITIUM_TOKEN="$token" \
    -e SSL_CERT_FILE=/lab.pem -v "$tls/ca.pem:/lab.pem:ro" \
    -e TRACKING_DOMAINS=analytics.policy.example.net -e AD_DOMAINS=optional.policy.example.net dns-controller:test
  portal="http://$(ip "$net-controller"):8080"
  curl "${curl_opts[@]}" --retry-all-errors --retry 15 --retry-delay 1 "$portal/health/ready"
  device() { curl "${curl_opts[@]}" -H "X-Real-IP: $1" -H 'Origin: https://portal.lab' "$portal/api/device" "${@:2}"; }
  save() { device "$1" -X PUT --json "{\"block_ads\":$2}" | jq -e '.status=="pending"'; }
  applied() {
    for i in {1..35}; do
      if device "$1" | jq -e '.status=="applied"' >/dev/null; then return; fi
      sleep 1
    done
    device "$1"
    return 1
  }
  save "$a" true & first=$!
  save "$b" true
  wait "$first"
  applied "$a"
  device "$a" | jq -e '.enforcement'
  device "$b" | jq -e '(.enforcement|not) and .preferences.block_ads and .status=="pending"'
  probe a optional NXDOMAIN "dns-controller-$a"
  probe a enforced NXDOMAIN "dns-controller-$a"
  probe b optional NOERROR
  probe b enforced NXDOMAIN default
  # Simulate drift and an independent administrator edit.
  put "$admin"
  for i in {1..30}; do
    if get | jq -e --arg ip "$a" '.networkGroupMap[$ip]!=null' >/dev/null; then break; fi
    sleep 1
  done
  probe a optional NXDOMAIN "dns-controller-$a"
  rules='{"block_ads":true,"block_tracking":true,"allow":["optional.policy.example.net","enforced.policy.example.net"],"block":["custom.policy.example.net"]}'
  change() {
    device "$a" -X PUT --json "$(jq -c --argjson duration "$1" '.bypass_minutes=$duration' <<<"$rules")" >/dev/null
    applied "$a"
  }
  change 0
  probe a optional NOERROR
  probe a enforced NXDOMAIN "dns-controller-$a"
  probe a analytics NXDOMAIN "dns-controller-$a"
  probe a custom NXDOMAIN "dns-controller-$a"
  probe b custom NOERROR
  change 15
  device "$a" | jq -e '.bypass_seconds > 0 and .bypass_seconds <= 900'
  probe a enforced NXDOMAIN default
  probe a custom NOERROR
  probe a analytics NOERROR
  # Advance the deadline only in this disposable lab.
  docker exec "$net-db" psql -U postgres -v ON_ERROR_STOP=1 -c "UPDATE devices SET bypass_until=now()-interval '1 second' WHERE ipv4='$a'"
  applied "$a"
  probe a custom NXDOMAIN "dns-controller-$a"
  change 60
  probe a custom NOERROR
  change 0
  probe a analytics NXDOMAIN "dns-controller-$a"
  save "$a" false
  applied "$a"
  check NOERROR
  jq -e --argjson expected "$admin" '.==$expected' <<<"$(get)" >/dev/null
  device "$b" | jq -e '.status=="pending"'
  echo "Verified Rust controller apply, isolation, drift repair and opt-out"
  docker rm -f "$net-controller"
  put "$(jq -c '.groups[].blocked=[]' <<<"$baseline")"
  docker run -d --name "$net-feeds" --network "$net" nginx:alpine
  feeds="http://$(ip "$net-feeds")"
  docker exec "$net-feeds" sh -ec '
    cd /usr/share/nginx/html
    echo optional.policy.example.net >pro.txt
    echo analytics.policy.example.net >tif.txt
    echo custom.policy.example.net >nsfw.txt
    echo enforced.policy.example.net >gambling.txt
    test -s gambling.txt'
  docker run -d --network "$net" --name "$net-controller" \
    -e DATABASE_URL="postgres://postgres:$password@$net-db/postgres" \
    -e TRUSTED_PROXY="$gateway" -e PORTAL_ORIGIN=https://portal.lab \
    -e TECHNITIUM_URL=https://api.lab -e TECHNITIUM_TOKEN="$token" \
    -e SSL_CERT_FILE=/lab.pem -v "$tls/ca.pem:/lab.pem:ro" \
    -e HAGEZI_BASE_URL="$feeds" dns-controller:test
  portal="http://$(ip "$net-controller"):8080"
  curl "${curl_opts[@]}" --retry-all-errors --retry 15 --retry-delay 1 "$portal/health/ready"
  rules='{"block_ads":true,"block_malware":true,"block_adult":true,"block_gambling":true,"allow":["optional.policy.example.net"]}'
  change 0
  applied "$b"
  feed_probe() {
    local address=$a
    if [[ $1 == b ]]; then address=$b; fi
    for i in {1..30}; do
      if probe "$1" "$2" NXDOMAIN "dns-controller-$address; blockListUrl=$feeds/$3.txt"; then return; fi
      sleep 1
    done
    return 1
  }
  feed_probe b optional pro
  feed_probe a analytics tif
  feed_probe a custom nsfw
  feed_probe a enforced gambling
  probe a optional NOERROR
  probe b custom NOERROR
  change 15
  probe a analytics NOERROR
  feed_probe b optional pro
  echo "Verified four local feeds, device exception and pause"
fi
