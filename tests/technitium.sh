#!/usr/bin/env bash
# Disposable Linux Docker lab only. No host ports, persistent volumes or external API targets.
set -euo pipefail
net="dns-test-$$"
server="$net-server"
cleanup() {
  docker rm -fv "$server" "$net-a" "$net-b" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null || true
}
docker network create "$net" >/dev/null
trap cleanup EXIT
password=$(openssl rand -hex 24)
docker run -d --name "$server" --network "$net" -e DNS_SERVER_DOMAIN=lab.test \
  -e DNS_SERVER_ADMIN_PASSWORD="$password" technitium/dns-server:latest
for client in a b; do
  docker run -d --name "$net-$client" --network "$net" alpine:3.22 sleep 600
done
ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
dns=$(ip "$server")
a=$(ip "$net-a")
b=$(ip "$net-b")
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net")
base="http://$dns:5380/api"
curl_opts=(-fsS --noproxy '*' --max-time 60)
token=$(curl "${curl_opts[@]}" --retry 10 --retry-delay 2 --retry-connrefused \
  "$base/user/login" -d user=admin -d "pass=$password" | jq -er '.token')
api() {
  local path=$1
  shift
  curl "${curl_opts[@]}" -H "Authorization: Bearer $token" "$base/$path" "$@" |
    jq -ec 'if .status=="ok" then .response else error(.errorMessage // .status) end'
}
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
# A local record makes positive answers independent of public DNS.
api zones/create -d 'zone=policy.test&type=Primary' >/dev/null
for host in optional enforced; do
  api zones/records/add -d "zone=policy.test&domain=$host.policy.test&type=A&ipAddress=192.0.2.10&ttl=30" >/dev/null
done
baseline=$(get | jq -c --arg net "$subnet" '
  .enableBlocking=true | .localEndPointGroupMap={} | .networkGroupMap={($net):"default"} |
  .groups=[.groups[0] | .name="default" | .enableBlocking=true | .blockAsNxDomain=true |
  .blocked=["enforced.policy.test"] | .allowed=[] | .blockedRegex=[] | .allowedRegex=[] |
  with_entries(if (.key|endswith("Urls")) then .value=[] else . end)]')
put "$baseline"
probe() {
  local pid result
  pid=$(docker inspect -f '{{.State.Pid}}' "$net-$1")
  result=$(sudo nsenter -t "$pid" -n dig @"$dns" "$2.policy.test." A +time=2 +tries=1 +noall +comments +answer)
  echo "$1 $2 expected $3: $result"
  grep -q "status: $3," <<<"$result"
  if [[ $3 == NOERROR ]]; then grep -q '192\.0\.2\.10$' <<<"$result"; fi
}
check() {
  probe a optional "$1"
  probe b optional NOERROR
  probe a enforced NXDOMAIN
  probe b enforced NXDOMAIN
}
check NOERROR
desired=$(get | jq -c --arg ip "$a" '
  .networkGroupMap[$ip]="device-a" |
  .groups += [ .groups[0] | .name="device-a" | .blocked+=["optional.policy.test"] ]')
put "$desired"
check NXDOMAIN
if put '{invalid'; then echo 'Unexpected invalid configuration acceptance'; exit 1; fi
put "$baseline"
check NOERROR
echo "Verified $a override, $b subnet default, enforced filtering and restore"
