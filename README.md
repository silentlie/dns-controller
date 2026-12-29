# DNS Controller

The Leptos portal and Rust API run in one Linux amd64 image. The
controller can manage optional blocked domains in Technitium Advanced
Blocking by client IPv4. DNS writes are disabled by default. Database saves remain active.

## Install on a phone or desktop

Serve the release image at the root of a dedicated HTTPS origin. Each
device must trust the certificate and its issuer. Set PORTAL_ORIGIN to
that same origin. Route /sw.js, /pwa/ and the generated assets to the
application. Avoid caching /sw.js, /, or /api/ at the proxy. Loopback
HTTP works for local testing. A plain HTTP LAN address does not provide
the secure context required for the service worker.

1. Open the portal while connected to your home network.
2. In Safari on iPhone or iPad, use Share and Add to Home Screen.
   Choose Open as Web App when offered. In Chrome on Android, use
   Install app or Add to Home screen. On desktop Chrome or Edge, use
   the install option in the address bar or browser menu when available.
3. Launch the icon and confirm the device address before editing rules.

After a successful first visit the service worker caches only bundled
static assets and an offline page. A failed navigation displays a
reconnect screen. Tap Try again once the network is available. API calls
and writes go directly to the server. Nothing is queued for later replay.
The theme stays in local browser storage. Updates download on visits
or when the window returns to the foreground. Close all portal windows
after saving edits, then reopen to activate a waiting release.

## Self-service portal

The portal saves category changes immediately. Edit allow and block
entries one per line, then save or discard the draft before using other
controls. Each list accepts up to 100 ASCII domain names. Use punycode
for international names. The light/dark preference stays in this browser.

Optional filtering combines Advertising, Tracking and the device block
list. Set TRACKING_DOMAINS to a comma-separated list to enable Tracking.
The allow list removes optional entries for that name and its descendants.
An exception for a child cannot carve a hole in a broader blocked parent.
No personal exceptions enter Technitium's administrator allow list.

Pause for 15 or 60 minutes, or resume early. PostgreSQL stores the
deadline. The controller restores optional rules on the first successful
pass after expiry, even if the browser was closed. If the controller or
Technitium is offline, the previous DNS configuration can persist beyond
the timer. Mandatory protections remain in the inherited network policy.

## Enable reconciliation

Start with a disposable instance. Back up the app configuration first.
Use a dedicated HTTPS token with Apps View and Modify privileges and
set TECHNITIUM_URL, TECHNITIUM_TOKEN and AD_DOMAINS together.
AD_DOMAINS takes a comma-separated list of domain names supplied by the
administrator, for example `ads.example.org,sponsor.example.org`.
There is no bundled ad feed. Omitting AD_DOMAINS leaves saves pending
and makes no changes to Technitium, including previously installed rules.

Use an enabled Advanced Blocking group for each covering IPv4 subnet
and an empty localEndPointGroupMap. Reserve group names beginning
with `dns-controller-` exclusively for this controller. The DNS server
and portal must see the same client IPv4. The worker copies the most
specific subnet group and adds optional domains to its blocked list.
Administrator allow rules still apply. An explicit admin host mapping,
a disabled base group or endpoint overrides cause a failed status.
Disabling both categories and clearing custom blocks removes the managed
override. Verify removal before decommissioning.

The worker checks every ten seconds after each pass. A PostgreSQL
transaction advisory lock serializes controller instances on one DB.
Rows carry a revision so stale work cannot acknowledge a newer save.
The visible portal polls every five seconds when no draft is open. Applied means configuration
readback succeeded. DNS caches may retain earlier answers.
A failed write that landed exactly as requested is rolled back after
a second check. Unknown readbacks and unreadable states are left alone
for the next pass. External writers can still race the API. Avoid
editing managed groups and keep a backup for manual recovery.

## Local preview

Install Docker and start a disposable PostgreSQL instance. Run from the
repository root in Bash, using a free local port 8080.

```sh
docker build -t dns-controller:test .
docker network create dns-preview
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker run -d --network dns-preview --name preview-db -e POSTGRES_PASSWORD postgres:17
until docker exec preview-db pg_isready -h 127.0.0.1 -U postgres; do sleep 1; done
docker run --rm --network dns-preview --name preview-portal -p 127.0.0.1:8080:8080 \
  -e DATABASE_URL="postgres://postgres:$POSTGRES_PASSWORD@preview-db/postgres" \
  -e PORTAL_ORIGIN=http://127.0.0.1:8080 dns-controller:test
```

Open http://127.0.0.1:8080. Stop the portal with Ctrl+C. To discard
only the preview data, run `docker rm -fv preview-db` followed by
`docker network rm dns-preview`. The application runs migrations on
startup. Use a dedicated database and keep secrets out of source control.

## Request boundary

- Set `PORTAL_ORIGIN` to the exact browser origin, without a trailing
  slash. PUT requires that Origin and a JSON body.
- Without `TRUSTED_PROXY` the socket peer is the device. Docker NAT can
  collapse clients to one IP. For a LAN deployment set this to the single
  IPv4 of Nginx as seen by the application, restrict ingress to that proxy,
  and overwrite the header with `proxy_set_header X-Real-IP $remote_addr;`.
  Other peers, multiple addresses and non-private/non-loopback clients are rejected.
- Source IP is not authentication. Users sharing or inheriting an address
  share settings. Keep this preview on an isolated trusted network.
- `GET /api/device` returns the current address, preferences and status.
  `PUT /api/device` replaces optional rules, for example
  `{"block_ads":true,"block_tracking":false,"allow":[],"block":["news.example.org"],"bypass_minutes":15}`.
  Omitted lists default to empty and tracking defaults to false.
  Omit bypass_minutes or use null to keep the deadline, 0 to resume,
  or 15 or 60 to start a pause. GET returns bypass_seconds separately.
  The portal sends X-Expected-Address with the displayed IPv4. A mismatch or duplicate returns 409 before storage. Clients should send it on every save. Requests over 128 KiB are rejected (64 KiB at the homelab proxy). The first write creates the row. Concurrent saves use last write wins.
- `GET /health/ready` returns 204 for a reachable database and any
  configured DNS client, otherwise 503. Set both `TECHNITIUM_URL`
  (HTTPS server origin) and `TECHNITIUM_TOKEN` (Apps View only) to check
  Advanced Blocking. The container must trust the issuing CA. Omitting
  both skips DNS checks. No credentials or configuration go to the browser.

## Development

Use stable Rust, the wasm32-unknown-unknown target and Trunk 0.21.14.
Build assets on Linux with
`(cd crates/frontend && trunk build --release --locked && sh build-worker.sh dist)`.
The last step fingerprints the final static bundle and creates the
root-scoped service worker. The Docker build includes this step.
From the root set `STATIC_DIR=crates/frontend/dist`, `DATABASE_URL` and
`PORTAL_ORIGIN`, then run `cargo run --locked -p dns-controller-backend`.
Run `cargo test --locked --workspace` for Rust tests. On a Linux Docker host
with Chrome, ChromeDriver, jq, curl and openssl, run `bash tests/container.sh` after
building the test image. It uses a temporary database and port 18080.

## Advanced Blocking integration lab

Run the Technitium lab workflow manually or run `bash tests/technitium.sh`
on an isolated Linux Docker host with Bash, jq, curl, openssl, dig,
nsenter and sudo. The test needs Internet access to pull images and
install Advanced Blocking from the Technitium app store. It follows
upstream releases, so compatibility can change between runs.

The script starts a disposable upstream authority, a forwarding resolver
and two clients on a fresh Docker bridge. It publishes no ports. Only
the test resolver disables DNSSEC validation for the unsigned fixture.
Do not point this script at an existing instance.

The lab checks a subnet default, a single IPv4 override and a mandatory
rule copied into both groups. It compares configuration readback after
writes, simulates an intervening admin edit, submits malformed JSON and
restores known-good settings. DNS probes check both answer status and
the expected positive A record.

A pre-write comparison detects stale snapshots but cannot make the API
atomic. Serialize controller writes, re-read before applying changes,
and check readback. A separate administrator can still race a write.
This lab does not establish uninterrupted availability during reloads.

With the test image built, run `WITH_CONTROLLER=1 bash tests/technitium.sh`
to exercise the real controller against disposable PostgreSQL and a TLS
proxy to Technitium. This mode also tests concurrent device saves, DNS
answers, drift repair, exception handling, pause expiry and restoring the administrator's configuration.

## Release and operations

Use the [homelab runbook](https://github.com/silentlie/nix-homelab-stack/blob/main/docker-compose/infra/DNS-CONTROLLER.md)
for the opt-in Compose overlay, Vault provisioning, paired backups,
two-client acceptance checks and rollback. The intended deployment is
one trusted IPv4 LAN. DHCP integration, MAC identity and Authentik remain
deferred. Use stable addresses. Keep the portal off guest networks.
Avoid shared DNS forwarders, VPN egress and address translation between
the clients and either service.

After reviewing passing CI on main, push a new vMAJOR.MINOR.PATCH tag
on that commit. Never move an issued tag. Container integration reruns
Rust checks, builds for Linux amd64 and tests the image with disposable
services. The publish job loads the tested artifact, checks revision and
main ancestry, pushes the version without v and sha-<commit> tags to
ghcr.io/silentlie/dns-controller, and pulls by digest. Verify both tags
before rollout. Record the digest from the job summary. Tags can be
reassigned by registry writers, so pin the digest. A failed publish may
leave only one tag. Inspect the registry before retrying. Package access
and the release process are independent of deployment.

The image runs as 65532 with no writable filesystem required. Its
health check uses GET /health/live (204). Probe /health/ready internally
for dependencies. Do not expose health routes through the public virtual
host. A successful probe does not establish policy convergence. Inspect
the status counts in PostgreSQL after changes and verify DNS answers.

```sql
SELECT apply_status, count(*), min(updated_at) AS oldest_save
FROM devices GROUP BY apply_status;
SELECT count(*) AS overdue FROM devices
WHERE bypass_until < now() - interval '2 minutes';
```

Investigate persistent pending rows in enforcement mode, failed rows,
overdue pauses or repeated dependency errors. Check connectivity, token
scope, CA trust, subgroup ownership, conflicting mappings and policy
size. Technitium responses are limited to 16 MiB. The serialized previous
and proposed configurations must each fit 6 MiB for a write and rollback.
Inherited lists are copied per device. Keep feeds small and check
available memory before increasing device counts. Pool acquisition is
limited to five seconds and individual SQL statements to ten seconds.
On ambiguous save failures refresh before retrying a pause.

For unexpected DNS behavior, stop all writers before touching the app
configuration. Keep evidence of current state, compare it with the paired
backup and preserve unrelated administrator edits. Restore the database
into an empty database and verify with a view-only token before allowing
writes. Check for stale managed entries absent from the restored rows.
The worker acts only on existing rows. Deleting rows cannot clean up
orphaned overrides. Never test restoration against the production resolver.

## Pilot on a single IPv4 address

Set PILOT_IPV4 to one private IPv4 before enabling AD_DOMAINS. The
worker selects only this address, even when other devices have pending
preferences. Other devices stay in preview. Invalid or blank values stop
startup. Omitting PILOT_IPV4 retains the original all-device behavior.
Run only one scope against a database. Stop older workers before cutover.
The token still requires Apps View and Modify. Treat it as privileged.

Confirm the device address at both the portal and resolver. Anyone who
inherits the address inherits its settings. Before moving or ending the
pilot, clear both categories and custom blocks on the original device,
wait for applied status and verify the host mapping and group disappeared.
Disabling the worker or changing the pilot address alone leaves old DNS
overrides in place. Review pending rows before widening scope.

## HaGeZi categories (v1.2)

Set HAGEZI_BASE_URL to a trusted HTTP(S) origin reachable by the resolver
(no trailing slash). Technitium reads /pro.txt, /tif.txt, /nsfw.txt and
/gambling.txt as domain lists. Keep this mirror private. Use the LAN
overlay in silentlie/nix-homelab-stack for validated updates and monitoring.
The four switches use block_ads (Ads & Trackers), block_malware,
block_adult and block_gambling. Pro includes some threat coverage.
Either legacy opt-in selects Pro. Review existing preferences before
activating. Without the origin the legacy static mode remains available.

List loading is asynchronous. Applied means the resolver accepted the
configuration. Verify actual DNS answers and monitor feed health as well.
Use an empty LAN base for personal exceptions. The worker refuses feed
exceptions that could override inherited restrictions. Back up Postgres
and the resolver configuration together before migration 0004. Restore
both before reverting to an older binary.

## Optional VPN routing

The same portal can manage a dedicated OPNsense external alias. With all four
settings absent, the VPN switch is hidden and VPN writes are denied. Partial
configuration fails startup. No new database or service is needed.

1. Configure [selective routing](https://docs.opnsense.org/manual/how-tos/wireguard-selective-routing.html)
   using a dedicated **External** alias for individual IPv4 hosts. Begin with
   an empty test alias. Configure gateway, NAT, local exceptions, DNS, IPv6
   and gateway failure behavior separately. Keep mandatory restrictions in force.
2. Pass OPNSENSE_URL (exact HTTPS origin), OPNSENSE_KEY, OPNSENSE_SECRET and
   VPN_ALIAS (e.g. VPN_CLIENTS) to the backend at runtime. Use a trusted
   certificate and dedicated API account with alias utility access. Keep keys
   server-side. The controller calls GET list and POST add/delete under
   /api/firewall/alias_util. Test against your firmware before routing traffic.
3. Set VPN_PILOT_IPV4 to a reserved private client IP to limit VPN access
   while keeping LAN-wide DNS enforcement. PILOT_IPV4 still limits both
   services and must match if both are set. Confirm the portal displays the
   correct source address. Enable, verify membership in OPNsense, then disable
   and verify removal. Test new connections and actual egress from the client
   before widening access. Shared or reassigned addresses share preferences.
4. Disable VPN preferences and verify removal before changing aliases,
   narrowing pilot scope or removing credentials. Existing entries outside
   the managed scope are left untouched.

GET /api/device includes vpn.enabled (desired state) and vpn.status for
eligible clients. A null status means no saved preference. PUT /api/device/vpn
takes only `{"enabled":true}` or `{"enabled":false}` with application/json,
the configured Origin and a required X-Expected-Address matching the client.
DNS updates and DNS pause never change VPN preferences. A pending change
without confirmation for one minute is reported as failed. The worker
continues to retry the saved preference.

With a paired pilot, the worker reads back the IPv6 alias entry before
adding IPv4. On disable it confirms IPv4 removal before removing IPv6.
If either step fails, check both addresses in the firewall alias. A partial
update can leave IPv6 blocked until the next successful pass.

The worker compares saved preferences with the alias every ten seconds after
each pass. It retries drift, including after firewall restarts. Applied means
alias membership matched at last readback. Existing connections can keep
their previous route. This feature does not guarantee tunnel availability,
block WAN fallback during recovery, or verify public IP. Readiness checks
remain independent of OPNsense. Check VPN status separately.

### Inspect candidate exits offline

Run these operator commands outside the portal. Keep private profiles outside
the checkout. Each command prints IPv4 endpoint metadata only. Neither command
installs a tunnel, verifies the operator, or makes an exit selectable.

```sh
cargo run --locked -p dns-controller-backend --example vpn_catalog -- file /private/export.ovpn
curl -fsS --max-time 20 https://www.vpngate.net/api/iphone/ | cargo run --locked -p dns-controller-backend --example vpn_catalog -- vpngate VN
```

The file reader accepts single IPv4 remotes from OVPNSpider or another
OpenVPN exporter. The directory reader accepts VPN Gate CSV on stdin.
Review the original profile separately before provisioning. Do not execute
untrusted directives. Each independently selectable exit needs its own
verified tunnel, gateway, alias, policy and NAT. The current portal has only
one alias. An empty country result must never silently select another country.

VPN_PILOT_IPV6 optionally pairs one stable global IPv6 address with VPN_PILOT_IPV4. Configure a matching IPv6 internet block on that alias. New or rotated IPv6 addresses are not covered. Verify both addresses before use and turn off before changing them.
