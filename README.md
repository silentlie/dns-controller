# DNS Controller

The Leptos portal and Rust API run in one Linux amd64 image. The
controller can manage optional blocked domains in Technitium Advanced
Blocking by client IPv4. Writes are disabled by default.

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
The portal polls every five seconds. Applied means configuration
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
  The first write creates the row. Concurrent saves use last write wins.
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
