# DNS Controller

An installable DNS portal is planned for Technitium Advanced Blocking.
This foundation serves a Leptos single-page preview and a Rust API in one
Linux amd64 image. **Saves are pending preferences only.** No DNS writes,
offline support, DHCP lookups or user accounts are enabled.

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
  `PUT /api/device` accepts only `{"block_ads":true}` or its false counterpart.
  The first write creates the row. Concurrent saves use last write wins.
- `GET /health/ready` returns 204 for a reachable database and any
  configured DNS client, otherwise 503. Set both `TECHNITIUM_URL`
  (HTTPS server origin) and `TECHNITIUM_TOKEN` (Apps View only) to check
  Advanced Blocking. The container must trust the issuing CA. Omitting
  both skips DNS checks. No credentials or configuration go to the browser.

## Development

Use stable Rust, the wasm32-unknown-unknown target and Trunk 0.21.14.
Build assets with `(cd crates/frontend && trunk build --release --locked)`.
From the root set `STATIC_DIR=crates/frontend/dist`, `DATABASE_URL` and
`PORTAL_ORIGIN`, then run `cargo run --locked -p dns-controller-backend`.
Run `cargo test --locked --workspace` for Rust tests. On a Linux Docker host
with Chrome, jq, curl and openssl, run `bash tests/container.sh` after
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
