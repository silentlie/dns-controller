# dns-controller

A planned self-service DNS filtering portal for Technitium Advanced Blocking.
The initial Rust workspace contains shared filtering rules and tests.
Run them with `cargo test --locked --workspace`.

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

## Scope

The planned Leptos PWA and Axum controller will use source IPv4 initially.
DHCP lease lookup is deferred. Reassigned addresses can inherit settings.
Keep deployment configuration and credentials outside this repository.
