# dns-controller

A planned self-service DNS filtering portal for Technitium Advanced Blocking.
The initial Rust workspace contains shared filtering rules and tests.
Run them with `cargo test --locked --workspace`.

## Integration checks before deployment

Use a disposable DNS instance and two test clients. Capture the initial
configuration and check that a single IPv4 override preserves other rules,
including subnet defaults. Verify DNS answers from both clients before
and after applying and reverting the override. Check concurrent edits,
failed updates and recovery before enabling automatic reconciliation.

The planned Leptos PWA and Axum controller will use source IPv4 initially.
DHCP lease lookup is deferred. Reassigned addresses can inherit settings.
Keep deployment configuration and credentials outside this repository.
