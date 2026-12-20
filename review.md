# kpipe code review

Review of the `kpipe` userspace-TUN K8s tunnel (v0.3.0, Rust 2021), ~6300 lines.
Scope: functional bugs + style/readability. Generated 2026-08-19.

## Critical

### 1. `src/dns/forward_linux.rs` (571 lines) is dead code — never compiled

- Not declared in `src/dns/mod.rs` (only `forward_macos` (cfg macos), `intercept`, `query`, `resolver`).
- `zbus` / `zvariant` (its actual dependencies) are absent from `Cargo.toml`.
- File is untracked in git.
- Result: on Linux, `--dns-mode forward` hits the panic at `src/main.rs:275-278`
  (`"DNS forward mode is not supported on the current platform."`). The entire D-Bus
  implementation is never built or compiler-checked.

To wire it up:
1. Add `zbus` (system-bus feature) + `zvariant` to `Cargo.toml`.
2. Add `#[cfg(target_os = "linux")] pub mod forward_linux;` to `src/dns/mod.rs`.
3. Replace the `#[cfg(not(target_os = "macos"))]` panic in `main.rs` with a call to
   `forward_linux::setup_dns_forward` (forward_linux.rs:538).

### 2. `forward_linux.rs` shutdown hangs forever (latent — triggers once #1 is wired)

In `DnsForwarder::enable()` (L112-171), the spawned cleanup task:

```
L149: shutdown_notify.notified().await;
L152: // Stop monitoring  (should_stop is already shared with monitor task)
L157: restore_dns_settings(&conn, &state).await
L165: let _ = monitor_task.await;
```

`monitor_dns_changes` (L357-471) only exits when `should_stop.load(...) == true`
(L448, L460). `should_stop` is created `false` (L101) and **never stored `true`
anywhere in the file** — the comment at L151-152 confuses *sharing* the flag with
*signaling* it. `enable()` consumes `self`, and no other owner of the `Arc<AtomicBool>`
remains, so nothing ever can.

Effect: on Ctrl+C the cleanup `JoinHandle` never completes; the monitor task and its
D-Bus connection + signal subscription leak.

Fix: move a clone of `should_stop` into the outer spawned task and
`should_stop.store(true, Ordering::SeqCst)` at L152 before restoring/awaiting.

### 3. No crash recovery for DNS in Linux forward mode

The backup lives only in the in-memory `ForwarderState` (`ForwarderState::backup`,
L55-58) and is cleared after a clean restore (L346-350). A `kill -9` or reboot leaves
system DNS pointing at the (now dead) TUN IP with no recovery path. macOS has
`/tmp/kpipe-dns-backup.json` plus `--restore-dns`; the `--restore-dns` handling in
`main.rs:126-132` is `#[cfg(target_os = "macos")]`, so Linux has nothing equivalent.

## Real issues in live code

### 4. Spurious `warn!` on macOS when the DNS route already exists — `dns/intercept.rs:147`

```rust
if !stderr.contains("File exists") {   // Linux `iproute2` wording
    warn!("Route command warning: {}", stderr);
}
```

macOS `route -n add` reports `RTENTRY exists` on an existing route, so the check never
matches: a leftover route from a previous kpipe run produces a false warning on every
startup. The Linux variant (L168) is correct for its platform.

### 5. `detect_system_dns` on Linux fails on systemd-resolved systems — `dns/intercept.rs:240-264`

On systemd-resolved systems `/etc/resolv.conf` points only at the `127.0.0.53` stub;
`detect_dns_from_resolv_conf` skips loopback addresses (L255), so `tun_route` mode dies
at startup with the confusing `No DNS server found in /etc/resolv.conf`.
The D-Bus-based `detect_upstream_dns` in `forward_linux.rs:474` handles stub resolvers
correctly — but is dead code (see #1).

Minor inconsistency: the Linux path doesn't skip `is_link_local()` the way the macOS
path does (L228).

### 6. Dead leftover in `main.rs`

`let dns_interceptor: Option<DnsInterceptor> = None;` (main.rs:238) and its cleanup
block (L388-392) are always-None vestiges. The real `tun_route` setup is
`setup_dns_tun_route` (main.rs:399-412), which constructs its own interceptor.
Remove the variable and the dead `if let Some(...)` cleanup.

## Style / maintainability

- **`stack/mod.rs:1-5` stale docs** — claims `stack-lwip` (default); Cargo.toml:15
  default is `stack-smoltcp`.
- **`resolver.rs:58-81` `InterfaceBoundHandle`** — every `spawn_bg` takes a shared
  `Mutex<JoinSet>` via a per-call wrapper `tokio::spawn`, and the `JoinSet` is never
  drained → unbounded growth of completed `JoinHandle`s plus lock contention under high
  query rates. Stock hickory runtimes just `tokio::spawn` and forget; consider the same
  (or periodic draining if the handles are meant to be cancelled).
- **Log-level inconsistency for not-found lookups** (all hot-path negative results):
  service `info!` (resolver.rs:328), pod-by-IP `debug!` (resolver.rs:345),
  StatefulSet pod `info!` (resolver.rs:359).
- **Multi-question DNS packets**: `forward_query` resolves/answers only
  `questions.first()` (resolver.rs:371-379); an A+AAAA batch gets only the first
  question answered.
- **`DnsInterceptor::original_route` naming** (intercept.rs:84-87) — stores the route
  we *added*, not an original route; there is no original route (we only add/delete).
- **`forward_linux.rs` notes** (relevant once wired):
  - GetLink `1..=50` enumeration duplicated between `backup_dns_settings` (L192-203)
    and `detect_upstream_dns` (L489-500).
  - `apply_dns_settings` holds the `state` mutex across the entire D-Bus call loop
    (L250); `lock().unwrap()` (L250, L300, L348) vs `map_err` poison handling (L179)
    is inconsistent.
  - `LinkDnsSettings::link_index` is `#[allow(dead_code)]` (L33-34) — restoration uses
    the HashMap key; the field can be dropped.
  - `dns_port` is vestigial: only used in log messages; `SetLinkDNS` carries no port
    (systemd-resolved assumes 53) and the sole caller always passes `DNS_PORT` = 53
    (L563).
  - `use zbus::MatchRule;` inside the function body (L388) instead of top-level imports.
  - The monitor is log-only: it logs externally-detected DNS changes but never
    re-applies its own settings. Acceptable as-is, but it's the only "enforcement"
    mechanism, and it's the task that hangs (see #2).
- **`forward_macos.rs` (carried findings)**:
  - `DnsSettings::load` drops entry *ports* ("Port parsing is complex, skip for now")
    — restored settings can lose port info.
  - Backup written non-atomically to a shared fixed path `/tmp/kpipe-dns-backup.json`
    (tmp-file + `rename` would be safer; the fixed name also collides across users).
  - `delete_backup_file` does `exists()` → `remove_file` (TOCTOU).
  - `Drop impl` re-locks the dynamic store and rebuilds the `SCDynamicStore`.
  - `current_settings` restore path joins the monitor task twice (second `take()` is a
    no-op) — harmless but redundant.
- **`k8s.rs` (carried findings)**:
  - Endpoint cache has no TTL → stale-endpoint window after pod/svc changes.
  - `get_pod_by_ip` / `get_pod_by_hostname` list all pods in the namespace per DNS
    query (O(n) API calls).
  - `rr_index` DashMap is unbounded.
  - `svc.metadata.name.unwrap_or_default()` permits empty service names.
- **`dns/query.rs` (carried)**: transaction-id extraction duplicated between
  `build_formerr_response` and `build_servfail_response` (extract a helper).

## Tooling status

| Check | Result |
|---|---|
| `cargo check` | clean |
| `cargo clippy --all-targets` (default features, smoltcp) | clean |
| `cargo clippy --all-targets --no-default-features --features stack-lwip` | clean (0 warnings) |
| both stack features enabled | fails with the intended `compile_error!` (by design — so `--all-features` is an unsupported config; use the two single-feature invocations for CI linting) |
| `cargo fmt --check` | 1 diff: reflow the `warn!` at `src/dns/forward_macos.rs:187` to multi-line |

## Suggested order of action

1. Fix #2 (add `should_stop.store(true, ...)` in `forward_linux.rs::enable`).
2. Decide the Linux forward wiring for #1 (zbus deps, module decl, replace the panic in
   `main.rs`).
3. Small live-code fixes: #4 (macOS route-exists string), #5 (stub-resolver detection
   or at least a clearer error), #6 (remove dead `Option<DnsInterceptor>`).
4. Apply the one-line `cargo fmt` fix.
5. Optionally address the style/maintainability list above.
