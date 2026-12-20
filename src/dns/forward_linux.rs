//! Linux DNS forwarding module.
//!
//! This module handles changing Linux system DNS settings to point to our DNS server
//! using systemd-resolved's D-Bus interface. It:
//! - Reads current DNS settings from systemd-resolved
//! - Backups original DNS configuration (in memory and to a backup file for crash recovery)
//! - Sets new DNS servers pointing to the TUN interface
//! - Monitors for DNS changes via D-Bus signals
//! - Restores original settings on cleanup
//!
//! Uses the systemd-resolved D-Bus API:
//! https://www.freedesktop.org/software/systemd/man/org.freedesktop.resolve1.html

use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zbus::{MatchRule, MessageStream, Connection, OwnedObjectPath};

use crate::dns::intercept::{detect_default_interface_name, SystemDnsInfo};
use crate::dns::resolver::DnsResolver;
use futures::stream::StreamExt;

/// Standard DNS port.
const DNS_PORT: u16 = 53;

/// Maximum network link index probed when enumerating links via systemd-resolved.
/// Typical systems have fewer than 20 links.
const MAX_LINK_INDEX: i32 = 50;

/// Interval between link reconciliation passes in the DNS change monitor.
/// Catches network switches that do not emit a resolved D-Bus signal we care
/// about (e.g. links whose DNS was reset without a PropertiesChanged event).
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

/// Backoff before reconnecting to D-Bus after the monitor connection drops.
const RECONNECT_BACKOFF: Duration = Duration::from_secs(5);

const RESOLVE_BUS_NAME: &str = "org.freedesktop.resolve1";
const RESOLVE_MANAGER_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVE_MANAGER_IFACE: &str = "org.freedesktop.resolve1.Manager";
const RESOLVE_LINK_IFACE: &str = "org.freedesktop.resolve1.Link";

/// A single DNS configuration entry for a network link.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct LinkDnsSettings {
    /// The link name (interface name).
    link_name: String,
    /// DNS server addresses with their address family.
    /// Format: (address_family, ip_bytes)
    /// address_family: 2 for IPv4, 10 for IPv6
    dns_servers: Vec<(i32, Vec<u8>)>,
}

impl LinkDnsSettings {
    /// Creates new DNS settings for a link.
    fn new(link_name: String, dns_servers: Vec<(i32, Vec<u8>)>) -> Self {
        Self {
            link_name,
            dns_servers,
        }
    }
}

/// Record of a network link whose DNS was overridden to point at the TUN.
///
/// Tracked by link name (not ifindex): ifindexes change across network
/// switches while interface names are stable, so name-keyed tracking lets
/// the monitor reconcile against the current set of links.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct AppliedLink {
    /// Resolved ifindex of the link when the TUN DNS was applied. May go
    /// stale across network switches; reconciled by link name.
    if_index: i32,
    /// DHCP-assigned DNS servers on the link when the TUN DNS was applied
    /// (raw `(family, ip_bytes)` pairs). Used to detect upstream changes
    /// when the machine moves between networks.
    dhcp_servers: Vec<(i32, Vec<u8>)>,
    /// Pre-TUN DNS configuration of the link, for restore. `None` means the
    /// link had no manual DNS and must be reverted with `RevertLink`.
    backup: Option<LinkDnsSettings>,
}

/// A link during reconciliation: (name, ifindex, DHCP servers).
type ReconciledLink = (String, i32, Vec<(i32, Vec<u8>)>);
/// A newly discovered link together with its backed-up DNS configuration.
type NewLink = (ReconciledLink, Option<LinkDnsSettings>);

/// State for the DNS forwarder.
struct ForwarderState {
    /// Links whose DNS was overridden to the TUN, keyed by link name.
    applied: HashMap<String, AppliedLink>,
    /// Primary upstream DHCP server the resolver was last pointed at, used
    /// to detect when a network switch brings new DHCP DNS servers.
    upstream: Option<Ipv4Addr>,
}

impl ForwarderState {
    fn new() -> Self {
        Self {
            applied: HashMap::new(),
            upstream: None,
        }
    }
}

/// Path for persisting the DNS backup to survive crashes.
/// The file name includes the UID so concurrent instances don't collide.
fn backup_path() -> std::path::PathBuf {
    let uid = unsafe { libc::getuid() };
    std::env::temp_dir().join(format!("kpipe-dns-backup-{uid}.json"))
}

/// File-based DNS backup for crash recovery.
#[derive(serde::Serialize, serde::Deserialize)]
struct DnsBackupFile {
    created_at: String,
    applied: HashMap<String, AppliedLink>,
}

/// Saves the DNS backup to a file (atomically) so it survives crashes.
fn save_backup_to_file(applied: &HashMap<String, AppliedLink>) -> Result<()> {
    let path = backup_path();
    let backup_file = DnsBackupFile {
        created_at: chrono::Utc::now().to_rfc3339(),
        applied: applied.clone(),
    };
    let json = serde_json::to_string_pretty(&backup_file)?;
    let tmp_path = path.with_extension("json.tmp");
    std::fs::write(&tmp_path, json)
        .with_context(|| format!("Failed to write DNS backup to {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, &path)
        .with_context(|| format!("Failed to move DNS backup to {}", path.display()))?;
    debug!("Saved DNS backup to {}", path.display());
    Ok(())
}

/// Deletes the backup file, tolerating a missing file.
fn delete_backup_file() {
    let path = backup_path();
    match std::fs::remove_file(&path) {
        Ok(()) => debug!("Deleted DNS backup file {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!("Failed to delete DNS backup file {}: {}", path.display(), e),
    }
}

/// Loads the DNS backup from file, if it exists.
fn load_backup_from_file() -> Result<Option<HashMap<String, AppliedLink>>> {
    let path = backup_path();
    if !path.is_file() {
        return Ok(None);
    }
    let contents = std::fs::read_to_string(&path)?;
    let backup_file: DnsBackupFile = serde_json::from_str(&contents).map_err(|e| {
        warn!(
            "Corrupted DNS backup file at {}: {}. Deleting it.",
            path.display(),
            e
        );
        let _ = std::fs::remove_file(&path);
        anyhow!("corrupted DNS backup file: {}", e)
    })?;
    info!(
        "Loaded DNS backup from {} (created at {})",
        path.display(),
        backup_file.created_at
    );
    Ok(Some(backup_file.applied))
}

/// Creates a proxy for the systemd-resolved Manager interface.
async fn resolve1_manager_proxy(
    connection: &Connection,
) -> anyhow::Result<zbus::Proxy<'_>> {
    zbus::Proxy::new(
        connection,
        RESOLVE_BUS_NAME,
        RESOLVE_MANAGER_PATH,
        RESOLVE_MANAGER_IFACE,
    )
    .await
    .context("Failed to create resolve1 proxy")
}

/// Enumerates the network links known to systemd-resolved and their DNS servers,
/// keyed by link index. Links without DNS servers are included with an empty list.
async fn get_link_dns(connection: &Connection) -> Result<HashMap<i32, LinkDnsSettings>> {
    let proxy = resolve1_manager_proxy(connection).await?;

    let mut links = HashMap::new();

    // Enumerate links by probing indices 1..=MAX_LINK_INDEX, skipping missing indices
    for link_index in 1..=MAX_LINK_INDEX {
        let link_path: OwnedObjectPath =
            match proxy.call_method("GetLink", &(link_index,)).await {
                Ok(response) => match response.body().deserialize() {
                    Ok(path) => path,
                    Err(_) => continue, // Skip missing link index
                },
                Err(_) => continue, // Skip missing link index
            };

        let link_proxy = zbus::Proxy::new(
            connection,
            RESOLVE_BUS_NAME,
            link_path.as_str(),
            RESOLVE_LINK_IFACE,
        )
        .await?;

        let link_name: String = match link_proxy.get_property("Name").await {
            Ok(name) => name,
            Err(_) => format!("link{link_index}"),
        };
        let dns_servers: Vec<(i32, Vec<u8>)> = link_proxy
            .get_property::<Vec<(i32, Vec<u8>)>>("DNS")
            .await
            .unwrap_or_default();

        links.insert(
            link_index,
            LinkDnsSettings::new(link_name, dns_servers),
        );
    }

    Ok(links)
}

/// Enumerates the network links known to systemd-resolved, mapping link name
/// to current ifindex. Link names are stable across network switches while
/// ifindexes are not, so this is the basis for reconciliation.
async fn enumerate_links(connection: &Connection) -> Result<HashMap<String, i32>> {
    let proxy = resolve1_manager_proxy(connection).await?;

    let mut links = HashMap::new();
    for link_index in 1..=MAX_LINK_INDEX {
        let link_path: OwnedObjectPath =
            match proxy.call_method("GetLink", &(link_index,)).await {
                Ok(response) => match response.body().deserialize() {
                    Ok(path) => path,
                    Err(_) => continue, // Skip missing link index
                },
                Err(_) => continue, // Skip missing link index
            };

        let link_proxy = zbus::Proxy::new(
            connection,
            RESOLVE_BUS_NAME,
            link_path.as_str(),
            RESOLVE_LINK_IFACE,
        )
        .await?;

        let name: String = match link_proxy.get_property("Name").await {
            Ok(name) => name,
            Err(_) => format!("link{link_index}"),
        };

        links.insert(name, link_index);
    }

    Ok(links)
}

/// Reads a link's effective DNS servers via its resolved Link object.
/// Returns `None` if the link cannot be read (e.g. it vanished mid-cycle).
async fn link_dns_property(
    connection: &Connection,
    ifindex: i32,
) -> Option<Vec<(i32, Vec<u8>)>> {
    let proxy = resolve1_manager_proxy(connection).await.ok()?;
    let link_path: OwnedObjectPath = proxy
        .call_method("GetLink", &(ifindex,))
        .await
        .ok()?
        .body()
        .deserialize()
        .ok()?;
    let link_proxy = zbus::Proxy::new(
        connection,
        RESOLVE_BUS_NAME,
        link_path.as_str(),
        RESOLVE_LINK_IFACE,
    )
    .await
    .ok()?;
    link_proxy
        .get_property::<Vec<(i32, Vec<u8>)>>("DNS")
        .await
        .ok()
}

/// Picks the primary upstream IPv4 DNS server from a set of DHCP-assigned
/// servers: the first entry that is not loopback, link-local, or our TUN
/// address (which would cause a resolver loop).
fn primary_upstream(dns_servers: &[(i32, Vec<u8>)], tun_ip: Ipv4Addr) -> Option<Ipv4Addr> {
    for (family, ip_bytes) in dns_servers {
        if *family == 2 && ip_bytes.len() == 4 {
            let ip = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
            if !ip.is_loopback() && !ip.is_link_local() && ip != tun_ip {
                return Some(ip);
            }
        }
    }
    None
}

/// Reads search domains from `/etc/resolv.conf` (the resolved stub) for
/// resolver reconfiguration. A network switch rarely changes them.
fn detect_search_domains_resolv_conf() -> Vec<String> {
    let content = match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(content) => content,
        Err(_) => return Vec::new(),
    };

    let mut domains = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        for prefix in ["search ", "domain "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                for domain in rest.split_whitespace() {
                    if !domains.iter().any(|d| d == domain) {
                        domains.push(domain.to_string());
                    }
                }
            }
        }
    }
    domains
}

/// Manages Linux DNS settings for forward mode using systemd-resolved.
///
/// This struct handles:
/// - Backing up current DNS settings
/// - Setting DNS to point to our server
/// - Monitoring for external DNS changes
/// - Restoring original settings on cleanup
pub struct DnsForwarder {
    /// The DNS server address to set.
    dns_server_addr: Ipv4Addr,
    /// The TUN interface name.
    tun_interface: String,
    /// Shared state protected by mutex.
    state: Arc<Mutex<ForwarderState>>,
    /// Flag to stop monitoring.
    should_stop: Arc<std::sync::atomic::AtomicBool>,
    /// DNS resolver to re-point at new DHCP servers when the network changes.
    dns_resolver: Arc<DnsResolver>,
}

impl DnsForwarder {
    /// Creates a new DNS forwarder.
    ///
    /// # Arguments
    /// * `dns_server_addr` - The IP address of our DNS server (TUN interface IP)
    /// * `tun_interface` - The name of the TUN interface
    /// * `dns_resolver` - Resolver to reconfigure when upstream DHCP DNS changes
    pub fn new(
        dns_server_addr: Ipv4Addr,
        tun_interface: String,
        dns_resolver: Arc<DnsResolver>,
    ) -> Self {
        Self {
            dns_server_addr,
            tun_interface,
            state: Arc::new(Mutex::new(ForwarderState::new())),
            should_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            dns_resolver,
        }
    }

    /// Enables DNS forwarding by changing system DNS settings via systemd-resolved.
    ///
    /// This will:
    /// 1. Connect to systemd-resolved via D-Bus
    /// 2. Backup current DNS settings (memory + file for crash recovery)
    /// 3. Set all network links to use our DNS server
    /// 4. Start monitoring for DNS changes
    pub async fn enable(
        self,
        shutdown_notify: Arc<Notify>,
    ) -> Result<JoinHandle<Result<()>>> {
        info!(
            "Enabling DNS forward mode: setting system DNS to {}:{}",
            self.dns_server_addr, DNS_PORT
        );

        // Connect to system bus
        let connection = Connection::system()
            .await
            .context("Failed to connect to D-Bus system bus. Is systemd-resolved running?")?;

        // Backup current DNS settings
        self.backup_dns_settings(&connection).await?;

        // Apply our DNS settings
        self.apply_dns_settings(&connection).await?;

        info!("DNS forward mode enabled");

        // Spawn monitoring and cleanup task
        let state = self.state.clone();
        let state_for_restore = self.state.clone();
        let should_stop = self.should_stop.clone();
        let monitor_stop_flag = should_stop.clone();
        let tun_interface = self.tun_interface.clone();
        let dns_addr = self.dns_server_addr;
        let dns_resolver = self.dns_resolver.clone();

        let handle = tokio::spawn(async move {
            // Start monitoring for DNS changes
            let monitor_task = tokio::spawn(async move {
                if let Err(e) = monitor_dns_changes(
                    monitor_stop_flag,
                    dns_addr,
                    tun_interface,
                    state,
                    dns_resolver,
                )
                .await
                {
                    warn!("DNS monitoring error: {}", e);
                }
            });

            // Wait for shutdown signal
            shutdown_notify.notified().await;

            // Signal the monitor task to exit before restoring settings
            should_stop.store(true, Ordering::SeqCst);

            // Restore DNS settings
            info!("Disabling DNS forward mode");
            match Connection::system().await {
                Ok(conn) => {
                    if let Err(e) = restore_dns_settings(&conn, &state_for_restore).await {
                        warn!("Failed to restore DNS settings: {}", e);
                    } else {
                        info!("DNS forward mode disabled, original settings restored");
                    }
                }
                Err(e) => {
                    warn!("Failed to connect to D-Bus for DNS restore: {}", e);
                }
            }

            // Wait for monitor to finish
            let _ = monitor_task.await;

            Ok(())
        });

        Ok(handle)
    }

    /// Backs up current DNS settings from all network links.
    /// Also persists the backup to a file for crash recovery.
    async fn backup_dns_settings(&self, connection: &Connection) -> Result<()> {
        let links = get_link_dns(connection).await?;

        let mut state = self
            .state
            .lock()
            .map_err(|e| anyhow::anyhow!("Mutex poisoned: {:?}", e))?;
        state.applied.clear();

        for (link_index, link) in &links {
            let backup = if link.dns_servers.is_empty() {
                debug!("Link {} ({}) has no DNS servers", link_index, link.link_name);
                None
            } else {
                debug!(
                    "Backed up DNS from link {} ({}): {} servers",
                    link_index,
                    link.link_name,
                    link.dns_servers.len()
                );
                Some(link.clone())
            };
            state.applied.insert(
                link.link_name.clone(),
                AppliedLink {
                    if_index: *link_index,
                    dhcp_servers: link.dns_servers.clone(),
                    backup,
                },
            );
        }

        // Remember the primary upstream DHCP server so the monitor can detect
        // when a network switch brings a new one.
        state.upstream = links
            .values()
            .find_map(|link| primary_upstream(&link.dns_servers, self.dns_server_addr));

        info!(
            "Backed up DNS settings from {} network links (upstream: {:?})",
            state.applied.len(),
            state.upstream
        );

        save_backup_to_file(&state.applied)?;
        Ok(())
    }

    /// Applies our DNS settings to all network links.
    async fn apply_dns_settings(&self, connection: &Connection) -> Result<()> {
        // Snapshot the tracked links up front so the lock is not held across D-Bus calls
        let links = {
            let state = self
                .state
                .lock()
                .map_err(|e| anyhow::anyhow!("Mutex poisoned: {:?}", e))?;
            state
                .applied
                .iter()
                .map(|(name, entry)| (name.clone(), entry.if_index))
                .collect::<Vec<_>>()
        };

        let proxy = resolve1_manager_proxy(connection).await?;

        // Prepare DNS server entry: (address_family, ip_bytes)
        // Address family 2 = AF_INET (IPv4)
        let dns_entry = (2i32, self.dns_server_addr.octets().to_vec());

        let mut applied_count = 0;
        for (link_name, link_index) in &links {
            match proxy
                .call_method("SetLinkDNS", &(*link_index, vec![dns_entry.clone()]))
                .await
            {
                Ok(_) => {
                    debug!(
                        "Set DNS for link {} ({}) to {}:{}",
                        link_name, link_index, self.dns_server_addr, DNS_PORT
                    );
                    applied_count += 1;
                }
                Err(e) => {
                    warn!("Failed to set DNS for link {} ({}): {}", link_name, link_index, e);
                }
            }
        }

        info!(
            "Applied DNS settings ({}:{}) to {} network links",
            self.dns_server_addr,
            DNS_PORT,
            applied_count
        );
        Ok(())
    }
}

/// Restores original DNS settings for all applied links.
/// Deletes the backup file once the applied links have been restored.
///
/// Ifindexes are resolved fresh by link name so restoration still works
/// after a network switch changed the ifindexes since the DNS was applied.
async fn restore_dns_settings(
    connection: &Connection,
    state: &Arc<Mutex<ForwarderState>>,
) -> Result<()> {
    // Clone the applied map before restoring so the lock is not held across D-Bus calls
    let applied = {
        let state = state
            .lock()
            .map_err(|e| anyhow::anyhow!("Mutex poisoned: {:?}", e))?;
        state.applied.clone()
    };

    // Resolve current ifindexes by link name; stored ifindexes may be stale.
    let current_links = enumerate_links(connection).await.unwrap_or_default();

    let proxy = resolve1_manager_proxy(connection).await?;

    for (link_name, entry) in &applied {
        let Some(&link_index) = current_links.get(link_name) else {
            warn!("Link {} no longer exists; skipping DNS restore", link_name);
            continue;
        };

        match &entry.backup {
            Some(settings) => {
                // Restore original DNS servers
                match proxy
                    .call_method("SetLinkDNS", &(link_index, settings.dns_servers.clone()))
                    .await
                {
                    Ok(_) => {
                        debug!("Restored DNS for link {}", link_name);
                    }
                    Err(e) => {
                        warn!(
                            "Failed to restore DNS for link {}: {}",
                            link_name, e
                        );
                    }
                }
            }
            None => {
                // Original had no DNS settings, revert to defaults
                match proxy.call_method("RevertLink", &(link_index,)).await {
                    Ok(_) => {
                        debug!("Reverted DNS for link {}", link_name);
                    }
                    Err(e) => {
                        warn!("Failed to revert DNS for link {}: {}", link_name, e);
                    }
                }
            }
        }
    }

    // Clear the applied map after restoration
    {
        let mut state = state
            .lock()
            .map_err(|e| anyhow::anyhow!("Mutex poisoned: {:?}", e))?;
        state.applied.clear();
    }

    delete_backup_file();

    info!("Restored original DNS settings");
    Ok(())
}

/// Polls the stop flag every 100 ms; completes when a stop is requested.
async fn stop_requested(should_stop: &Arc<std::sync::atomic::AtomicBool>) {
    while !should_stop.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Monitors for DNS configuration changes via D-Bus signals and link
/// reconciliation.
///
/// The monitor connection is torn down and re-established (with
/// [`RECONNECT_BACKOFF`] between attempts) whenever the D-Bus connection
/// errors out, e.g. after the bus restarts during a network switch.
async fn monitor_dns_changes(
    should_stop: Arc<std::sync::atomic::AtomicBool>,
    expected_dns: Ipv4Addr,
    tun_interface: String,
    state: Arc<Mutex<ForwarderState>>,
    dns_resolver: Arc<DnsResolver>,
) -> Result<()> {
    info!("DNS change monitor started");

    // Create a match rule for PropertiesChanged signals on resolve1 links.
    // This will match any property change on any Link interface.
    let match_rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(RESOLVE_BUS_NAME)
        .interface("org.freedesktop.DBus.Properties")
        .member("PropertiesChanged")
        .path_namespace("/org/freedesktop/resolve1/link")
        .build()?;

    loop {
        if should_stop.load(Ordering::SeqCst) {
            break;
        }

        let result = monitor_once(
            &match_rule,
            &should_stop,
            expected_dns,
            tun_interface.clone(),
            state.clone(),
            dns_resolver.clone(),
        )
        .await;

        if should_stop.load(Ordering::SeqCst) {
            break;
        }

        if let Err(e) = result {
            warn!(
                "DNS monitor connection lost: {}; reconnecting in {:?}",
                e, RECONNECT_BACKOFF
            );
        }

        // Back off before reconnecting, but break early if shutdown was requested.
        tokio::select! {
            _ = tokio::time::sleep(RECONNECT_BACKOFF) => {}
            _ = stop_requested(&should_stop) => break,
        }
    }

    info!("DNS change monitor stopped");
    Ok(())
}

/// One monitor connection lifetime: subscribes to resolved signals, reconciles
/// links on signals and on a [`RECONCILE_INTERVAL`] tick, and returns an error
/// when the connection drops so the caller can reconnect.
async fn monitor_once(
    match_rule: &MatchRule<'_>,
    should_stop: &Arc<std::sync::atomic::AtomicBool>,
    expected_dns: Ipv4Addr,
    tun_interface: String,
    state: Arc<Mutex<ForwarderState>>,
    dns_resolver: Arc<DnsResolver>,
) -> Result<()> {
    let connection = Connection::system()
        .await
        .context("Failed to connect to D-Bus")?;

    // Create a message stream for the match rule
    let mut stream = MessageStream::for_match_rule(
        match_rule.clone(),
        &connection,
        Some(100.try_into().unwrap()),
    )
    .await?;

    debug!(
        "Subscribed to DNS property change signals (expected DNS: {} on {})",
        expected_dns, tun_interface
    );

    // Reconcile immediately after (re)connecting so changes that happened
    // while we were disconnected are picked up.
    reconcile_links(&connection, &state, expected_dns, &dns_resolver).await;

    let mut reconcile = tokio::time::interval(RECONCILE_INTERVAL);
    reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            msg = stream.next() => {
                match msg {
                    Some(Ok(_msg)) => {
                        // Reconcile by full link enumeration rather than
                        // parsing the signal body: simpler, and catches every
                        // change we care about (DNS resets, DHCP changes,
                        // new links).
                        reconcile_links(&connection, &state, expected_dns, &dns_resolver).await;
                    }
                    Some(Err(e)) => return Err(anyhow!("D-Bus signal stream error: {}", e)),
                    None => return Ok(()),
                }
            }

            _ = reconcile.tick() => {
                if should_stop.load(Ordering::SeqCst) {
                    break;
                }
                reconcile_links(&connection, &state, expected_dns, &dns_resolver).await;
            }

            // Check shutdown flag
            _ = stop_requested(should_stop) => {
                break;
            }
        }
    }

    Ok(())
}

/// Reconciles the TUN-applied DNS state against the current set of resolved
/// links:
/// - Links that were reset (DNS no longer points at the TUN) get the TUN DNS
///   re-applied, with their current DHCP servers re-derived.
/// - Newly appeared links get their DNS backed up and the TUN DNS applied.
/// - If the primary upstream DHCP server changed (network switch), the DNS
///   resolver is re-pointed at the new server.
async fn reconcile_links(
    connection: &Connection,
    state: &Arc<Mutex<ForwarderState>>,
    tun_ip: Ipv4Addr,
    dns_resolver: &Arc<DnsResolver>,
) {
    let current_links = match enumerate_links(connection).await {
        Ok(links) => links,
        Err(e) => {
            debug!("Link reconciliation skipped: {}", e);
            return;
        }
    };

    let proxy = match resolve1_manager_proxy(connection).await {
        Ok(proxy) => proxy,
        Err(e) => {
            debug!("Link reconciliation skipped: {}", e);
            return;
        }
    };

    let dns_entry = (2i32, tun_ip.octets().to_vec());

    // Snapshot applied links so the lock is not held across D-Bus calls.
    let applied_snapshot: Vec<ReconciledLink> = {
        let state = match state.lock() {
            Ok(state) => state,
            Err(e) => {
                warn!("DNS monitor state lock poisoned: {:?}", e);
                return;
            }
        };
        state
            .applied
            .iter()
            .map(|(name, entry)| (name.clone(), entry.if_index, entry.dhcp_servers.clone()))
            .collect()
    };

    // Links whose DNS was reset: clear manual DNS so resolved falls back to
    // the link's DHCP servers, read them, then immediately re-apply the TUN
    // DNS. There is a brief window where the link uses DHCP DNS directly.
    let mut updated_links: Vec<ReconciledLink> = Vec::new();
    for (link_name, old_dhcp) in applied_snapshot
        .iter()
        .map(|(name, _, dhcp)| (name.clone(), dhcp.clone()))
    {
        let Some(&link_index) = current_links.get(&link_name) else {
            continue; // Link vanished; keep it in the applied map for restore.
        };

        let dns = link_dns_property(connection, link_index).await.unwrap_or_default();
        let is_tun_dns = dns.len() == 1 && dns[0].0 == 2 && dns[0].1 == tun_ip.octets().to_vec();
        if is_tun_dns {
            continue;
        }

        if let Err(e) = proxy
            .call_method("SetLinkDNS", &(link_index, Vec::<(i32, Vec<u8>)>::new()))
            .await
        {
            warn!("Failed to clear manual DNS for link {}: {}", link_name, e);
            continue;
        }
        let dhcp_servers = link_dns_property(connection, link_index).await.unwrap_or_default();
        if let Err(e) = proxy
            .call_method("SetLinkDNS", &(link_index, vec![dns_entry.clone()]))
            .await
        {
            warn!("Failed to re-apply TUN DNS for link {}: {}", link_name, e);
            continue;
        }

        info!(
            "Re-applied TUN DNS to link {} after reset ({} DHCP servers)",
            link_name,
            dhcp_servers.len()
        );
        let refreshed_dhcp = if dhcp_servers.is_empty() {
            old_dhcp
        } else {
            dhcp_servers
        };
        updated_links.push((link_name, link_index, refreshed_dhcp));
    }

    // Newly appeared links: back up their current DNS and apply the TUN DNS.
    let mut new_links: Vec<NewLink> = Vec::new();
    for (link_name, &link_index) in &current_links {
        if applied_snapshot.iter().any(|(name, _, _)| name == link_name) {
            continue;
        }

        let dns = link_dns_property(connection, link_index).await.unwrap_or_default();
        let backup = if dns.is_empty() {
            None
        } else {
            Some(LinkDnsSettings::new(link_name.clone(), dns.clone()))
        };

        if let Err(e) = proxy
            .call_method("SetLinkDNS", &(link_index, vec![dns_entry.clone()]))
            .await
        {
            warn!("Failed to apply TUN DNS to new link {}: {}", link_name, e);
            continue;
        }

        info!(
            "Applied TUN DNS to new link {} ({} DHCP servers)",
            link_name,
            dns.len()
        );
        new_links.push(((link_name.clone(), link_index, dns), backup));
    }

    // Update shared state and figure out whether the upstream changed.
    let reconfigure_to = {
        let mut state = match state.lock() {
            Ok(state) => state,
            Err(e) => {
                warn!("DNS monitor state lock poisoned: {:?}", e);
                return;
            }
        };
        for (link_name, link_index, dhcp_servers) in &updated_links {
            if let Some(entry) = state.applied.get_mut(link_name) {
                entry.if_index = *link_index;
                entry.dhcp_servers = dhcp_servers.clone();
            }
        }
        for ((link_name, link_index, dhcp_servers), backup) in &new_links {
            state.applied.insert(
                link_name.clone(),
                AppliedLink {
                    if_index: *link_index,
                    dhcp_servers: dhcp_servers.clone(),
                    backup: backup.clone(),
                },
            );
        }

        let computed_upstream = state
            .applied
            .values()
            .find_map(|entry| primary_upstream(&entry.dhcp_servers, tun_ip));
        let target = computed_upstream.filter(|ip| Some(*ip) != state.upstream);
        if let Some(ip) = computed_upstream {
            state.upstream = Some(ip);
        }
        target
    };

    if !updated_links.is_empty() || !new_links.is_empty() {
        let applied = {
            let state = match state.lock() {
                Ok(state) => state,
                Err(_) => return,
            };
            state.applied.clone()
        };
        if let Err(e) = save_backup_to_file(&applied) {
            warn!("Failed to persist updated DNS backup: {}", e);
        }
    }

    // Re-point the resolver at the new DHCP server after a network switch.
    if let Some(new_upstream) = reconfigure_to {
        let bind_interface = match detect_default_interface_name() {
            Ok(iface) => iface,
            Err(e) => {
                warn!(
                    "Cannot re-point resolver at {}: {}",
                    new_upstream, e
                );
                return;
            }
        };
        let dns_info = SystemDnsInfo {
            ip: new_upstream,
            bind_interface,
            // Search domains rarely change across a network switch; read the
            // current ones from the resolv.conf stub.
            search_domains: detect_search_domains_resolv_conf(),
        };
        info!(
            "Network changed: re-pointing resolver at new upstream DNS {}",
            new_upstream
        );
        dns_resolver.reconfigure(&dns_info);
    }
}

/// Detects upstream DNS servers from systemd-resolved before we change them.
///
/// Unlike parsing `/etc/resolv.conf`, this works on systemd-resolved systems where
/// `resolv.conf` only references the local stub address (127.0.0.53).
pub async fn detect_upstream_dns() -> Result<Ipv4Addr> {
    let connection = Connection::system()
        .await
        .context("Failed to connect to D-Bus system bus")?;

    let links = get_link_dns(&connection).await?;

    // Find first non-loopback IPv4 DNS server
    for settings in links.values() {
        for (family, ip_bytes) in &settings.dns_servers {
            if *family == 2 && ip_bytes.len() == 4 {
                // IPv4
                let ip = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
                if !ip.is_loopback() {
                    debug!("Detected upstream DNS from systemd-resolved: {}", ip);
                    return Ok(ip);
                }
            }
        }
    }

    Err(anyhow!(
        "No upstream DNS servers found in systemd-resolved. \
         This might mean systemd-resolved is not managing DNS on this system."
    ))
}

/// RESTORES DNS settings from a backup file left by a previous crashed session.
///
/// If no backup file exists, logs an info message and returns Ok.
/// This can be called standalone (via `--restore-dns`) or automatically on startup.
pub async fn restore_dns_from_backup() -> Result<()> {
    let backup = match load_backup_from_file() {
        Ok(Some(backup)) => backup,
        Ok(None) => {
            info!("No DNS backup file found, nothing to restore");
            return Ok(());
        }
        Err(_) => {
            // load_backup_from_file already logged and deleted the corrupted file
            info!("DNS backup file was corrupted, nothing to restore");
            return Ok(());
        }
    };

    info!(
        "Restoring DNS settings from backup ({} network links)...",
        backup.len()
    );
    let connection = Connection::system()
        .await
        .context(
            "Failed to connect to D-Bus system bus. Is systemd-resolved running?",
        )?;
    let proxy = resolve1_manager_proxy(&connection).await?;

    // Resolve current ifindexes by link name so restoration still works if a
    // network switch changed the ifindexes since the backup was written.
    let current_links = enumerate_links(&connection).await.unwrap_or_default();

    for (link_name, entry) in &backup {
        let Some(&link_index) = current_links.get(link_name) else {
            warn!("Link {} no longer exists; skipping restore", link_name);
            continue;
        };
        match &entry.backup {
            Some(settings) => {
                match proxy
                    .call_method("SetLinkDNS", &(link_index, settings.dns_servers.clone()))
                    .await
                {
                    Ok(_) => {
                        debug!("Restored DNS for link {}", link_name);
                    }
                    Err(e) => {
                        warn!(
                            "Failed to restore DNS for link {}: {}",
                            link_name, e
                        );
                    }
                }
            }
            None => {
                match proxy.call_method("RevertLink", &(link_index,)).await {
                    Ok(_) => {
                        debug!("Reverted DNS for link {}", link_name);
                    }
                    Err(e) => {
                        warn!("Failed to revert DNS for link {}: {}", link_name, e);
                    }
                }
            }
        }
    }

    delete_backup_file();
    info!("DNS settings restored from backup");
    Ok(())
}

/// Sets up DNS in Forward mode (changes system DNS settings to point to our server).
pub async fn setup_dns_forward(
    tun_ip: Ipv4Addr,
    tun_name: String,
    shutdown_notify: Arc<Notify>,
    dns_resolver: Arc<DnsResolver>,
) -> Result<JoinHandle<Result<()>>> {
    // Create and enable the DNS forwarder
    let forwarder = DnsForwarder::new(tun_ip, tun_name, dns_resolver);

    let handle = forwarder.enable(shutdown_notify).await?;
    info!(
        "DNS forward mode enabled: system DNS -> {}:{}",
        tun_ip, DNS_PORT
    );
    Ok(handle)
}
