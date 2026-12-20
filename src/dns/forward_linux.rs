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
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zbus::{MatchRule, MessageStream, Connection, OwnedObjectPath, OwnedVariant};

use futures::stream::StreamExt;

/// Standard DNS port.
const DNS_PORT: u16 = 53;

/// Maximum network link index probed when enumerating links via systemd-resolved.
/// Typical systems have fewer than 20 links.
const MAX_LINK_INDEX: i32 = 50;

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

/// State for the DNS forwarder.
struct ForwarderState {
    /// Original DNS settings that were backed up, keyed by link index.
    backup: HashMap<i32, Option<LinkDnsSettings>>,
}

impl ForwarderState {
    fn new() -> Self {
        Self {
            backup: HashMap::new(),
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
    backup: HashMap<i32, Option<LinkDnsSettings>>,
}

/// Saves the DNS backup to a file (atomically) so it survives crashes.
fn save_backup_to_file(backup: &HashMap<i32, Option<LinkDnsSettings>>) -> Result<()> {
    let path = backup_path();
    let backup_file = DnsBackupFile {
        created_at: chrono::Utc::now().to_rfc3339(),
        backup: backup.clone(),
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
fn load_backup_from_file() -> Result<Option<HashMap<i32, Option<LinkDnsSettings>>>> {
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
    Ok(Some(backup_file.backup))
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
}

impl DnsForwarder {
    /// Creates a new DNS forwarder.
    ///
    /// # Arguments
    /// * `dns_server_addr` - The IP address of our DNS server (TUN interface IP)
    /// * `tun_interface` - The name of the TUN interface
    pub fn new(dns_server_addr: Ipv4Addr, tun_interface: String) -> Self {
        Self {
            dns_server_addr,
            tun_interface,
            state: Arc::new(Mutex::new(ForwarderState::new())),
            should_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
        let should_stop = self.should_stop.clone();
        let monitor_stop_flag = should_stop.clone();
        let tun_interface = self.tun_interface.clone();
        let dns_addr = self.dns_server_addr;

        let handle = tokio::spawn(async move {
            // Start monitoring for DNS changes
            let monitor_task = tokio::spawn(async move {
                if let Err(e) =
                    monitor_dns_changes(monitor_stop_flag, dns_addr, tun_interface).await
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
                    if let Err(e) = restore_dns_settings(&conn, &state).await {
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
        state.backup.clear();

        for (link_index, link) in links {
            if link.dns_servers.is_empty() {
                debug!("Link {} ({}) has no DNS servers", link_index, link.link_name);
                state.backup.insert(link_index, None);
            } else {
                debug!(
                    "Backed up DNS from link {} ({}): {} servers",
                    link_index,
                    link.link_name,
                    link.dns_servers.len()
                );
                state.backup.insert(link_index, Some(link));
            }
        }

        info!(
            "Backed up DNS settings from {} network links",
            state.backup.len()
        );

        save_backup_to_file(&state.backup)?;
        Ok(())
    }

    /// Applies our DNS settings to all network links.
    async fn apply_dns_settings(&self, connection: &Connection) -> Result<()> {
        // Snapshot the tracked links up front so the lock is not held across D-Bus calls
        let link_indexes = {
            let state = self
                .state
                .lock()
                .map_err(|e| anyhow::anyhow!("Mutex poisoned: {:?}", e))?;
            state.backup.keys().copied().collect::<Vec<_>>()
        };

        let proxy = resolve1_manager_proxy(connection).await?;

        // Prepare DNS server entry: (address_family, ip_bytes)
        // Address family 2 = AF_INET (IPv4)
        let dns_entry = (2i32, self.dns_server_addr.octets().to_vec());

        let mut applied_count = 0;
        for link_index in link_indexes {
            match proxy
                .call_method("SetLinkDNS", &(link_index, vec![dns_entry.clone()]))
                .await
            {
                Ok(_) => {
                    debug!(
                        "Set DNS for link {} to {}:{}",
                        link_index, self.dns_server_addr, DNS_PORT
                    );
                    applied_count += 1;
                }
                Err(e) => {
                    warn!("Failed to set DNS for link {}: {}", link_index, e);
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

/// Restores original DNS settings for all backed up links.
/// Deletes the backup file once the in-memory backup has been restored.
async fn restore_dns_settings(
    connection: &Connection,
    state: &Arc<Mutex<ForwarderState>>,
) -> Result<()> {
    // Clone the backup map before restoring so the lock is not held across D-Bus calls
    let backup = {
        let state = state
            .lock()
            .map_err(|e| anyhow::anyhow!("Mutex poisoned: {:?}", e))?;
        state.backup.clone()
    };

    let proxy = resolve1_manager_proxy(connection).await?;

    for (link_index, settings_opt) in &backup {
        match settings_opt {
            Some(settings) => {
                // Restore original DNS servers
                match proxy
                    .call_method("SetLinkDNS", &(*link_index, settings.dns_servers.clone()))
                    .await
                {
                    Ok(_) => {
                        debug!("Restored DNS for link {} ({})", link_index, settings.link_name);
                    }
                    Err(e) => {
                        warn!(
                            "Failed to restore DNS for link {} ({}): {}",
                            link_index, settings.link_name, e
                        );
                    }
                }
            }
            None => {
                // Original had no DNS settings, revert to defaults
                match proxy.call_method("RevertLink", &(*link_index,)).await {
                    Ok(_) => {
                        debug!("Reverted DNS for link {}", link_index);
                    }
                    Err(e) => {
                        warn!("Failed to revert DNS for link {}: {}", link_index, e);
                    }
                }
            }
        }
    }

    // Clear the backup after restoration
    {
        let mut state = state
            .lock()
            .map_err(|e| anyhow::anyhow!("Mutex poisoned: {:?}", e))?;
        state.backup.clear();
    }

    delete_backup_file();

    info!("Restored original DNS settings");
    Ok(())
}

/// Monitors for DNS configuration changes via D-Bus signals.
async fn monitor_dns_changes(
    should_stop: Arc<std::sync::atomic::AtomicBool>,
    expected_dns: Ipv4Addr,
    tun_interface: String,
) -> Result<()> {
    info!("DNS change monitor started");

    let connection = Connection::system()
        .await
        .context("Failed to connect to D-Bus")?;

    // Subscribe to PropertiesChanged signals on all resolve1 links
    let proxy = resolve1_manager_proxy(&connection).await?;

    // Get initial links
    let links: Vec<(i32, OwnedObjectPath)> = proxy.get_property("Links").await?;

    debug!(
        "Monitoring DNS changes on {} links (expected DNS: {})",
        links.len(),
        expected_dns
    );

    // Create a match rule for PropertiesChanged signals on resolve1 links
    // This will match any property change on any Link interface
    let match_rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(RESOLVE_BUS_NAME)
        .interface("org.freedesktop.DBus.Properties")
        .member("PropertiesChanged")
        .path_namespace("/org/freedesktop/resolve1/link")
        .build()?;

    // Create a message stream for the match rule
    let mut stream =
        MessageStream::for_match_rule(match_rule, &connection, Some(100.try_into().unwrap()))
            .await?;

    debug!("Subscribed to DNS property change signals");

    loop {
        tokio::select! {
            // Handle D-Bus signals
            Some(msg) = stream.next() => {
                if let Ok(msg) = msg {
                    // Extract the object path from the signal header
                    let header = msg.header();
                    let path_str = header.path()
                        .map(|p| p.as_str())
                        .unwrap_or("unknown");

                    info!(
                        "DNS configuration changed on {} (expected: {}, interface: {})",
                        path_str,
                        expected_dns,
                        tun_interface
                    );

                    // Try to extract which property changed from the message body
                    // PropertiesChanged signal format: (interface_name, changed_properties, invalidated_properties)
                    match msg.body().deserialize::<(
                        String,
                        std::collections::HashMap<String, OwnedVariant>,
                        Vec<String>,
                    )>() {
                        Ok((interface_name, changed_props, _invalidated)) => {
                            if interface_name == RESOLVE_LINK_IFACE {
                                for (prop_name, _value) in changed_props {
                                    debug!("  Property changed: {}", prop_name);
                                }
                            }
                        }
                        Err(e) => {
                            debug!("Failed to parse PropertiesChanged signal: {}", e);
                        }
                    }
                }
            }

            // Periodic check to ensure we're still running
            _ = tokio::time::sleep(tokio::time::Duration::from_secs(30)) => {
                if should_stop.load(Ordering::SeqCst) {
                    break;
                }
                debug!(
                    "DNS monitor alive (expected: {}, interface: {})",
                    expected_dns,
                    tun_interface
                );
            }

            // Check shutdown flag
            _ = async {
                while !should_stop.load(Ordering::SeqCst) {
                    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                }
            } => {
                break;
            }
        }
    }

    info!("DNS change monitor stopped");
    Ok(())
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

    for (link_index, settings) in &backup {
        match settings {
            Some(settings) => {
                match proxy
                    .call_method("SetLinkDNS", &(*link_index, settings.dns_servers.clone()))
                    .await
                {
                    Ok(_) => {
                        debug!(
                            "Restored DNS for link {} ({})",
                            link_index, settings.link_name
                        );
                    }
                    Err(e) => {
                        warn!(
                            "Failed to restore DNS for link {} ({}): {}",
                            link_index, settings.link_name, e
                        );
                    }
                }
            }
            None => {
                match proxy.call_method("RevertLink", &(*link_index,)).await {
                    Ok(_) => {
                        debug!("Reverted DNS for link {}", link_index);
                    }
                    Err(e) => {
                        warn!("Failed to revert DNS for link {}: {}", link_index, e);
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
) -> Result<JoinHandle<Result<()>>> {
    // Create and enable the DNS forwarder
    let forwarder = DnsForwarder::new(tun_ip, tun_name);

    let handle = forwarder.enable(shutdown_notify).await?;
    info!(
        "DNS forward mode enabled: system DNS -> {}:{}",
        tun_ip, DNS_PORT
    );
    Ok(handle)
}
