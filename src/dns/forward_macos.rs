//! macOS DNS forwarding module.
//!
//! This module handles changing macOS system DNS settings to point to our DNS server.
//! It uses the `system-configuration` crate to:
//! - Read current DNS settings
//! - Backup original DNS configuration
//! - Set new DNS servers pointing to the TUN interface
//! - Monitor for DNS changes and log them
//! - Restore original settings on cleanup
//!
//! This is inspired by the Mullvad VPN implementation:
//! https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-dns/src/macos.rs

use crate::dns::intercept::{detect_default_interface_name, detect_search_domains, SystemDnsInfo};
use crate::dns::resolver::DnsResolver;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::thread;
use system_configuration::core_foundation::array::CFArray;
use system_configuration::core_foundation::base::{TCFType, ToVoid};
use system_configuration::core_foundation::dictionary::{CFDictionary, CFMutableDictionary};
use system_configuration::core_foundation::number::CFNumber;
use system_configuration::core_foundation::runloop::{kCFRunLoopCommonModes, CFRunLoop};
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};
use system_configuration::sys::schema_definitions::{
    kSCPropNetDNSServerAddresses, kSCPropNetDNSServerPort,
};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Standard DNS port.
const DNS_PORT: u16 = 53;

/// Path for persisting the DNS backup to survive crashes.
/// The file name includes the UID so concurrent instances don't collide.
fn backup_path() -> std::path::PathBuf {
    let uid = unsafe { libc::getuid() };
    std::env::temp_dir().join(format!("kpipe-dns-backup-{uid}.json"))
}

/// Pattern to match all DNS state entries.
const STATE_PATH_PATTERN: &str = "State:/Network/Service/.*/DNS";

/// Pattern to match all DNS setup entries.
const SETUP_PATH_PATTERN: &str = "Setup:/Network/Service/.*/DNS";

/// A single DNS configuration entry (for one network service).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DnsSettings {
    /// DNS server addresses as strings.
    server_addresses: Vec<String>,
    /// DNS server port (if non-standard).
    port: Option<u16>,
    /// The service path this settings came from.
    service_path: String,
}

impl DnsSettings {
    /// Creates new DNS settings with the given server addresses.
    fn new(server_addresses: Vec<String>, port: u16, service_path: String) -> Self {
        Self {
            server_addresses,
            port: if port != DNS_PORT { Some(port) } else { None },
            service_path,
        }
    }

    /// Loads DNS settings from a dynamic store path.
    fn load(store: &SCDynamicStore, path: &str) -> Option<Self> {
        let path_cf = CFString::new(path);
        let dict = store.get(path_cf)?;

        // Access the property list value and extract the server addresses and port
        let (server_addresses, port) = if let Some(plist) = dict.downcast_into::<CFDictionary>() {
            Self::read_plist_entries(&plist)
        } else {
            (Vec::new(), None)
        };

        if server_addresses.is_empty() {
            return None;
        }

        Some(Self {
            server_addresses,
            port,
            service_path: path.to_string(),
        })
    }

    /// Reads the server addresses and (if set) the server port from a DNS
    /// property list dictionary.
    fn read_plist_entries(plist: &CFDictionary) -> (Vec<String>, Option<u16>) {
        let server_addresses = {
            let key = unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSServerAddresses) };
            match plist.find(key.to_void()) {
                Some(servers_ptr) => {
                    // The value should be a CFArray of CFStrings
                    let servers_cf = unsafe {
                        CFArray::<CFString>::wrap_under_get_rule(*servers_ptr as *const _)
                    };
                    servers_cf.iter().map(|s| s.to_string()).collect()
                }
                None => Vec::new(),
            }
        };

        let port = {
            let key = unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSServerPort) };
            match plist.find(key.to_void()) {
                Some(port_ptr) => parse_port_value(*port_ptr),
                None => None,
            }
        };

        (server_addresses, port)
    }

    /// Saves these DNS settings to the dynamic store.
    fn save(&self, store: &SCDynamicStore) -> Result<()> {
        let mut dict = CFMutableDictionary::new();

        // Set server addresses
        if !self.server_addresses.is_empty() {
            let servers: Vec<CFString> = self
                .server_addresses
                .iter()
                .map(|s| CFString::new(s))
                .collect();
            let servers_array = CFArray::from_CFTypes(&servers);
            let key = unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSServerAddresses) };
            dict.add(&key.to_void(), &servers_array.to_untyped().to_void());
        }

        // Set port if non-standard
        if let Some(port) = self.port {
            let port_key = unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSServerPort) };
            let port_num = CFNumber::from(port as i32);
            dict.add(&port_key.to_void(), &port_num.to_void());
        }

        let path = CFString::new(&self.service_path);
        let dict_immutable = dict.to_immutable();

        if !store.set(path, dict_immutable) {
            return Err(anyhow!("Failed to set DNS at path: {}", self.service_path));
        }

        debug!(
            "Saved DNS settings to {}: {:?}",
            self.service_path, self.server_addresses
        );
        Ok(())
    }
}

/// Parses a DNS server port stored in a property list value.
///
/// The `ServerPort` value may be a single `CFNumber` or a `CFArray` of
/// `CFNumber`s (one per server); for arrays the first entry is used.
fn parse_port_value(raw: *const std::os::raw::c_void) -> Option<u16> {
    unsafe {
        let number = CFNumber::wrap_under_get_rule(raw as *const _);
        if number.type_of() == CFNumber::type_id() {
            return number.to_i32().and_then(|v| u16::try_from(v).ok());
        }
        let array = CFArray::<CFNumber>::wrap_under_get_rule(raw as *const _);
        if array.type_of() != CFArray::<CFNumber>::type_id() {
            return None;
        }
        array
            .iter()
            .next()
            .and_then(|n| n.to_i32().and_then(|v| u16::try_from(v).ok()))
    }
}

/// File-based DNS backup for crash recovery.
#[derive(Serialize, Deserialize)]
struct DnsBackupFile {
    created_at: String,
    backup: HashMap<String, Option<DnsSettings>>,
}

/// Saves the DNS backup to a file (atomically) so it survives crashes.
fn save_backup_to_file(backup: &HashMap<String, Option<DnsSettings>>) -> Result<()> {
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

/// Loads the DNS backup from file, if it exists.
fn load_backup_from_file() -> Result<Option<HashMap<String, Option<DnsSettings>>>> {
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

/// Deletes the backup file, tolerating a missing file.
fn delete_backup_file() {
    let path = backup_path();
    match std::fs::remove_file(&path) {
        Ok(()) => debug!("Deleted DNS backup file {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!("Failed to delete DNS backup file {}: {}", path.display(), e),
    }
}

/// Restores DNS settings from a backup file left by a previous crashed session.
///
/// If no backup file exists, logs an info message and returns Ok.
/// This can be called standalone (via `--restore-dns`) or automatically on startup.
pub fn restore_dns_from_backup() -> Result<()> {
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
        "Restoring DNS settings from backup ({} services)...",
        backup.len()
    );
    let store = SCDynamicStoreBuilder::new("kpipe-dns-restore")
        .build()
        .ok_or_else(|| anyhow!("Failed to create SCDynamicStore"))?;

    for (path, settings_opt) in &backup {
        match settings_opt {
            Some(settings) => {
                if let Err(e) = settings.save(&store) {
                    warn!("Failed to restore DNS for {}: {}", path, e);
                } else {
                    debug!("Restored DNS for {}", path);
                }
            }
            None => {
                let path_cf = CFString::new(path);
                if !store.remove(path_cf) {
                    debug!("Could not remove DNS settings at {} (may not exist)", path);
                } else {
                    debug!("Removed DNS settings at {}", path);
                }
            }
        }
    }

    delete_backup_file();
    info!("DNS settings restored from backup");
    Ok(())
}

/// State for the DNS forwarder.
struct ForwarderState {
    /// Original DNS settings that were backed up.
    backup: HashMap<String, Option<DnsSettings>>,
    /// The DNS settings we're enforcing.
    #[allow(dead_code)]
    current_settings: Option<DnsSettings>,
}

impl ForwarderState {
    fn new() -> Self {
        Self {
            backup: HashMap::new(),
            current_settings: None,
        }
    }
}

/// Manages macOS DNS settings for forward mode.
///
/// This struct handles:
/// - Backing up current DNS settings
/// - Setting DNS to point to our server
/// - Monitoring for external DNS changes
/// - Restoring original settings on cleanup
pub struct DnsForwarder {
    /// The DNS server address to set.
    dns_server_addr: Ipv4Addr,
    /// The DNS server port.
    dns_port: u16,
    /// The TUN interface name (used as identifier).
    #[allow(dead_code)]
    tun_interface: String,
    /// Shared state protected by mutex.
    state: Arc<Mutex<ForwarderState>>,
    /// Resolver whose upstream should be re-pointed at the original DHCP
    /// servers when a network switch changes them.
    dns_resolver: Arc<DnsResolver>,
    /// Handle to the change monitoring thread.
    monitor_thread: Option<thread::JoinHandle<()>>,
    /// Flag to stop the monitor thread.
    should_stop: Arc<std::sync::atomic::AtomicBool>,
    /// Set once the original settings were restored, so `Drop` does not
    /// disable the forwarder a second time.
    disabled: bool,
}

impl DnsForwarder {
    /// Creates a new DNS forwarder.
    ///
    /// # Arguments
    /// * `dns_server_addr` - The IP address of our DNS server (TUN interface IP)
    /// * `dns_port` - The port our DNS server listens on
    /// * `tun_interface` - The name of the TUN interface
    /// * `dns_resolver` - The resolver to re-point at the original DHCP servers
    ///   when the network changes (e.g. WiFi switch)
    pub fn new(
        dns_server_addr: Ipv4Addr,
        dns_port: u16,
        tun_interface: String,
        dns_resolver: Arc<DnsResolver>,
    ) -> Self {
        Self {
            dns_server_addr,
            dns_port,
            tun_interface,
            state: Arc::new(Mutex::new(ForwarderState::new())),
            dns_resolver,
            monitor_thread: None,
            should_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            disabled: false,
        }
    }

    /// Enables DNS forwarding by changing system DNS settings.
    ///
    /// This will:
    /// 1. Backup current DNS settings
    /// 2. Set all network services to use our DNS server
    /// 3. Start monitoring for DNS changes
    pub fn enable(mut self, shutdown_notify: Arc<Notify>) -> Result<JoinHandle<Result<()>>> {
        info!(
            "Enabling DNS forward mode: setting system DNS to {}:{}",
            self.dns_server_addr, self.dns_port
        );

        // Create dynamic store for reading/writing
        let store = SCDynamicStoreBuilder::new("kpipe-dns-forwarder")
            .build()
            .ok_or_else(|| anyhow!("Failed to create SCDynamicStore"))?;

        // Backup current DNS settings
        self.backup_dns_settings(&store)?;

        // Apply our DNS settings to all services
        self.apply_dns_settings(&store)?;

        // Start monitoring for changes
        self.start_monitor()?;

        info!("DNS forward mode enabled");
        // The cleanup task owns `self`; it disables the forwarder when
        // shutting down, and `Drop` covers the case where the task is
        // dropped before it runs.
        let handle: JoinHandle<Result<()>> = tokio::spawn(async move {
            shutdown_notify.notified().await;
            self.disable()
        });
        Ok(handle)
    }

    /// Disables DNS forwarding and restores original settings.
    pub fn disable(&mut self) -> Result<()> {
        info!("Disabling DNS forward mode");

        // Stop the monitor thread
        self.stop_monitor();

        // Restore original DNS settings
        let store = SCDynamicStoreBuilder::new("kpipe-dns-forwarder")
            .build()
            .ok_or_else(|| anyhow!("Failed to create SCDynamicStore"))?;

        self.restore_dns_settings(&store)?;
        self.disabled = true;

        info!("DNS forward mode disabled, original settings restored");
        Ok(())
    }

    /// Backs up current DNS settings from all network services.
    fn backup_dns_settings(&self, store: &SCDynamicStore) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|e| anyhow!("Mutex poisoned: {:?}", e))?;
        state.backup.clear();

        // Get all State:/.../DNS paths
        if let Some(paths) = store.get_keys(STATE_PATH_PATTERN) {
            for path in paths.iter() {
                let path_str = path.to_string();
                let settings = DnsSettings::load(store, &path_str);
                debug!(
                    "Backed up DNS from {}: {:?}",
                    path_str,
                    settings.as_ref().map(|s| &s.server_addresses)
                );
                state.backup.insert(path_str.clone(), settings);

                // Also backup corresponding Setup path
                if let Some(setup_path) = state_to_setup_path(&path_str) {
                    let setup_settings = DnsSettings::load(store, &setup_path);
                    state.backup.insert(setup_path, setup_settings);
                }
            }
        }

        // Also get Setup paths that might not have State counterparts
        if let Some(paths) = store.get_keys(SETUP_PATH_PATTERN) {
            for path in paths.iter() {
                let path_str = path.to_string();
                state.backup.entry(path_str.clone()).or_insert_with(|| {
                    let settings = DnsSettings::load(store, &path_str);
                    debug!(
                        "Backed up DNS from {}: {:?}",
                        path_str,
                        settings.as_ref().map(|s| &s.server_addresses)
                    );
                    settings
                });
            }
        }

        info!(
            "Backed up DNS settings from {} services",
            state.backup.len()
        );

        // Persist backup to file before modifying DNS (so we can recover from crashes)
        save_backup_to_file(&state.backup)?;

        Ok(())
    }

    /// Applies our DNS settings to all network services.
    fn apply_dns_settings(&self, store: &SCDynamicStore) -> Result<()> {
        let state = self.state.lock().unwrap();
        let dns_addr = self.dns_server_addr.to_string();

        for path in state.backup.keys() {
            let settings = DnsSettings::new(vec![dns_addr.clone()], self.dns_port, path.clone());
            if let Err(e) = settings.save(store) {
                warn!("Failed to set DNS for {}: {}", path, e);
            }
        }

        info!(
            "Applied DNS settings ({}:{}) to {} services",
            self.dns_server_addr,
            self.dns_port,
            state.backup.len()
        );
        Ok(())
    }

    /// Restores original DNS settings.
    fn restore_dns_settings(&self, store: &SCDynamicStore) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for (path, settings_opt) in &state.backup {
            match settings_opt {
                Some(settings) => {
                    if let Err(e) = settings.save(store) {
                        warn!("Failed to restore DNS for {}: {}", path, e);
                    } else {
                        debug!("Restored DNS for {}", path);
                    }
                }
                None => {
                    // Original had no DNS settings, remove ours
                    let path_cf = CFString::new(path);
                    if !store.remove(path_cf) {
                        debug!("Could not remove DNS settings at {} (may not exist)", path);
                    } else {
                        debug!("Removed DNS settings at {}", path);
                    }
                }
            }
        }
        state.backup.clear();
        state.current_settings = None;
        delete_backup_file();
        info!("Restored original DNS settings");
        Ok(())
    }

    /// Starts the DNS change monitor thread.
    fn start_monitor(&mut self) -> Result<()> {
        self.should_stop
            .store(false, std::sync::atomic::Ordering::SeqCst);

        let should_stop = self.should_stop.clone();
        let ctx = MonitorCtx {
            dns_server_addr: self.dns_server_addr,
            dns_port: self.dns_port,
            state: self.state.clone(),
            dns_resolver: self.dns_resolver.clone(),
            last_upstream: None,
        };

        let handle = thread::spawn(move || {
            run_dns_monitor(should_stop, ctx);
        });

        self.monitor_thread = Some(handle);
        debug!("Started DNS change monitor");
        Ok(())
    }

    /// Stops the DNS change monitor thread.
    fn stop_monitor(&mut self) {
        self.should_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);

        // We can't easily stop a CFRunLoop from another thread, so we just
        // signal it to stop and it will exit on the next iteration or timeout
        if let Some(handle) = self.monitor_thread.take() {
            // Give it a moment to stop, but don't block forever
            let _ = handle.join();
        }
        debug!("Stopped DNS change monitor");
    }
}

impl Drop for DnsForwarder {
    fn drop(&mut self) {
        if self.disabled {
            return;
        }
        if let Err(e) = self.disable() {
            warn!("Failed to disable DNS forwarder on drop: {}", e);
        }
    }
}

/// Converts a State: path to a Setup: path.
fn state_to_setup_path(state_path: &str) -> Option<String> {
    if state_path.starts_with("State:/") {
        Some(state_path.replacen("State:/", "Setup:/", 1))
    } else {
        None
    }
}

/// Shared context for the SCDynamicStore change callback (lives on the
/// monitor thread; state/resolver are shared with the rest of the app).
struct MonitorCtx {
    /// Our TUN DNS server address (what we enforce).
    dns_server_addr: Ipv4Addr,
    /// The port we enforce.
    dns_port: u16,
    /// Shared forwarder state (backup map + applied paths).
    state: Arc<Mutex<ForwarderState>>,
    /// Resolver to re-point at the original DHCP upstream on network changes.
    dns_resolver: Arc<DnsResolver>,
    /// The upstream DHCP server we last reconfigured the resolver to, so we
    /// only call `reconfigure` when it actually changes.
    last_upstream: Option<Ipv4Addr>,
}

/// Callback function for DNS changes.
///
/// Reacts to `State:/Network/Service/.*/DNS` changes: new service paths (e.g.
/// created when switching WiFi networks) are backed up and get our TUN DNS
/// applied; changed DHCP servers on paths we already manage trigger a backup
/// refresh, a re-apply, and a resolver reconfigure. Setup-key echoes of our
/// own writes are ignored.
fn dns_change_callback(
    store: SCDynamicStore,
    changed_keys: CFArray<CFString>,
    ctx: &mut MonitorCtx,
) {
    let mut changed_state_paths: Vec<String> = Vec::new();
    for key in changed_keys.iter() {
        let key_str = key.to_string();
        debug!("DNS configuration changed: {}", key_str);
        if key_str.starts_with("State:/Network/Service/") && key_str.ends_with("/DNS") {
            changed_state_paths.push(key_str);
        }
    }
    if changed_state_paths.is_empty() {
        return;
    }
    if let Err(e) = handle_service_dns_changes(&store, &changed_state_paths, ctx) {
        warn!("Failed to handle DNS service change: {}", e);
    }
}

/// Picks the first usable IPv4 upstream from a list of DNS server strings,
/// skipping loopback, link-local, and our own VIP-range (198.18.x.x) TUN IP.
fn pick_upstream_server(servers: &[String]) -> Option<Ipv4Addr> {
    servers.iter().filter_map(|s| s.parse::<Ipv4Addr>().ok()).find(|ip| {
        !ip.is_loopback()
            && !ip.is_link_local()
            && !(ip.octets()[0] == 198 && ip.octets()[1] == 18)
    })
}

/// Handles changed `State:/Network/Service/<UUID>/DNS` entries.
///
/// For each changed service path:
/// - Not yet managed (new network): the current State value is the DHCP
///   original; it is added additively to the backup, persisted, and our TUN
///   DNS is applied to the State and Setup paths.
/// - Already managed: if the State servers differ from the stored original,
///   DHCP handed out different servers; the stored original is refreshed and
///   TUN DNS is re-applied.
///
/// If the original DHCP upstream changed, the resolver is reconfigured to the
/// first usable server of the most recently changed service.
fn handle_service_dns_changes(
    store: &SCDynamicStore,
    changed_paths: &[String],
    ctx: &mut MonitorCtx,
) -> Result<()> {
    let tun_ip = ctx.dns_server_addr.to_string();
    let mut upstream_candidate: Option<Ipv4Addr> = None;

    {
        let mut state = ctx
            .state
            .lock()
            .map_err(|e| anyhow!("Mutex poisoned: {:?}", e))?;

        for path in changed_paths {
            let Some(current) = DnsSettings::load(store, path) else {
                continue;
            };

            // Skip echoes of our own writes: State showing only our TUN IP
            // means this change was caused by us.
            if current.server_addresses.iter().all(|s| s == &tun_ip) {
                continue;
            }

            let stored = state.backup.get(path).and_then(|o| o.as_ref());
            let original = match stored {
                // New service path (e.g. WiFi switch): current State value is
                // the DHCP original, captured before we overwrite it.
                None => {
                    info!("New network service detected, backing up DNS: {}", path);
                    current.clone()
                }
                Some(stored) if stored.server_addresses == current.server_addresses => {
                    // State flipped but the servers are unchanged; nothing to do.
                    continue;
                }
                Some(stored) => {
                    info!(
                        "DHCP DNS changed for {}: {:?} -> {:?}",
                        path, stored.server_addresses, current.server_addresses
                    );
                    current.clone()
                }
            };

            // Back up additively (never clobber other paths' entries).
            state.backup.insert(path.clone(), Some(original.clone()));
            if let Some(setup_path) = state_to_setup_path(path) {
                state.backup
                    .entry(setup_path.clone())
                    .or_insert_with(|| DnsSettings::load(store, &setup_path));
            }

            // Apply our TUN DNS to both the State and Setup paths.
            let settings = DnsSettings::new(vec![tun_ip.clone()], ctx.dns_port, path.clone());
            if let Err(e) = settings.save(store) {
                warn!("Failed to apply DNS for {}: {}", path, e);
            }
            if let Some(setup_path) = state_to_setup_path(path) {
                let setup_settings =
                    DnsSettings::new(vec![tun_ip.clone()], ctx.dns_port, setup_path.clone());
                if let Err(e) = setup_settings.save(store) {
                    warn!("Failed to apply DNS for {}: {}", setup_path, e);
                }
            }

            // The first usable server of the most recently changed service is
            // the new upstream for the resolver.
            if upstream_candidate.is_none() {
                upstream_candidate = pick_upstream_server(&original.server_addresses);
            }
        }

        // Persist the (possibly extended) backup for crash recovery.
        save_backup_to_file(&state.backup)?;
    }

    if let Some(ip) = upstream_candidate {
        if ctx.last_upstream != Some(ip) {
            let bind_interface = match detect_default_interface_name() {
                Ok(iface) => iface,
                Err(e) => {
                    warn!(
                        "Failed to detect default interface, skipping resolver reconfigure to {}: {}",
                        ip, e
                    );
                    return Ok(());
                }
            };
            info!(
                "Re-pointing DNS resolver upstream to {} via {}",
                ip, bind_interface
            );
            ctx.dns_resolver.reconfigure(&SystemDnsInfo {
                ip,
                bind_interface,
                search_domains: detect_search_domains(),
            });
            ctx.last_upstream = Some(ip);
        }
    }

    Ok(())
}

/// Runs the DNS change monitor in a background thread.
fn run_dns_monitor(
    should_stop: Arc<std::sync::atomic::AtomicBool>,
    ctx: MonitorCtx,
) {
    info!("DNS change monitor started");

    // Create callback context
    let context = SCDynamicStoreCallBackContext {
        callout: dns_change_callback,
        info: ctx,
    };

    // Build dynamic store with callback
    let Some(store) = SCDynamicStoreBuilder::new("kpipe-dns-monitor")
        .callback_context(context)
        .build()
    else {
        warn!("Failed to create SCDynamicStore for DNS monitor");
        return;
    };

    // Set up notification keys
    let patterns = vec![
        CFString::new(STATE_PATH_PATTERN),
        CFString::new(SETUP_PATH_PATTERN),
    ];
    let patterns_array = CFArray::from_CFTypes(&patterns);

    let empty_keys: Vec<CFString> = vec![];
    let empty_array = CFArray::from_CFTypes(&empty_keys);

    if !store.set_notification_keys(&empty_array, &patterns_array) {
        warn!("Failed to set DNS notification keys");
        return;
    }

    // Add to run loop
    let Some(run_loop_source) = store.create_run_loop_source() else {
        warn!("Failed to create run loop source for DNS monitor");
        return;
    };
    let run_loop = CFRunLoop::get_current();

    unsafe {
        run_loop.add_source(&run_loop_source, kCFRunLoopCommonModes);
    }

    debug!("DNS monitor entering run loop");

    // Run until signaled to stop
    while !should_stop.load(std::sync::atomic::Ordering::SeqCst) {
        // Run for a short interval, then check if we should stop
        // Use run_in_mode with a timeout
        unsafe {
            system_configuration::core_foundation::runloop::CFRunLoopRunInMode(
                system_configuration::core_foundation::runloop::kCFRunLoopDefaultMode,
                0.5, // 500ms timeout
                1,   // return after source handled
            );
        }
    }

    info!("DNS change monitor stopped");
}

/// Sets up DNS in Forward mode (changes system DNS settings to point to our server).
pub fn setup_dns_forward(
    tun_ip: Ipv4Addr,
    tun_name: String,
    shutdown_notify: Arc<Notify>,
    dns_resolver: Arc<DnsResolver>,
) -> Result<JoinHandle<Result<()>>> {
    // Create and enable the DNS forwarder
    let forwarder = DnsForwarder::new(tun_ip, DNS_PORT, tun_name, dns_resolver);

    let handle = forwarder.enable(shutdown_notify)?;
    info!(
        "DNS forward mode enabled: system DNS -> {}:{}",
        tun_ip, DNS_PORT
    );
    Ok(handle)
}
