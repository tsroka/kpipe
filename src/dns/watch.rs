//! Network change watcher.
//!
//! Polls the system DNS configuration (upstream DNS server IP, bind interface,
//! search domains) every [`WATCH_INTERVAL`] and broadcasts a new
//! [`SystemDnsInfo`] whenever any field changes. Consumers (DNS resolver
//! hot-swap, route refresh, forward-mode re-apply) subscribe to this channel
//! and reconfigure themselves, so the tunnel survives WiFi switches.

// Consumers (resolver hot-swap, route refresh) are wired up separately; until
// then the watcher API is unused in this binary.
#![allow(dead_code)]

use crate::dns::intercept::SystemDnsInfo;
use arc_swap::ArcSwap;
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::{debug, info};

/// How often to re-detect the network state.
const WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

pub struct NetworkWatcher {
    current: Arc<ArcSwap<SystemDnsInfo>>,
    tx: broadcast::Sender<SystemDnsInfo>,
}

impl NetworkWatcher {
    /// Spawns the polling loop and returns a handle. The loop runs until the
    /// returned `JoinHandle` is dropped/aborted (main.rs owns it and aborts on shutdown).
    pub fn spawn(initial: SystemDnsInfo) -> (Self, tokio::task::JoinHandle<()>) {
        let current = Arc::new(ArcSwap::from(Arc::new(initial.clone())));
        let watcher = Self {
            current,
            tx: broadcast::channel(4).0,
        };
        let handle = tokio::spawn(watch_loop(watcher.current.clone(), watcher.tx.clone()));
        (watcher, handle)
    }

    /// Subscribe to network change events. Each event is a full new SystemDnsInfo.
    pub fn subscribe(&self) -> broadcast::Receiver<SystemDnsInfo> {
        self.tx.subscribe()
    }

    /// Current known network state (cheap clone of Arc).
    pub fn current(&self) -> Arc<SystemDnsInfo> {
        self.current.load_full()
    }
}

/// Compares the three relevant fields. SystemDnsInfo does not derive PartialEq
/// and intercept.rs must not be modified, so compare manually.
fn same(a: &SystemDnsInfo, b: &SystemDnsInfo) -> bool {
    a.ip == b.ip && a.bind_interface == b.bind_interface && a.search_domains == b.search_domains
}

async fn watch_loop(
    current: Arc<ArcSwap<SystemDnsInfo>>,
    tx: broadcast::Sender<SystemDnsInfo>,
) {
    loop {
        tokio::time::sleep(WATCH_INTERVAL).await;
        let detected = match SystemDnsInfo::detect().await {
            Ok(info) => info,
            Err(e) => {
                // Network flapping is normal; transient failures must not kill the watcher.
                debug!("Network state detection failed: {e}");
                continue;
            }
        };
        let previous = current.load_full();
        if same(&detected, &previous) {
            continue;
        }
        info!(
            "Network change detected: DNS {} -> {}, interface {} -> {}, search domains {:?} -> {:?}",
            previous.ip,
            detected.ip,
            previous.bind_interface,
            detected.bind_interface,
            previous.search_domains,
            detected.search_domains,
        );
        let new = Arc::new(detected);
        current.store(new.clone());
        let _ = tx.send(new.as_ref().clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(ip: &str, iface: &str, domains: &[&str]) -> SystemDnsInfo {
        SystemDnsInfo {
            ip: ip.parse().unwrap(),
            bind_interface: iface.to_string(),
            search_domains: domains.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn same_detects_equal_and_differing_state() {
        let a = info("10.0.0.1", "wlan0", &["home.lan"]);
        let a_copy = info("10.0.0.1", "wlan0", &["home.lan"]);
        assert!(same(&a, &a_copy));

        let different_ip = info("10.0.0.2", "wlan0", &["home.lan"]);
        assert!(!same(&a, &different_ip));

        let different_iface = info("10.0.0.1", "en0", &["home.lan"]);
        assert!(!same(&a, &different_iface));

        let different_domains = info("10.0.0.1", "wlan0", &["corp.example"]);
        assert!(!same(&a, &different_domains));

        assert!(!same(
            &a,
            &info("10.0.0.1", "wlan0", &["home.lan", "extra.lan"])
        ));
    }
}
