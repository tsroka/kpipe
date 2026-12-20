//! DNS resolver module using hickory-resolver.
//!
//! This module provides a DNS resolver that:
//! - Resolves Kubernetes service and pod names to VIPs
//! - Forwards non-K8s queries to upstream DNS servers
//! - Uses interface-bound sockets to bypass TUN routing

use anyhow::Result;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::Record;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{RuntimeProvider, Spawn, TokioTime};
use hickory_resolver::net::NetError;
use hickory_resolver::Resolver;
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{debug, info, trace, warn};

use crate::dns::query::{build_formerr_response, DnsHandler, DnsQuery, K8sQueryType, PodDnsInfo};
use crate::k8s::K8sClient;
use crate::vip::{PodId, ServiceId, TargetId, VipManager};

use crate::dns::intercept::SystemDnsInfo;
use itertools::Itertools;
#[cfg(target_os = "macos")]
use std::{ffi::CString, num::NonZeroU32};

/// A runtime provider that binds sockets to a specific network interface.
/// This ensures DNS queries bypass the TUN device and go through the original interface.
#[derive(Clone)]
pub struct InterfaceBoundRuntimeProvider {
    interface_name: Arc<String>,
    handle: InterfaceBoundHandle,
}

impl InterfaceBoundRuntimeProvider {
    /// Creates a new runtime provider bound to the specified interface.
    pub fn new(interface_name: String) -> Self {
        Self {
            interface_name: Arc::new(interface_name),
            handle: InterfaceBoundHandle::new(),
        }
    }
}

/// Handle for spawning background tasks.
///
/// Spawns are fire-and-forget: the spawned future is handed to the tokio
/// runtime directly (matching the stock hickory runtimes), instead of being
/// collected into a shared `JoinSet` that would grow without bound.
#[derive(Clone)]
pub struct InterfaceBoundHandle;

impl InterfaceBoundHandle {
    fn new() -> Self {
        Self
    }
}

impl Spawn for InterfaceBoundHandle {
    fn spawn_bg(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        tokio::spawn(future);
    }
}

/// Binds a socket2 Socket to a specific network interface.
#[cfg(target_os = "linux")]
fn bind_socket_to_interface(socket: &Socket, interface_name: &str) -> io::Result<()> {
    socket
        .bind_device(Some(interface_name.as_bytes()))
        .map_err(|e| {
            io::Error::other(format!(
                "Failed to bind to interface '{}': {} (may require root/CAP_NET_RAW)",
                interface_name, e
            ))
        })
}

/// Binds a socket2 Socket to a specific network interface.
#[cfg(target_os = "macos")]
fn bind_socket_to_interface(socket: &Socket, interface_name: &str) -> io::Result<()> {
    let if_name = CString::new(interface_name).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Invalid interface name: {}", e),
        )
    })?;

    let if_index = unsafe { libc::if_nametoindex(if_name.as_ptr()) };
    if if_index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Interface '{}' not found", interface_name),
        ));
    }

    let if_index =
        NonZeroU32::new(if_index).ok_or_else(|| io::Error::other("Interface index is zero"))?;

    socket.bind_device_by_index_v4(Some(if_index)).map_err(|e| {
        io::Error::other(format!(
            "Failed to bind to interface '{}': {}",
            interface_name, e
        ))
    })
}

/// Creates a UDP socket bound to a specific network interface.
fn create_interface_bound_udp_socket(
    interface_name: &str,
    local_addr: SocketAddr,
) -> io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProtocol::UDP))?;

    bind_socket_to_interface(&socket, interface_name)?;

    socket.set_nonblocking(true)?;
    socket.bind(&local_addr.into())?;

    Ok(socket.into())
}

impl RuntimeProvider for InterfaceBoundRuntimeProvider {
    type Handle = InterfaceBoundHandle;
    type Timer = TokioTime;
    type Udp = UdpSocket;
    type Tcp = AsyncIoTokioAsStd<TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        self.handle.clone()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        _bind_addr: Option<SocketAddr>,
        timeout_duration: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        let interface_name = self.interface_name.clone();
        let timeout_duration = timeout_duration.unwrap_or(Duration::from_secs(5));

        Box::pin(async move {
            // Create socket2 socket, bind to interface, then connect
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(SockProtocol::TCP))?;
            bind_socket_to_interface(&socket, &interface_name)?;
            socket.set_nonblocking(true)?;
            socket.set_tcp_nodelay(true)?;

            // Initiate non-blocking connect
            match socket.connect(&server_addr.into()) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }

            // Convert to tokio TcpStream
            let std_stream: std::net::TcpStream = socket.into();
            let stream = TcpStream::from_std(std_stream)?;

            // Wait for connection to complete
            match tokio::time::timeout(timeout_duration, stream.writable()).await {
                Ok(Ok(())) => {
                    // Check for connection error
                    if let Some(e) = stream.take_error()? {
                        return Err(e);
                    }
                    Ok(AsyncIoTokioAsStd(stream))
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("TCP connect to {} timed out", server_addr),
                )),
            }
        })
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        _server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        let interface_name = self.interface_name.clone();

        Box::pin(async move {
            let std_socket = create_interface_bound_udp_socket(&interface_name, local_addr)?;
            UdpSocket::from_std(std_socket)
        })
    }
}

/// Type alias for our custom resolver.
pub type InterfaceBoundResolver = Resolver<InterfaceBoundRuntimeProvider>;

/// Returns true if a DNS name looks like a short K8s name (2 or 3 labels,
/// no explicit K8s suffix like `.svc`). Such names may also be real external
/// domains (e.g. `myapp.dev` when a namespace named `dev` exists), so a
/// failed K8s validation for them should fall back to upstream resolution.
fn is_short_k8s_name(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    if name.ends_with(".svc.cluster.local")
        || name.ends_with(".svc")
        || name.ends_with(".pod.cluster.local")
        || name.ends_with(".pod")
    {
        return false;
    }
    matches!(name.split('.').count(), 2 | 3)
}

/// How long a successful K8s validation stays cached before re-validation.
const VALIDATION_CACHE_TTL: Duration = Duration::from_secs(30);

/// Maximum number of cached validations before expired entries are purged.
const VALIDATION_CACHE_MAX_ENTRIES: usize = 256;

/// Cache of recently validated K8s targets, so repeated DNS queries for the
/// same service/pod don't hammer the Kubernetes API. Entries expire after
/// [`VALIDATION_CACHE_TTL`]; expired entries are re-validated on next query.
struct ValidationCache {
    entries: DashMap<TargetId, Instant>,
}

impl ValidationCache {
    fn new() -> Self {
        Self {
            entries: DashMap::default(),
        }
    }

    /// Returns true if `target` was validated within the cache TTL.
    fn is_fresh(&self, target: &TargetId) -> bool {
        self.entries
            .get(target)
            .map(|entry| entry.elapsed() < VALIDATION_CACHE_TTL)
            .unwrap_or(false)
    }

    /// Records a successful validation, purging expired entries if the cache
    /// grows too large.
    fn mark(&self, target: &TargetId) {
        if self.entries.len() >= VALIDATION_CACHE_MAX_ENTRIES {
            self.entries
                .retain(|_, ts| ts.elapsed() < VALIDATION_CACHE_TTL);
        }
        self.entries.insert(target.clone(), Instant::now());
    }
}

/// Builds the hickory upstream resolver for the given network: DNS server IP,
/// search domains, and an interface-bound runtime provider.
fn build_upstream_resolver(dns_info: &SystemDnsInfo) -> InterfaceBoundResolver {
    // Configure resolver to use the upstream DNS server, preserving the
    // system's search domains so short names get suffix expansion like
    // system resolution would.
    let name_server = NameServerConfig::udp(dns_info.ip.into());

    let search: Vec<hickory_proto::rr::Name> = dns_info
        .search_domains
        .iter()
        .filter_map(|d| d.parse().ok())
        .collect();
    let resolver_config = ResolverConfig::from_parts(None, search, vec![name_server]);

    let mut resolver_opts = ResolverOpts::default();
    // Set reasonable timeouts
    resolver_opts.timeout = Duration::from_secs(5);
    resolver_opts.attempts = 2;

    // Create the interface-bound runtime provider
    let runtime_provider = InterfaceBoundRuntimeProvider::new(dns_info.bind_interface.clone());

    let resolver = Resolver::builder_with_config(resolver_config, runtime_provider)
        .with_options(resolver_opts)
        .build()
        .expect("failed to build upstream DNS resolver");

    debug!(
        "DNS resolver created, bound to interface '{}'",
        dns_info.bind_interface
    );

    resolver
}

/// DNS resolver that handles K8s service resolution and upstream forwarding.
pub struct DnsResolver {
    /// The hickory async resolver for upstream queries. Hot-swapped on
    /// network changes (e.g. WiFi switch) via [`DnsResolver::reconfigure`].
    upstream_resolver: ArcSwap<InterfaceBoundResolver>,
    /// Handler for K8s DNS logic.
    dns_handler: Arc<DnsHandler>,
    /// VIP manager for allocating virtual IPs.
    vip_manager: VipManager,
    /// Kubernetes client for validating resources.
    k8s_client: Arc<K8sClient>,
    /// Cache of recently validated targets to avoid repeated K8s API calls.
    validation_cache: ValidationCache,
    /// Last applied network state, used to log resolver reconfigurations.
    last_dns_info: ArcSwap<SystemDnsInfo>,
}

impl DnsResolver {
    /// Creates a new DNS resolver with the given configuration.
    pub fn new(
        dns_info: SystemDnsInfo,
        dns_handler: Arc<DnsHandler>,
        vip_manager: VipManager,
        k8s_client: Arc<K8sClient>,
    ) -> Self {
        let upstream_resolver = build_upstream_resolver(&dns_info);

        Self {
            upstream_resolver: ArcSwap::from(Arc::new(upstream_resolver)),
            dns_handler,
            vip_manager,
            k8s_client,
            validation_cache: ValidationCache::new(),
            last_dns_info: ArcSwap::from(Arc::new(dns_info)),
        }
    }

    /// Rebuilds the upstream resolver for a changed network (e.g. WiFi
    /// switch): new DNS server IP, bind interface, and search domains.
    pub fn reconfigure(&self, dns_info: &SystemDnsInfo) {
        let previous = self.last_dns_info.load();
        info!(
            "Reconfiguring DNS resolver: upstream {} -> {}, bind interface {} -> {}",
            previous.ip, dns_info.ip, previous.bind_interface, dns_info.bind_interface
        );
        let resolver = build_upstream_resolver(dns_info);
        self.upstream_resolver.store(Arc::new(resolver));
        self.last_dns_info.store(Arc::new(dns_info.clone()));
    }

    /// Resolves a DNS query and returns the response message.
    ///
    /// If the query is for a K8s service or pod, validates the resource exists
    /// and returns a VIP. Otherwise, forwards to the upstream DNS server.
    pub async fn resolve(&self, dns_data: &[u8]) -> Result<Message> {
        // Parse the DNS query
        let query = match DnsQuery::parse(dns_data) {
            Ok(q) => q,
            Err(e) => {
                debug!("Failed to parse DNS query: {}", e);
                return self.forward_raw_query(dns_data).await;
            }
        };

        let query_names = query
            .questions()
            .iter()
            .map(|q| q.name.clone())
            .collect_vec();
        let q_info = query_names.join(", ");
        trace!("DNS query for: {}", q_info);

        // Parse the query to determine if it's a K8s service, pod, or external
        let target_id = match self.dns_handler.parse_k8s_query(&query) {
            K8sQueryType::Service { name, namespace } => {
                self.resolve_service(&name, &namespace).await
            }
            K8sQueryType::Pod(pod_info) => self.resolve_pod(pod_info).await,
            K8sQueryType::NotK8s => {
                trace!("Not intercepting DNS query for {:?}", query_names);
                return self.forward_query(&query).await;
            }
        };
        let Some(target_id) = target_id else {
            // Short names (e.g. `myapp.dev`) may collide with real external
            // domains when the last label happens to be a known namespace.
            // Fall back to upstream before giving up with NXDOMAIN.
            if query_names.iter().any(|n| is_short_k8s_name(n)) {
                trace!(
                    "K8s validation failed for short name(s) {:?}, forwarding upstream",
                    query_names
                );
                return self.forward_query(&query).await;
            }
            return Ok(query.build_error_response(ResponseCode::NXDomain));
        };

        // Get or allocate a VIP for this pod (only after validation)
        let vip = match self
            .vip_manager
            .get_or_allocate_vip_for_target(target_id.clone())
            .await
        {
            Ok(vip) => vip,
            Err(e) => {
                warn!("Failed to allocate VIP for target {:?}: {}", target_id, e);
                return Ok(query.build_error_response(ResponseCode::ServFail));
            }
        };

        info!(
            "k8s DNS resolution for query {} ({}) -> {}",
            q_info, target_id, vip
        );

        Ok(query.build_response(vip))
    }

    /// Resolves a service DNS query, validating it exists before allocating a VIP.
    async fn resolve_service(&self, service_name: &str, namespace: &str) -> Option<TargetId> {
        // Validate that the service exists in Kubernetes before allocating a VIP
        let service = ServiceId::new(service_name, namespace);
        let target = TargetId::Service(service.clone());
        if self.validation_cache.is_fresh(&target) {
            trace!(
                "Service {}.{} recently validated, skipping K8s lookup",
                service_name,
                namespace
            );
            return Some(target);
        }
        if let Err(e) = self.k8s_client.get_service_endpoints(&service).await {
            debug!(
                "Service {}.{} not found in K8s: {:?}",
                service_name, namespace, e
            );
            return None;
        }
        self.validation_cache.mark(&target);
        Some(target)
    }

    /// Resolves a pod DNS query, validating it exists before allocating a VIP.
    async fn resolve_pod(&self, pod_info: PodDnsInfo) -> Option<TargetId> {
        // Validate pod exists in Kubernetes and create PodId based on the pod info type
        let pod_id = match &pod_info {
            PodDnsInfo::Ip { ip, namespace } => {
                // Validate pod exists by IP before allocating VIP
                let ip_str = ip.to_string();
                let pod_name = ip_str.replace('.', "-");
                let pod_id = PodId::new(&pod_name, namespace);
                let target = TargetId::Pod(pod_id.clone());
                if !self.validation_cache.is_fresh(&target) {
                    if let Err(e) = self.k8s_client.get_pod_by_ip(&ip_str, namespace).await {
                        debug!("Pod with IP {} not found in {}: {}", ip, namespace, e);
                        return None;
                    }
                    self.validation_cache.mark(&target);
                }
                pod_id
            }
            PodDnsInfo::StatefulSet {
                pod_name,
                service: _,
                namespace,
            } => {
                // Validate StatefulSet pod exists before allocating VIP
                let pod_id = PodId::new(pod_name, namespace);
                let target = TargetId::Pod(pod_id.clone());
                if !self.validation_cache.is_fresh(&target) {
                    if let Err(e) = self.k8s_client.get_pod_by_name(pod_name, namespace).await {
                        debug!("Pod {} not found in {}: {}", pod_name, namespace, e);
                        return None;
                    }
                    self.validation_cache.mark(&target);
                }
                pod_id
            }
        };
        Some(TargetId::Pod(pod_id))
    }

    /// Forwards a parsed query to the upstream DNS server using hickory-resolver.
    ///
    /// Every question in the query is resolved (e.g. A+AAAA batches are common);
    /// records from all questions are merged into a single response. If any
    /// question fails, the response code reflects the first failure.
    async fn forward_query(&self, query: &DnsQuery) -> Result<Message> {
        let questions = query.questions();
        if questions.is_empty() {
            trace!("No questions in query, returning empty response");
            return Ok(query.build_empty_response());
        }

        let mut records: Vec<Record> = Vec::new();
        let mut first_error: Option<NetError> = None;

        for question in &questions {
            trace!(
                "Forwarding {:?} query for {} to upstream",
                question.qtype,
                question.name
            );

            // Hold the resolver guard across the await so a concurrent
            // reconfigure() cannot swap the underlying resolver mid-query.
            let resolver = self.upstream_resolver.load();
            match resolver.lookup(&question.name, question.qtype).await {
                Ok(lookup) => {
                    trace!(
                        "Upstream resolved {:?} for {} with {} records",
                        question.qtype,
                        question.name,
                        lookup.answers().len()
                    );
                    records.extend(lookup.answers().iter().cloned());
                }
                Err(e) => {
                    if first_error.is_none() {
                        trace!(
                            "Upstream DNS resolution failed for {}: {}",
                            question.name,
                            e
                        );
                    }
                    first_error.get_or_insert(e);
                }
            }
        }

        // All questions resolved successfully: single merged NoError response
        let Some(error) = first_error else {
            return Ok(query.build_response_with_records(&records));
        };

        // Determine appropriate DNS response code based on error type
        let rcode = if error.is_nx_domain() {
            hickory_proto::op::ResponseCode::NXDomain
        } else if error.is_no_records_found() {
            // Domain exists but no records of the requested type
            hickory_proto::op::ResponseCode::NoError
        } else {
            // For other errors (timeout, network issues, etc.), return SERVFAIL
            hickory_proto::op::ResponseCode::ServFail
        };

        trace!("Returning {:?} response for failed query", rcode);

        if error.is_no_records_found() && !error.is_nx_domain() {
            // Return empty response for "no records" (domain exists)
            Ok(query.build_empty_response())
        } else {
            Ok(query.build_error_response(rcode))
        }
    }

    /// Forwards a raw DNS query that couldn't be parsed.
    async fn forward_raw_query(&self, dns_data: &[u8]) -> Result<Message> {
        // For unparseable queries, return FORMERR (format error) response
        debug!("Cannot forward unparseable DNS query, returning FORMERR");
        Ok(build_formerr_response(dns_data))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_upstream_resolver, is_short_k8s_name, Duration, Instant, ServiceId, SystemDnsInfo,
        TargetId, ValidationCache,
    };

    #[test]
    fn test_build_upstream_resolver_offline() {
        // Building the resolver is lazy (sockets are created per query), so a
        // bogus IP/interface works offline. Rebuilding on network change must
        // not panic.
        let dns_info = SystemDnsInfo {
            ip: "10.66.0.1".parse().unwrap(),
            bind_interface: "wlan0".to_string(),
            search_domains: vec!["home.lan".to_string()],
        };
        let _resolver = build_upstream_resolver(&dns_info);

        let changed = SystemDnsInfo {
            ip: "192.168.1.1".parse().unwrap(),
            bind_interface: "en0".to_string(),
            search_domains: vec![],
        };
        let _resolver2 = build_upstream_resolver(&changed);
    }

    #[test]
    fn test_validation_cache_fresh_and_expiry() {
        let cache = ValidationCache::new();
        let target = TargetId::Service(ServiceId::new("redis", "default"));

        // Unknown targets are not fresh.
        assert!(!cache.is_fresh(&target));

        // After a successful validation the target is fresh.
        cache.mark(&target);
        assert!(cache.is_fresh(&target));

        // Backdate the entry beyond the TTL and it is stale again.
        let stale = Instant::now() - (super::VALIDATION_CACHE_TTL + Duration::from_secs(1));
        *cache.entries.get_mut(&target).unwrap() = stale;
        assert!(!cache.is_fresh(&target));
    }

    #[test]
    fn test_validation_cache_purges_expired_on_overflow() {
        let cache = ValidationCache::new();
        // Fill the cache to capacity with expired entries plus one fresh one.
        let stale = Instant::now() - (super::VALIDATION_CACHE_TTL + Duration::from_secs(1));
        for i in 0..super::VALIDATION_CACHE_MAX_ENTRIES {
            let target = TargetId::Service(ServiceId::new(format!("svc-{}", i), "default"));
            cache.entries.insert(target, stale);
        }
        // Marking a new target triggers the purge of expired entries.
        let fresh = TargetId::Service(ServiceId::new("fresh", "default"));
        cache.mark(&fresh);
        assert!(cache.is_fresh(&fresh));
        assert!(cache.entries.len() <= super::VALIDATION_CACHE_MAX_ENTRIES);
    }

    #[test]
    fn test_is_short_k8s_name() {
        // Short names (2-3 labels) are candidates for upstream fallback.
        assert!(is_short_k8s_name("myapp.dev"));
        assert!(is_short_k8s_name("mysql-0.mysql.prod"));
        assert!(is_short_k8s_name("redis.cache."));

        // Explicit K8s suffixes are not short names.
        assert!(!is_short_k8s_name("redis.cache.svc.cluster.local"));
        assert!(!is_short_k8s_name("redis.cache.svc"));
        assert!(!is_short_k8s_name("172-17-0-3.default.pod"));
        assert!(!is_short_k8s_name("mysql-0.mysql.prod.svc.cluster.local"));

        // Single-label and 4+ label names are not short K8s names.
        assert!(!is_short_k8s_name("localhost"));
        assert!(!is_short_k8s_name("a.b.c.d"));
    }
}
