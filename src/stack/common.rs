//! Common types and traits shared between network stack implementations.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::Result;
use async_trait::async_trait;
use futures::{Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tracing::{debug, error, info, trace, warn};
use tun2::AsyncDevice;

// ============================================================================
// Core Types
// ============================================================================

/// A TCP stream wrapper that works with any async read/write inner type.
///
/// This generic wrapper provides a consistent interface regardless of
/// the underlying network stack implementation (lwIP or smoltcp).
pub struct TcpStream<T> {
    inner: T,
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
}

impl<T> TcpStream<T> {
    /// Creates a new TcpStream wrapping the given inner stream.
    pub fn new(inner: T, local_addr: SocketAddr, peer_addr: SocketAddr) -> Self {
        Self {
            inner,
            local_addr,
            peer_addr,
        }
    }

    /// Returns a mutable reference to the inner stream.
    #[allow(dead_code)]
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Consumes the TcpStream and returns the inner stream.
    #[allow(dead_code)]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> TcpStream<T> {
    /// Splits the stream into read and write halves.
    #[allow(dead_code)]
    pub fn into_split(self) -> (impl AsyncRead, impl AsyncWrite) {
        tokio::io::split(self.inner)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TcpStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TcpStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A UDP packet with source and destination addresses.
pub struct UdpPacket {
    pub src_addr: SocketAddr,
    pub dst_addr: SocketAddr,
    pub payload: Vec<u8>,
}

/// Information about an accepted TCP connection.
pub struct AcceptedConnection<T> {
    pub stream: TcpStream<T>,
    /// The destination IP address.
    pub dst_ip: std::net::Ipv4Addr,
    /// The destination port from the intercepted connection.
    pub dst_port: u16,
}

/// The userspace network stack that handles TCP connections.
pub struct NetworkStack<T> {
    /// Channel to receive accepted TCP connections.
    pub tcp_rx: mpsc::Receiver<AcceptedConnection<T>>,
    /// Channel to receive accepted UDP packets.
    pub udp_received_rx: mpsc::Receiver<UdpPacket>,
    /// Channel to send UDP packets.
    pub udp_send_tx: mpsc::Sender<UdpPacket>,
}

impl<T> NetworkStack<T> {
    /// Splits the network stack into its component channels.
    pub fn split(
        self,
    ) -> (
        mpsc::Receiver<AcceptedConnection<T>>,
        mpsc::Sender<UdpPacket>,
        mpsc::Receiver<UdpPacket>,
    ) {
        (self.tcp_rx, self.udp_send_tx, self.udp_received_rx)
    }
}

// ============================================================================
// Backend Traits
// ============================================================================

/// Trait for UDP packet senders.
///
/// This abstracts over different UDP writer implementations:
/// - lwip uses a synchronous `send_to` method
/// - smoltcp uses an async `Sink`
#[async_trait]
pub trait UdpSender: Send {
    /// Send a UDP packet.
    async fn send_udp(
        &mut self,
        payload: Vec<u8>,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Result<(), std::io::Error>;
}

/// Trait for network stack backends.
///
/// This trait abstracts over different network stack implementations (lwIP, smoltcp)
/// and provides a unified interface for creating and running the stack.
#[async_trait]
pub trait StackBackend: Sized + Send + 'static {
    /// The inner TCP stream type from this backend.
    type InnerTcpStream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The packet sink type for sending packets to the stack.
    type PacketSink: Sink<Vec<u8>> + Unpin + Send + 'static;

    /// The packet stream type for receiving packets from the stack.
    type PacketStream: Stream<Item = Result<Vec<u8>, Self::PacketError>> + Unpin + Send + 'static;

    /// The error type for packet stream operations.
    type PacketError: Display + Send;

    /// The TCP listener type.
    type TcpListener: Stream<Item = (Self::InnerTcpStream, SocketAddr, SocketAddr)>
        + Unpin
        + Send
        + 'static;

    /// The UDP reader type.
    type UdpReader: Stream<Item = (Vec<u8>, SocketAddr, SocketAddr)> + Unpin + Send + 'static;

    /// The UDP writer type.
    type UdpWriter: UdpSender + 'static;

    /// Build the network stack components.
    ///
    /// Returns all the components needed to run the stack:
    /// - packet_sink/stream: for TUN <-> stack bridging
    /// - tcp_listener: for accepting TCP connections
    /// - udp_reader/writer: for UDP packet handling
    fn build() -> Result<StackComponents<Self>>;

    /// Get the backend name for logging.
    fn name() -> &'static str;
}

/// Components returned by `StackBackend::build()`.
pub struct StackComponents<B: StackBackend> {
    pub packet_sink: B::PacketSink,
    pub packet_stream: B::PacketStream,
    pub tcp_listener: Option<B::TcpListener>,
    pub udp_reader: Option<B::UdpReader>,
    pub udp_writer: Option<B::UdpWriter>,
}

// ============================================================================
// Generic Helper Functions
// ============================================================================

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> NetworkStack<T> {
    /// Creates a new network stack using the given TUN device and backend.
    ///
    /// `tun_mtu` is the MTU of the TUN device; packets from the stack larger
    /// than this are IPv4-fragmented before being written to the TUN device.
    pub async fn create<B>(device: AsyncDevice, tun_mtu: u16) -> Result<Self>
    where
        B: StackBackend<InnerTcpStream = T>,
    {
        let (udp_received_tx, udp_received_rx) = mpsc::channel(64);
        let (udp_send_tx, udp_send_rx) = mpsc::channel(64);
        let (tcp_tx, tcp_rx) = mpsc::channel(64);

        let components = B::build()?;

        // Spawn the packet processing task (TUN <-> Stack)
        tokio::spawn(run_tun_stack_bridge(
            device,
            components.packet_sink,
            components.packet_stream,
            tun_mtu,
        ));

        // Spawn the TCP connection handling task
        if let Some(tcp_listener) = components.tcp_listener {
            tokio::spawn(async move {
                if let Err(e) = run_tcp_listener(tcp_listener, tcp_tx).await {
                    error!("TCP listener error: {}", e);
                }
            });
        }

        // Spawn the UDP handling tasks
        if let Some(udp_reader) = components.udp_reader {
            tokio::spawn(async move {
                if let Err(e) = run_udp_rx_handler(udp_reader, udp_received_tx).await {
                    error!("UDP handler error: {}", e);
                }
            });
        }

        if let Some(udp_writer) = components.udp_writer {
            tokio::spawn(async move {
                if let Err(e) = run_udp_tx_handler(udp_writer, udp_send_rx).await {
                    error!("UDP handler error: {}", e);
                }
            });
        }

        info!(
            "Network stack started ({} backend), waiting for connections...",
            B::name()
        );

        Ok(Self {
            tcp_rx,
            udp_received_rx,
            udp_send_tx,
        })
    }
}

/// Bridge between TUN device and the network stack.
/// Reads packets from TUN and sends to Stack, reads from Stack and sends to TUN.
///
/// IPv4 fragmentation is handled here because the userspace stack does not
/// reassemble fragments: inbound fragments are reassembled before being sent
/// to the stack, and outbound packets larger than the TUN MTU are fragmented
/// before being written to the TUN device.
async fn run_tun_stack_bridge<Si, St, E>(
    device: AsyncDevice,
    mut stack_sink: Si,
    mut stack_stream: St,
    tun_mtu: u16,
) where
    Si: Sink<Vec<u8>> + Unpin + Send,
    St: Stream<Item = Result<Vec<u8>, E>> + Unpin + Send,
    E: Display,
{
    let (mut tun_reader, mut tun_writer) = tokio::io::split(device);

    // Task: TUN -> Stack
    let tun_to_stack = async {
        let mut buf = vec![0u8; 65535];
        let mut reassembler = Ipv4Reassembler::new();
        loop {
            match tun_reader.read(&mut buf).await {
                Ok(0) => {
                    trace!("TUN read returned 0 bytes, EOF");
                    break;
                }
                Ok(n) => {
                    // Reassemble IPv4 fragments; None means the fragment is
                    // incomplete and more fragments are expected.
                    let packet = match reassembler.push(&buf[..n]) {
                        Some(packet) => packet,
                        None => continue,
                    };
                    if let Err(_e) = stack_sink.send(packet).await {
                        error!("Failed to send packet to stack");
                        break;
                    }
                }
                Err(e) => {
                    error!("TUN read error: {}", e);
                    break;
                }
            }
        }
    };

    // Task: Stack -> TUN
    let stack_to_tun = async {
        while let Some(result) = stack_stream.next().await {
            match result {
                Ok(packet) => {
                    // Fragment oversized packets to fit the TUN MTU. Write
                    // errors are non-fatal: log and keep serving the stream.
                    for fragment in fragment_ipv4(&packet, tun_mtu) {
                        if let Err(e) = tun_writer.write_all(&fragment).await {
                            warn!("TUN write error: {}", e);
                        }
                    }
                }
                Err(e) => {
                    error!("Stack read error: {}", e);
                    break;
                }
            }
        }
    };

    let (_, _) = futures::future::join(tun_to_stack, stack_to_tun).await;
    trace!("TUN<->Stack bridge ended");
}

// ============================================================================
// IPv4 Fragmentation Helpers
// ============================================================================

/// Maximum number of in-flight IPv4 reassembly datagrams.
const MAX_REASSEMBLY_SLOTS: usize = 64;

/// Computes the IPv4 header checksum (RFC 791) over `header`.
fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.last().unwrap_or(&0)]);
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !sum as u16
}

/// Rewrites the total length / flags / fragment offset fields of an IPv4
/// header (in place) and recomputes the header checksum.
fn patch_ipv4_frag_fields(header: &mut [u8], total_len: u16, mf: bool, frag_offset: u16) {
    header[2..4].copy_from_slice(&total_len.to_be_bytes());
    let flags_offset = (if mf { 0x2000 } else { 0 }) | (frag_offset & 0x1FFF);
    header[6..8].copy_from_slice(&flags_offset.to_be_bytes());
    header[10..12].copy_from_slice(&[0, 0]);
    let checksum = ipv4_checksum(header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// Parsed fragment fields of an IPv4 packet that is actually fragmented
/// (MF set or frag_offset > 0). Returns `None` for non-IPv4 packets,
/// truncated packets, and unfragmented IPv4 packets.
fn parse_ipv4_fragment(packet: &[u8]) -> Option<Ipv4Fragment> {
    if packet.len() < 20 {
        return None;
    }
    if packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0F) as usize * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
    let mf = flags_offset & 0x2000 != 0;
    let frag_offset = (flags_offset & 0x1FFF) * 8;
    if frag_offset == 0 && !mf {
        return None; // unfragmented IPv4 packet
    }
    Some(Ipv4Fragment {
        ihl,
        mf,
        frag_offset,
        id: u16::from_be_bytes([packet[4], packet[5]]),
        proto: packet[9],
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
    })
}

/// Fragment-relevant fields of an IPv4 header.
struct Ipv4Fragment {
    /// Header length in bytes (including options).
    ihl: usize,
    /// More Fragments flag.
    mf: bool,
    /// Fragment offset in bytes.
    frag_offset: u16,
    /// Identification field.
    id: u16,
    /// Protocol number.
    proto: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
}

/// Key identifying one in-flight datagram: (src, dst, ip id, protocol).
#[derive(Clone, Copy, PartialEq, Eq)]
struct ReassemblyKey {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    proto: u8,
}

/// Stored fragments of one datagram.
struct FragmentSet {
    /// Header bytes of the offset-0 fragment (used to rebuild the packet).
    header: Option<Vec<u8>>,
    /// Payload by byte offset.
    parts: BTreeMap<u16, Vec<u8>>,
    /// Highest payload byte covered by any fragment so far.
    covered_end: usize,
    /// Whether the last fragment (MF = 0) has been seen.
    last_seen: bool,
}

/// Simple bounded IPv4 fragment reassembler.
///
/// Fragments are keyed by (src, dst, ip id, protocol) and stored by offset.
/// When the final fragment (MF = 0) has been seen and all fragments from
/// offset 0 up to its end are present, the datagram is rebuilt as a single
/// unfragmented IPv4 packet (total length = header length + payload).
/// Incomplete sets are evicted oldest-first once more than `MAX_REASSEMBLY_SLOTS` datagrams
/// are in flight.
struct Ipv4Reassembler {
    entries: Vec<(ReassemblyKey, FragmentSet)>,
}

impl Ipv4Reassembler {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Feeds one raw IP packet. Returns:
    /// - `Some(packet)`: a complete datagram (reassembled or unfragmented
    ///   passthrough) ready for the stack,
    /// - `None`: an incomplete fragment; more fragments are expected.
    fn push(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let frag = match parse_ipv4_fragment(packet) {
            Some(frag) => frag,
            // Non-fragmented IPv4 and IPv6 pass through untouched.
            None => return Some(packet.to_vec()),
        };

        let key = ReassemblyKey {
            src: frag.src,
            dst: frag.dst,
            id: frag.id,
            proto: frag.proto,
        };

        // Evict oldest sets when over capacity.
        while self.entries.len() >= MAX_REASSEMBLY_SLOTS {
            self.entries.remove(0);
        }

        let idx = match self.entries.iter().position(|(k, _)| *k == key) {
            Some(idx) => idx,
            None => {
                self.entries.push((
                    key,
                    FragmentSet {
                        header: None,
                        parts: BTreeMap::new(),
                        covered_end: 0,
                        last_seen: false,
                    },
                ));
                self.entries.len() - 1
            }
        };

        let set = &mut self.entries[idx].1;
        if frag.frag_offset == 0 {
            set.header = Some(packet[..frag.ihl].to_vec());
        }
        set.parts
            .insert(frag.frag_offset, packet[frag.ihl..].to_vec());
        set.covered_end = set
            .covered_end
            .max(frag.frag_offset as usize + (packet.len() - frag.ihl));
        set.last_seen |= !frag.mf;

        let header = match (set.header.clone(), set.last_seen) {
            (Some(header), true) => header,
            // Offset-0 fragment or last fragment (MF = 0) not seen yet.
            _ => return None,
        };

        // Concatenate payloads in offset order; gaps mean more fragments
        // are still expected.
        let payload_len = set.covered_end;
        let mut payload = Vec::with_capacity(payload_len);
        while payload.len() < payload_len {
            let part = set.parts.get(&(payload.len() as u16))?;
            payload.extend_from_slice(part);
        }
        payload.truncate(payload_len);

        let total_len = header.len() + payload.len();
        let mut out = header;
        patch_ipv4_frag_fields(&mut out, total_len as u16, false, 0);
        out.extend_from_slice(&payload);

        self.entries.retain(|(k, _)| *k != key);
        Some(out)
    }
}

/// Fragments an IPv4 packet into MTU-sized pieces if it exceeds `mtu`.
///
/// Non-IPv4 packets and packets that already fit are returned as-is. Each
/// fragment carries a copy of the original IPv4 header with updated total
/// length, MF flag, fragment offset, and a recomputed header checksum.
fn fragment_ipv4(packet: &[u8], mtu: u16) -> Vec<Vec<u8>> {
    let mtu = mtu as usize;
    if packet.len() <= mtu || packet.len() < 20 || packet[0] >> 4 != 4 {
        return vec![packet.to_vec()];
    }
    let ihl = (packet[0] & 0x0F) as usize * 4;
    if ihl < 20 || ihl >= packet.len() {
        return vec![packet.to_vec()];
    }

    // Fragment payload size must be a multiple of 8 (fragment offsets are
    // counted in 8-byte units) and leave room for the IPv4 header.
    let frag_payload = ((mtu - ihl) / 8) * 8;
    if frag_payload < 8 {
        return vec![packet.to_vec()];
    }

    let payload = &packet[ihl..];
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + frag_payload).min(payload.len());
        let mut fragment = packet[..ihl].to_vec();
        fragment.extend_from_slice(&payload[offset..end]);
        let mf = end < payload.len();
        let frag_total_len = fragment.len() as u16;
        patch_ipv4_frag_fields(
            &mut fragment[..ihl],
            frag_total_len,
            mf,
            (offset / 8) as u16,
        );
        fragments.push(fragment);
        offset = end;
    }
    fragments
}

/// Main loop that accepts TCP connections from the TCP listener.
async fn run_tcp_listener<T, L>(
    mut tcp_listener: L,
    connection_tx: mpsc::Sender<AcceptedConnection<T>>,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    L: Stream<Item = (T, SocketAddr, SocketAddr)> + Unpin,
{
    while let Some((tcp_stream, local_addr, peer_addr)) = tcp_listener.next().await {
        debug!("TCP connection: {} -> {}", local_addr, peer_addr);

        // Look up the target for this VIP
        let dst_ip = match peer_addr {
            SocketAddr::V4(addr) => *addr.ip(),
            SocketAddr::V6(_) => {
                warn!("IPv6 not supported, refusing connection");
                drop(tcp_stream);
                continue;
            }
        };

        let dst_port = peer_addr.port();
        let stream = TcpStream::new(tcp_stream, local_addr, peer_addr);

        let connection = AcceptedConnection {
            stream,
            dst_ip,
            dst_port,
        };

        if let Err(e) = connection_tx.send(connection).await {
            error!("Failed to send connection to handler: {}", e);
            break;
        }
    }
    warn!("TCP listener closed");
    Ok(())
}

/// Handles incoming UDP packets.
async fn run_udp_rx_handler<R>(
    mut udp_reader: R,
    client_udp_receive_tx: mpsc::Sender<UdpPacket>,
) -> Result<()>
where
    R: Stream<Item = (Vec<u8>, SocketAddr, SocketAddr)> + Unpin,
{
    info!("UDP receive handler started...");

    while let Some((payload, src_addr, dst_addr)) = udp_reader.next().await {
        trace!("UDP packet: {} -> {}", src_addr, dst_addr);
        let packet = UdpPacket {
            src_addr,
            dst_addr,
            payload,
        };
        if let Err(e) = client_udp_receive_tx.send(packet).await {
            error!("Failed to send connection to handler: {}", e);
            break;
        }
    }
    warn!("UDP receive handler closed");
    Ok(())
}

/// Handles outgoing UDP packets.
async fn run_udp_tx_handler<W>(
    mut udp_writer: W,
    mut udp_receive_rx: mpsc::Receiver<UdpPacket>,
) -> Result<()>
where
    W: UdpSender,
{
    info!("UDP transmit handler started...");

    while let Some(udp_packet) = udp_receive_rx.recv().await {
        if let Err(e) = udp_writer
            .send_udp(udp_packet.payload, udp_packet.src_addr, udp_packet.dst_addr)
            .await
        {
            error!("Failed to send UDP packet: {}", e);
            break;
        }
    }
    warn!("UDP transmit handler closed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a raw IPv4/UDP packet with the given id, MF flag, fragment
    /// offset (in 8-byte units) and payload. Header checksum is computed.
    fn build_ipv4_packet(id: u16, mf: bool, frag_offset_units: u16, payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let flags_off = ((if mf { 0x2000 } else { 0 }) | frag_offset_units) as u16;
        let mut packet = vec![
            0x45, // version 4, IHL 5
            0x00, // DSCP/ECN
        ];
        packet.extend_from_slice(&total.to_be_bytes());
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&flags_off.to_be_bytes());
        packet.extend_from_slice(&[64, 17, 0, 0]); // TTL, UDP, checksum placeholder
        packet.extend_from_slice(&[10, 0, 0, 1]); // src
        packet.extend_from_slice(&[10, 0, 0, 2]); // dst
        packet.extend_from_slice(payload);

        let checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    /// Verifies the stored header checksum of a well-formed IPv4 packet:
    /// the checksum field equals the checksum computed over the header with
    /// the field zeroed.
    fn assert_checksum_valid(packet: &[u8]) {
        let stored = u16::from_be_bytes([packet[10], packet[11]]);
        let mut header = packet[..20].to_vec();
        header[10..12].copy_from_slice(&[0, 0]);
        assert_eq!(ipv4_checksum(&header), stored, "checksum mismatch");
    }

    #[test]
    fn reassembles_two_fragments() {
        let mut reassembler = Ipv4Reassembler::new();

        // First fragment: MF=1, offset 0, payload b"A" * 8.
        let frag1 = build_ipv4_packet(1, true, 0, &[b'A'; 8]);
        assert!(reassembler.push(&frag1).is_none());

        // Second fragment: MF=0, offset 8 bytes (1 unit), payload b"B" * 8.
        let frag2 = build_ipv4_packet(1, false, 1, &[b'B'; 8]);
        let out = reassembler.push(&frag2).expect("datagram should complete");

        // Rebuilt header: total length 20 + 16, MF=0, frag offset 0.
        assert_eq!(u16::from_be_bytes([out[2], out[3]]), 36);
        assert_eq!(out[6] & 0x20, 0);
        assert_eq!(out[6..8], [0, 0]);
        assert_eq!(&out[20..], b"AAAAAAAABBBBBBBB");
        assert_checksum_valid(&out);

        // Slot was removed after completion.
        assert!(reassembler.entries.is_empty());
    }

    #[test]
    fn reassembly_waits_for_missing_middle_fragment() {
        let mut reassembler = Ipv4Reassembler::new();

        let frag1 = build_ipv4_packet(7, true, 0, &[b'A'; 8]);
        let frag3 = build_ipv4_packet(7, false, 2, &[b'C'; 8]); // offset 16, gap at 8
        assert!(reassembler.push(&frag1).is_none());
        assert!(reassembler.push(&frag3).is_none());

        // Filling the gap completes the datagram.
        let frag2 = build_ipv4_packet(7, true, 1, &[b'B'; 8]);
        let out = reassembler.push(&frag2).expect("datagram should complete");
        assert_eq!(&out[20..], b"AAAAAAAABBBBBBBBCCCCCCCC");
    }

    #[test]
    fn non_fragmented_packets_pass_through() {
        let mut reassembler = Ipv4Reassembler::new();

        let v4 = build_ipv4_packet(9, false, 0, &[b'X'; 40]);
        assert_eq!(reassembler.push(&v4).unwrap(), v4);

        // IPv6 packet passes through untouched.
        let mut v6 = vec![0x60, 0, 0, 0];
        v6.extend_from_slice(&[b'Y'; 20]);
        assert_eq!(reassembler.push(&v6).unwrap(), v6);

        assert!(reassembler.entries.is_empty());
    }

    #[test]
    fn fragments_oversized_packet() {
        let payload: Vec<u8> = (0..100u8).collect();
        let packet = build_ipv4_packet(3, false, 0, &payload);
        assert_eq!(packet.len(), 120);

        let fragments = fragment_ipv4(&packet, 60);
        assert_eq!(fragments.len(), 3);

        // Each piece fits the MTU.
        for fragment in &fragments {
            assert!(fragment.len() <= 60);
            assert_checksum_valid(fragment);
        }

        // Sizes: 40 + 40 + 20 payload bytes (fragment payload multiple of 8).
        assert_eq!(fragments[0].len(), 20 + 40);
        assert_eq!(fragments[1].len(), 20 + 40);
        assert_eq!(fragments[2].len(), 20 + 20);

        // MF flags and fragment offsets.
        assert_eq!(fragments[0][6] & 0x20, 0x20);
        assert_eq!(fragments[0][6..8], [0x20, 0x00]);
        assert_eq!(fragments[1][6] & 0x20, 0x20);
        assert_eq!(fragments[1][6..8], [0x20, 0x05]); // offset 40 = 5 units
        assert_eq!(fragments[2][6] & 0x20, 0);
        assert_eq!(fragments[2][6..8], [0x00, 0x0A]); // offset 80 = 10 units

        // Total length fields.
        assert_eq!(u16::from_be_bytes([fragments[0][2], fragments[0][3]]), 60);
        assert_eq!(u16::from_be_bytes([fragments[1][2], fragments[1][3]]), 60);
        assert_eq!(u16::from_be_bytes([fragments[2][2], fragments[2][3]]), 40);

        // Payload reconstructs the original.
        let mut rebuilt = Vec::new();
        for fragment in &fragments {
            rebuilt.extend_from_slice(&fragment[20..]);
        }
        assert_eq!(rebuilt, payload);

        // Fragmented pieces reassemble back into the original datagram.
        let mut reassembler = Ipv4Reassembler::new();
        let mut result = None;
        for fragment in &fragments {
            if let Some(out) = reassembler.push(fragment) {
                result = Some(out);
            }
        }
        assert_eq!(result.unwrap(), packet);
    }

    #[test]
    fn small_packet_is_not_fragmented() {
        let packet = build_ipv4_packet(4, false, 0, &[b'Z'; 10]);
        let fragments = fragment_ipv4(&packet, 1500);
        assert_eq!(fragments, vec![packet]);
    }

    #[test]
    fn reassembler_evicts_oldest_slots() {
        let mut reassembler = Ipv4Reassembler::new();
        // Fill beyond capacity with incomplete datagrams (first fragment only).
        for id in 0..(MAX_REASSEMBLY_SLOTS as u16 + 5) {
            let frag = build_ipv4_packet(id, true, 0, &[b'Q'; 8]);
            assert!(reassembler.push(&frag).is_none());
        }
        assert!(reassembler.entries.len() <= MAX_REASSEMBLY_SLOTS);
        // The oldest datagrams were evicted, so completing one of them now
        // just starts a fresh set (still functional, no panic).
        let frag = build_ipv4_packet(0, false, 1, &[b'R'; 8]);
        let _ = reassembler.push(&frag);
    }

    #[test]
    fn reassembles_fragments_arriving_out_of_order() {
        let mut reassembler = Ipv4Reassembler::new();

        // Send the last fragment first, then the first.
        let frag1 = build_ipv4_packet(11, true, 0, &[b'A'; 8]);
        let frag2 = build_ipv4_packet(11, false, 1, &[b'B'; 8]);
        assert!(reassembler.push(&frag2).is_none());
        let out = reassembler.push(&frag1).expect("datagram should complete");
        assert_eq!(&out[20..], b"AAAAAAAABBBBBBBB");
    }
}
