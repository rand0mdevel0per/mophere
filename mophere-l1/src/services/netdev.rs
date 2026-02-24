//! netdev.k — Raw Network Device Abstraction + smoltcp TCP/IP Stack
//!
//! Defines a `RawNetDevice` trait that mophere-boot implements over UEFI SNP.
//! Wraps smoltcp to provide TCP sockets and DHCP on top of raw Ethernet I/O.

use alloc::vec;
use alloc::vec::Vec;
use alloc::string::String;
use alloc::format;
use smoltcp::iface::{Config, Interface, SocketSet, SocketHandle};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, Socket as TcpSocket};
use smoltcp::socket::udp::{self, Socket as UdpSocket};
use smoltcp::socket::dhcpv4::{self, Socket as Dhcpv4Socket};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv4Cidr};

/// Raw network device trait — implemented by platform (UEFI SNP, virtio, etc.)
pub trait RawNetDevice {
    /// MAC address of the device
    fn mac_address(&self) -> [u8; 6];
    /// Transmit a raw Ethernet frame
    fn transmit(&mut self, packet: &[u8]) -> bool;
    /// Receive a raw Ethernet frame into buf, returns bytes read
    fn receive(&mut self, buf: &mut [u8]) -> Option<usize>;
    /// Maximum transmission unit
    fn mtu(&self) -> usize { 1514 }
}

/// smoltcp Device wrapper around our RawNetDevice trait
struct SmolDevice<'a> {
    inner: &'a mut dyn RawNetDevice,
}

impl<'a> Device for SmolDevice<'a> {
    type RxToken<'b> = SmolRxToken where Self: 'b;
    type TxToken<'b> = SmolTxToken<'b> where Self: 'b;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut buf = vec![0u8; 1514];
        if let Some(len) = self.inner.receive(&mut buf) {
            buf.truncate(len);
            Some((
                SmolRxToken { buffer: buf },
                SmolTxToken { device: self.inner },
            ))
        } else {
            None
        }
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(SmolTxToken { device: self.inner })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.inner.mtu();
        caps
    }
}

struct SmolRxToken {
    buffer: Vec<u8>,
}

impl phy::RxToken for SmolRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.buffer)
    }
}

struct SmolTxToken<'a> {
    device: &'a mut dyn RawNetDevice,
}

impl<'a> phy::TxToken for SmolTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.device.transmit(&buf);
        result
    }
}

/// TCP/IP stack state
pub struct TcpIpStack {
    /// smoltcp interface config (stored for re-init)
    mac: EthernetAddress,
    /// IP address obtained via DHCP (or static)
    ip_addr: Option<Ipv4Cidr>,
    /// Gateway
    gateway: Option<Ipv4Address>,
    /// DNS server
    dns: Option<Ipv4Address>,
    /// Monotonic tick counter (milliseconds)
    tick_ms: i64,
    /// Whether DHCP has completed
    dhcp_done: bool,
    /// Socket set storage
    sockets: SocketSet<'static>,
    /// DHCP socket handle
    dhcp_handle: Option<SocketHandle>,
    /// Active TCP socket handles
    tcp_handles: Vec<SocketHandle>,
    /// Ephemeral port counter for http_get
    next_ephemeral: u16,
}

impl TcpIpStack {
    pub fn new(mac: [u8; 6]) -> Self {
        let sockets = SocketSet::new(vec![]);
        Self {
            mac: EthernetAddress(mac),
            ip_addr: None,
            gateway: None,
            dns: None,
            tick_ms: 0,
            dhcp_done: false,
            sockets,
            dhcp_handle: None,
            tcp_handles: Vec::new(),
            next_ephemeral: 50000,
        }
    }

    pub fn ip_addr(&self) -> Option<Ipv4Cidr> { self.ip_addr }
    pub fn gateway(&self) -> Option<Ipv4Address> { self.gateway }
    pub fn dns(&self) -> Option<Ipv4Address> { self.dns }
    pub fn is_configured(&self) -> bool { self.dhcp_done }
    pub fn mac(&self) -> [u8; 6] { self.mac.0 }

    /// Advance the internal clock by `delta_ms` milliseconds
    pub fn advance_tick(&mut self, delta_ms: i64) {
        self.tick_ms += delta_ms;
    }

    fn now(&self) -> Instant {
        Instant::from_millis(self.tick_ms)
    }

    /// Run DHCP to obtain an IP address. Polls the device in a loop.
    /// Returns Ok(ip_string) on success, Err(reason) on timeout.
    pub fn run_dhcp(&mut self, dev: &mut dyn RawNetDevice, max_iterations: usize) -> Result<String, String> {
        // Create interface
        let config = Config::new(HardwareAddress::Ethernet(self.mac));
        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = Interface::new(config, &mut smol_dev, self.now());
        // Bind 0.0.0.0/0 so DHCP can work
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(smoltcp::wire::IpAddress::v4(0, 0, 0, 0), 0));
        });

        // Add DHCP socket
        let dhcp_socket = Dhcpv4Socket::new();
        let dhcp_handle = self.sockets.add(dhcp_socket);
        self.dhcp_handle = Some(dhcp_handle);

        for _ in 0..max_iterations {
            self.tick_ms += 50; // 50ms per poll
            let timestamp = self.now();

            let mut smol_dev = SmolDevice { inner: dev };
            iface.poll(timestamp, &mut smol_dev, &mut self.sockets);

            let event = self.sockets.get_mut::<Dhcpv4Socket>(dhcp_handle).poll();
            match event {
                Some(dhcpv4::Event::Configured(config)) => {
                    self.ip_addr = Some(config.address);
                    iface.update_ip_addrs(|addrs| {
                        if let Some(addr) = addrs.iter_mut().next() {
                            *addr = IpCidr::Ipv4(config.address);
                        }
                    });
                    if let Some(router) = config.router {
                        self.gateway = Some(router);
                        iface.routes_mut().add_default_ipv4_route(router).ok();
                    }
                    if let Some(dns_servers) = config.dns_servers.first() {
                        self.dns = Some(*dns_servers);
                    }
                    self.dhcp_done = true;
                    let addr = config.address;
                    return Ok(format!("{}.{}.{}.{}/{}",
                        addr.address().0[0], addr.address().0[1],
                        addr.address().0[2], addr.address().0[3],
                        addr.prefix_len()));
                }
                Some(dhcpv4::Event::Deconfigured) => {
                    self.ip_addr = None;
                    self.gateway = None;
                    self.dns = None;
                    self.dhcp_done = false;
                }
                None => {}
            }
        }
        Err(String::from("DHCP timeout"))
    }

    /// Create a configured smoltcp Interface (helper to avoid recreation)
    fn make_iface<'a>(&self, dev: &'a mut SmolDevice<'_>) -> Interface {
        let config = Config::new(HardwareAddress::Ethernet(self.mac));
        let mut iface = Interface::new(config, dev, self.now());
        if let Some(cidr) = self.ip_addr {
            iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::Ipv4(cidr)); });
        }
        if let Some(gw) = self.gateway {
            iface.routes_mut().add_default_ipv4_route(gw).ok();
        }
        iface
    }

    /// Open a TCP connection to ip:port. Returns a handle index.
    pub fn tcp_connect(
        &mut self,
        dev: &mut dyn RawNetDevice,
        remote_ip: [u8; 4],
        remote_port: u16,
    ) -> Result<usize, String> {
        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = self.make_iface(&mut smol_dev);

        let tcp_rx = tcp::SocketBuffer::new(vec![0u8; 4096]);
        let tcp_tx = tcp::SocketBuffer::new(vec![0u8; 4096]);
        let tcp_socket = TcpSocket::new(tcp_rx, tcp_tx);
        let handle = self.sockets.add(tcp_socket);
        let idx = self.tcp_handles.len();
        self.tcp_handles.push(handle);

        let remote = (Ipv4Address::new(remote_ip[0], remote_ip[1], remote_ip[2], remote_ip[3]), remote_port);
        // Ephemeral local port
        let local_port = 49152 + (idx as u16 % 16384);

        {
            let sock = self.sockets.get_mut::<TcpSocket>(handle);
            sock.connect(iface.context(), remote, local_port)
                .map_err(|_| String::from("connect failed"))?;
        }

        // Poll until connected or timeout
        for _ in 0..200 {
            self.tick_ms += 10;
            let mut smol_dev = SmolDevice { inner: dev };
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);

            let sock = self.sockets.get_mut::<TcpSocket>(handle);
            if sock.is_active() && sock.may_send() {
                return Ok(idx);
            }
        }
        Err(String::from("connection timeout"))
    }

    /// Send data on a TCP connection
    pub fn tcp_send(&mut self, dev: &mut dyn RawNetDevice, idx: usize, data: &[u8]) -> Result<usize, String> {
        if idx >= self.tcp_handles.len() {
            return Err(String::from("invalid handle"));
        }
        let handle = self.tcp_handles[idx];

        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = self.make_iface(&mut smol_dev);

        let sent = {
            let sock = self.sockets.get_mut::<TcpSocket>(handle);
            sock.send_slice(data).map_err(|_| String::from("send failed"))?
        };

        for _ in 0..10 {
            self.tick_ms += 5;
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);
        }
        Ok(sent)
    }

    /// Receive data from a TCP connection
    pub fn tcp_recv(&mut self, dev: &mut dyn RawNetDevice, idx: usize, buf: &mut [u8]) -> Result<usize, String> {
        if idx >= self.tcp_handles.len() {
            return Err(String::from("invalid handle"));
        }
        let handle = self.tcp_handles[idx];

        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = self.make_iface(&mut smol_dev);

        for _ in 0..100 {
            self.tick_ms += 10;
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);

            let sock = self.sockets.get_mut::<TcpSocket>(handle);
            if sock.can_recv() {
                let n = sock.recv_slice(buf).map_err(|_| String::from("recv failed"))?;
                return Ok(n);
            }
            if !sock.is_active() {
                return Err(String::from("connection closed"));
            }
        }
        Ok(0)
    }

    /// Close a TCP connection
    pub fn tcp_close(&mut self, dev: &mut dyn RawNetDevice, idx: usize) {
        if idx >= self.tcp_handles.len() { return; }
        let handle = self.tcp_handles[idx];
        self.sockets.get_mut::<TcpSocket>(handle).close();

        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = self.make_iface(&mut smol_dev);
        for _ in 0..20 {
            self.tick_ms += 10;
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);
        }
    }

    /// Resolve a hostname to an IPv4 address via DNS (UDP query to DHCP-provided DNS server).
    /// Returns Ok([a,b,c,d]) on success.
    pub fn dns_resolve(&mut self, dev: &mut dyn RawNetDevice, hostname: &str) -> Result<[u8; 4], String> {
        let dns_server = self.dns.ok_or_else(|| String::from("no DNS server configured"))?;

        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = self.make_iface(&mut smol_dev);

        // Build DNS A-record query packet
        let query = build_dns_query(hostname, 0xABCD);

        // Create UDP socket
        let udp_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]);
        let udp_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]);
        let udp_socket = UdpSocket::new(udp_rx, udp_tx);
        let udp_handle = self.sockets.add(udp_socket);

        // Bind to ephemeral port
        {
            let sock = self.sockets.get_mut::<UdpSocket>(udp_handle);
            sock.bind(IpEndpoint::new(smoltcp::wire::IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 53053))
                .map_err(|_| String::from("UDP bind failed"))?;
        }

        // Send query
        {
            let sock = self.sockets.get_mut::<UdpSocket>(udp_handle);
            let endpoint = IpEndpoint::new(smoltcp::wire::IpAddress::Ipv4(dns_server), 53);
            sock.send_slice(&query, endpoint)
                .map_err(|_| String::from("DNS send failed"))?;
        }

        // Poll for response
        let mut response_buf = [0u8; 512];
        for _ in 0..200 {
            self.tick_ms += 10;
            let mut smol_dev = SmolDevice { inner: dev };
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);

            let sock = self.sockets.get_mut::<UdpSocket>(udp_handle);
            if sock.can_recv() {
                if let Ok((size, _endpoint)) = sock.recv_slice(&mut response_buf) {
                    // Parse DNS response for A record
                    if let Some(ip) = parse_dns_response(&response_buf[..size]) {
                        self.sockets.remove(udp_handle);
                        return Ok(ip);
                    }
                }
            }
        }

        self.sockets.remove(udp_handle);
        Err(String::from("DNS resolution timeout"))
    }

    /// Resolve hostname: check /etc/hosts style map first, then DNS
    pub fn resolve_host(&mut self, dev: &mut dyn RawNetDevice, hostname: &str, hosts: &[(& str, [u8; 4])]) -> Result<[u8; 4], String> {
        // Check static hosts first
        for &(name, ip) in hosts {
            if name == hostname {
                return Ok(ip);
            }
        }
        // Try DNS
        self.dns_resolve(dev, hostname)
    }

    /// Perform an HTTP GET request using a single Interface for the entire lifecycle.
    pub fn http_get(&mut self, dev: &mut dyn RawNetDevice, ip: [u8; 4], port: u16, path: &str, host: &str) -> Result<(u16, Vec<u8>), String> {
        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = self.make_iface(&mut smol_dev);

        // Create TCP socket
        let tcp_rx = tcp::SocketBuffer::new(vec![0u8; 4096]);
        let tcp_tx = tcp::SocketBuffer::new(vec![0u8; 4096]);
        let handle = self.sockets.add(TcpSocket::new(tcp_rx, tcp_tx));
        let local_port = self.next_ephemeral;
        self.next_ephemeral = self.next_ephemeral.wrapping_add(1).max(49152);
        let remote = (Ipv4Address::new(ip[0], ip[1], ip[2], ip[3]), port);

        self.sockets.get_mut::<TcpSocket>(handle)
            .connect(iface.context(), remote, local_port)
            .map_err(|_| String::from("connect failed"))?;

        // Poll until connected
        let mut connected = false;
        for _ in 0..500 {
            self.tick_ms += 10;
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);
            let sock = self.sockets.get_mut::<TcpSocket>(handle);
            if sock.may_send() {
                connected = true;
                break;
            }
            if sock.state() == tcp::State::Closed {
                break;
            }
        }

        if !connected {
            self.sockets.remove(handle);
            return Err(String::from("connection timed out"));
        }

        // Send HTTP request
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: mophere/0.1\r\n\r\n",
            path, host
        );
        self.sockets.get_mut::<TcpSocket>(handle)
            .send_slice(request.as_bytes())
            .map_err(|_| String::from("send failed"))?;

        // Flush send
        for _ in 0..50 {
            self.tick_ms += 10;
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);
        }

        // Read response (longer timeout for QEMU NAT)
        let mut response = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..1500 {
            self.tick_ms += 10;
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);
            let sock = self.sockets.get_mut::<TcpSocket>(handle);
            if sock.can_recv() {
                if let Ok(n) = sock.recv_slice(&mut buf) {
                    response.extend_from_slice(&buf[..n]);
                }
            } else if !sock.is_active() {
                break;
            }
        }

        // Close
        self.sockets.get_mut::<TcpSocket>(handle).close();
        for _ in 0..20 {
            self.tick_ms += 10;
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);
        }
        self.sockets.remove(handle);

        if response.is_empty() {
            return Err(String::from("empty response (no data received)"));
        }
        parse_http_response(&response)
    }
}

/// Parse raw HTTP response into (status_code, body)
fn parse_http_response(data: &[u8]) -> Result<(u16, Vec<u8>), String> {
    // Find header/body separator
    let header_end = data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            let preview = core::str::from_utf8(&data[..data.len().min(120)]).unwrap_or("(binary)");
            alloc::format!("malformed HTTP response ({} bytes): {}", data.len(), preview)
        })?;

    let header = core::str::from_utf8(&data[..header_end])
        .map_err(|_| String::from("invalid HTTP header"))?;

    // Parse status line: "HTTP/1.1 200 OK"
    let status_line = header.lines().next()
        .ok_or_else(|| String::from("empty response"))?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| String::from("invalid status code"))?;

    let body = data[header_end + 4..].to_vec();
    Ok((status_code, body))
}

/// Build a minimal DNS A-record query packet
fn build_dns_query(hostname: &str, txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    // Header: ID, flags (standard query, recursion desired), QDCOUNT=1
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // flags: RD=1
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT=0

    // QNAME: encode hostname as DNS labels
    for label in hostname.split('.') {
        let len = label.len().min(63) as u8;
        pkt.push(len);
        pkt.extend_from_slice(&label.as_bytes()[..len as usize]);
    }
    pkt.push(0); // root label

    // QTYPE=A (1), QCLASS=IN (1)
    pkt.extend_from_slice(&[0x00, 0x01]);
    pkt.extend_from_slice(&[0x00, 0x01]);
    pkt
}

/// Parse a DNS response and extract the first A record (IPv4 address)
fn parse_dns_response(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() < 12 { return None; }

    // Check response flag
    if data[2] & 0x80 == 0 { return None; } // not a response
    // Check RCODE (lower 4 bits of byte 3)
    if data[3] & 0x0F != 0 { return None; } // error

    let ancount = u16::from_be_bytes([data[4], data[5]]);
    if ancount == 0 { return None; }

    // Skip question section
    let mut pos = 12;
    // Skip QNAME
    while pos < data.len() {
        let len = data[pos] as usize;
        if len == 0 { pos += 1; break; }
        if len >= 0xC0 { pos += 2; break; } // compression pointer
        pos += 1 + len;
    }
    pos += 4; // skip QTYPE + QCLASS

    // Parse answer records
    for _ in 0..ancount {
        if pos + 12 > data.len() { break; }

        // Skip NAME (may be compressed)
        if data[pos] & 0xC0 == 0xC0 {
            pos += 2; // compression pointer
        } else {
            while pos < data.len() {
                let len = data[pos] as usize;
                if len == 0 { pos += 1; break; }
                pos += 1 + len;
            }
        }

        if pos + 10 > data.len() { break; }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlength = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;

        if rtype == 1 && rdlength == 4 && pos + 4 <= data.len() {
            // A record
            return Some([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        }
        pos += rdlength;
    }
    None
}
