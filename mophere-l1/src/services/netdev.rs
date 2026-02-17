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
use smoltcp::socket::dhcpv4::{self, Socket as Dhcpv4Socket};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr};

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

    /// Open a TCP connection to ip:port. Returns a handle index.
    pub fn tcp_connect(
        &mut self,
        dev: &mut dyn RawNetDevice,
        remote_ip: [u8; 4],
        remote_port: u16,
    ) -> Result<usize, String> {
        let config = Config::new(HardwareAddress::Ethernet(self.mac));
        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = Interface::new(config, &mut smol_dev, self.now());

        // Restore IP config
        if let Some(cidr) = self.ip_addr {
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::Ipv4(cidr));
            });
        }
        if let Some(gw) = self.gateway {
            iface.routes_mut().add_default_ipv4_route(gw).ok();
        }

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

        let config = Config::new(HardwareAddress::Ethernet(self.mac));
        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = Interface::new(config, &mut smol_dev, self.now());
        if let Some(cidr) = self.ip_addr {
            iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::Ipv4(cidr)); });
        }
        if let Some(gw) = self.gateway {
            iface.routes_mut().add_default_ipv4_route(gw).ok();
        }

        let sent = {
            let sock = self.sockets.get_mut::<TcpSocket>(handle);
            sock.send_slice(data).map_err(|_| String::from("send failed"))?
        };

        // Poll to flush
        for _ in 0..10 {
            self.tick_ms += 5;
            let mut smol_dev = SmolDevice { inner: dev };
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

        let config = Config::new(HardwareAddress::Ethernet(self.mac));
        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = Interface::new(config, &mut smol_dev, self.now());
        if let Some(cidr) = self.ip_addr {
            iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::Ipv4(cidr)); });
        }
        if let Some(gw) = self.gateway {
            iface.routes_mut().add_default_ipv4_route(gw).ok();
        }

        // Poll to receive
        for _ in 0..100 {
            self.tick_ms += 10;
            let mut smol_dev = SmolDevice { inner: dev };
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
        Ok(0) // no data yet
    }

    /// Close a TCP connection
    pub fn tcp_close(&mut self, dev: &mut dyn RawNetDevice, idx: usize) {
        if idx >= self.tcp_handles.len() { return; }
        let handle = self.tcp_handles[idx];
        let sock = self.sockets.get_mut::<TcpSocket>(handle);
        sock.close();

        // Poll to send FIN
        let config = Config::new(HardwareAddress::Ethernet(self.mac));
        let mut smol_dev = SmolDevice { inner: dev };
        let mut iface = Interface::new(config, &mut smol_dev, self.now());
        if let Some(cidr) = self.ip_addr {
            iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::Ipv4(cidr)); });
        }
        for _ in 0..20 {
            self.tick_ms += 10;
            let mut smol_dev = SmolDevice { inner: dev };
            iface.poll(self.now(), &mut smol_dev, &mut self.sockets);
        }
    }

    /// Perform an HTTP GET request. Returns (status_code, body).
    pub fn http_get(&mut self, dev: &mut dyn RawNetDevice, ip: [u8; 4], port: u16, path: &str, host: &str) -> Result<(u16, Vec<u8>), String> {
        let idx = self.tcp_connect(dev, ip, port)?;

        // Build HTTP/1.1 request
        let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: mophere/0.1\r\n\r\n", path, host);
        self.tcp_send(dev, idx, request.as_bytes())?;

        // Read response
        let mut response = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..500 {
            match self.tcp_recv(dev, idx, &mut buf) {
                Ok(0) => {
                    self.tick_ms += 10;
                    // Check if connection closed
                    if idx < self.tcp_handles.len() {
                        let handle = self.tcp_handles[idx];
                        let sock = self.sockets.get_mut::<TcpSocket>(handle);
                        if !sock.is_active() { break; }
                    }
                }
                Ok(n) => {
                    response.extend_from_slice(&buf[..n]);
                }
                Err(_) => break,
            }
        }
        self.tcp_close(dev, idx);

        // Parse HTTP response
        parse_http_response(&response)
    }
}

/// Parse raw HTTP response into (status_code, body)
fn parse_http_response(data: &[u8]) -> Result<(u16, Vec<u8>), String> {
    // Find header/body separator
    let header_end = data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| String::from("malformed HTTP response"))?;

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
