//! loopback_net.rs — Loopback TCP/IP Provider
//!
//! In-memory network provider implementing the NetworkProvider trait.
//! Enables socket operations within the OS via loopback — all
//! connections stay in-memory.

use crate::aggregator::Provider;
use crate::services::netstack::{NetworkProvider, SocketHandle, Protocol, NetError, SocketAddr};
use mophere_core::types::Signature;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use alloc::collections::VecDeque;

/// Socket state machine
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketState {
    Unbound,
    Bound,
    Listening,
    Connected,
    Closed,
}

/// A loopback socket
struct LoopbackSocket {
    handle: SocketHandle,
    protocol: Protocol,
    local_port: Option<u16>,
    remote_handle: Option<SocketHandle>,
    state: SocketState,
}

/// Pending connection waiting for accept
struct PendingConnection {
    client_handle: SocketHandle,
    client_port: u16,
}

/// Loopback network provider — all connections stay in-memory
pub struct LoopbackProvider {
    sockets: BTreeMap<SocketHandle, LoopbackSocket>,
    /// port → listening socket handle
    listeners: BTreeMap<u16, SocketHandle>,
    /// Pending connections per listener port
    pending: BTreeMap<u16, VecDeque<PendingConnection>>,
    /// Connection buffers: (sender, receiver) → data
    buffers: BTreeMap<(SocketHandle, SocketHandle), VecDeque<Vec<u8>>>,
    next_handle: SocketHandle,
    next_ephemeral_port: u16,
}

impl LoopbackProvider {
    pub fn new() -> Self {
        Self {
            sockets: BTreeMap::new(),
            listeners: BTreeMap::new(),
            pending: BTreeMap::new(),
            buffers: BTreeMap::new(),
            next_handle: 1,
            next_ephemeral_port: 49152,
        }
    }

    fn alloc_handle(&mut self) -> SocketHandle {
        let h = self.next_handle;
        self.next_handle += 1;
        h
    }

    fn alloc_ephemeral_port(&mut self) -> u16 {
        let p = self.next_ephemeral_port;
        self.next_ephemeral_port = if p >= 65534 { 49152 } else { p + 1 };
        p
    }

    /// Bind a socket to a port
    pub fn bind_port(&mut self, handle: SocketHandle, port: u16) -> Result<(), NetError> {
        // Check port not already in use
        for s in self.sockets.values() {
            if s.local_port == Some(port) && s.state != SocketState::Closed {
                return Err(NetError::SocketError);
            }
        }
        let sock = self.sockets.get_mut(&handle).ok_or(NetError::SocketError)?;
        if sock.state != SocketState::Unbound {
            return Err(NetError::SocketError);
        }
        sock.local_port = Some(port);
        sock.state = SocketState::Bound;
        Ok(())
    }

    /// Mark a socket as listening
    pub fn listen(&mut self, handle: SocketHandle) -> Result<(), NetError> {
        let sock = self.sockets.get_mut(&handle).ok_or(NetError::SocketError)?;
        if sock.state != SocketState::Bound {
            return Err(NetError::SocketError);
        }
        let port = sock.local_port.ok_or(NetError::SocketError)?;
        sock.state = SocketState::Listening;
        self.listeners.insert(port, handle);
        self.pending.insert(port, VecDeque::new());
        Ok(())
    }

    /// Connect to a listening port (loopback)
    pub fn connect_to_port(&mut self, handle: SocketHandle, port: u16) -> Result<(), NetError> {
        // Check there's a listener on this port
        if !self.listeners.contains_key(&port) {
            return Err(NetError::SocketError);
        }

        let ephemeral = self.alloc_ephemeral_port();
        let sock = self.sockets.get_mut(&handle).ok_or(NetError::SocketError)?;
        if sock.local_port.is_none() {
            sock.local_port = Some(ephemeral);
        }
        let client_port = sock.local_port.unwrap();

        // Queue as pending connection
        if let Some(queue) = self.pending.get_mut(&port) {
            queue.push_back(PendingConnection {
                client_handle: handle,
                client_port,
            });
        }

        Ok(())
    }

    /// Accept a pending connection on a listening socket
    pub fn accept(&mut self, listener_handle: SocketHandle) -> Result<SocketHandle, NetError> {
        let sock = self.sockets.get(&listener_handle).ok_or(NetError::SocketError)?;
        if sock.state != SocketState::Listening {
            return Err(NetError::SocketError);
        }
        let port = sock.local_port.ok_or(NetError::SocketError)?;

        let conn = self.pending.get_mut(&port)
            .and_then(|q| q.pop_front())
            .ok_or(NetError::SocketError)?;

        // Create a new server-side socket for this connection
        let server_handle = self.alloc_handle();
        self.sockets.insert(server_handle, LoopbackSocket {
            handle: server_handle,
            protocol: Protocol::Tcp,
            local_port: Some(port),
            remote_handle: Some(conn.client_handle),
            state: SocketState::Connected,
        });

        // Update client socket to connected
        if let Some(client) = self.sockets.get_mut(&conn.client_handle) {
            client.state = SocketState::Connected;
            client.remote_handle = Some(server_handle);
        }

        // Create bidirectional buffers
        self.buffers.insert((conn.client_handle, server_handle), VecDeque::new());
        self.buffers.insert((server_handle, conn.client_handle), VecDeque::new());

        Ok(server_handle)
    }

    /// Send data on a connected socket
    pub fn send_data(&mut self, handle: SocketHandle, data: &[u8]) -> Result<usize, NetError> {
        let sock = self.sockets.get(&handle).ok_or(NetError::SocketError)?;
        if sock.state != SocketState::Connected {
            return Err(NetError::SocketError);
        }
        let remote = sock.remote_handle.ok_or(NetError::SocketError)?;

        // Push data to the (sender → receiver) buffer
        let key = (handle, remote);
        let buf = self.buffers.entry(key).or_insert_with(VecDeque::new);
        buf.push_back(data.to_vec());
        Ok(data.len())
    }

    /// Receive data on a connected socket
    pub fn recv_data(&mut self, handle: SocketHandle, buf: &mut [u8]) -> Result<usize, NetError> {
        let sock = self.sockets.get(&handle).ok_or(NetError::SocketError)?;
        if sock.state != SocketState::Connected {
            return Err(NetError::SocketError);
        }
        let remote = sock.remote_handle.ok_or(NetError::SocketError)?;

        // Read from (remote → this) buffer
        let key = (remote, handle);
        let queue = self.buffers.get_mut(&key).ok_or(NetError::SocketError)?;

        match queue.pop_front() {
            Some(data) => {
                let len = data.len().min(buf.len());
                buf[..len].copy_from_slice(&data[..len]);
                // If we didn't consume all data, push remainder back
                if len < data.len() {
                    queue.push_front(data[len..].to_vec());
                }
                Ok(len)
            }
            None => Ok(0), // No data available
        }
    }

    /// Close a socket
    pub fn close(&mut self, handle: SocketHandle) -> Result<(), NetError> {
        let sock = self.sockets.get_mut(&handle).ok_or(NetError::SocketError)?;
        if sock.state == SocketState::Listening {
            if let Some(port) = sock.local_port {
                self.listeners.remove(&port);
                self.pending.remove(&port);
            }
        }
        sock.state = SocketState::Closed;
        Ok(())
    }

    /// Number of active sockets (non-closed)
    pub fn active_socket_count(&self) -> usize {
        self.sockets.values().filter(|s| s.state != SocketState::Closed).count()
    }

    /// Number of listeners
    pub fn listener_count(&self) -> usize {
        self.listeners.len()
    }

    /// List sockets for status display
    pub fn list_sockets(&self) -> Vec<SocketInfo> {
        self.sockets.values()
            .filter(|s| s.state != SocketState::Closed)
            .map(|s| SocketInfo {
                handle: s.handle,
                protocol: s.protocol,
                local_port: s.local_port,
                state: s.state,
                remote_handle: s.remote_handle,
            })
            .collect()
    }
}

/// Socket info for display
#[derive(Debug, Clone)]
pub struct SocketInfo {
    pub handle: SocketHandle,
    pub protocol: Protocol,
    pub local_port: Option<u16>,
    pub state: SocketState,
    pub remote_handle: Option<SocketHandle>,
}

impl Provider for LoopbackProvider {
    fn name(&self) -> &str {
        "loopback"
    }

    fn signature(&self) -> Signature {
        Signature::S1
    }

    fn priority(&self) -> u8 {
        100
    }
}

impl NetworkProvider for LoopbackProvider {
    fn create_socket(&self, _proto: Protocol) -> Result<SocketHandle, NetError> {
        // NetworkProvider trait uses &self but we need &mut self.
        // This is a design limitation — in practice, interior mutability
        // or a different trait design would be used. For now, this stub
        // returns an error. Use the direct methods instead.
        Err(NetError::SocketError)
    }

    fn bind(&self, _handle: SocketHandle, _addr: SocketAddr) -> Result<(), NetError> {
        Err(NetError::SocketError)
    }

    fn connect(&self, _handle: SocketHandle, _addr: SocketAddr) -> Result<(), NetError> {
        Err(NetError::SocketError)
    }

    fn send(&self, _handle: SocketHandle, _data: &[u8]) -> Result<usize, NetError> {
        Err(NetError::SocketError)
    }

    fn recv(&self, _handle: SocketHandle, _buf: &mut [u8]) -> Result<usize, NetError> {
        Err(NetError::SocketError)
    }
}

impl LoopbackProvider {
    /// Create socket (direct mutable method, bypasses trait)
    pub fn create_socket_mut(&mut self, proto: Protocol) -> Result<SocketHandle, NetError> {
        let handle = self.alloc_handle();
        self.sockets.insert(handle, LoopbackSocket {
            handle,
            protocol: proto,
            local_port: None,
            remote_handle: None,
            state: SocketState::Unbound,
        });
        Ok(handle)
    }
}
