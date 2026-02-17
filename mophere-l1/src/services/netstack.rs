//! netstack.k - Network Stack Aggregator
//! 
//! Routes socket operations to protocol providers (TCP/IP stack, Mock stack, etc.)
//! Supports S2/S3 signed network stacks.

use crate::aggregator::{Aggregator, Provider};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::boxed::Box;

// Mock SocketAddr for no_std
#[derive(Debug, Clone, Copy)]
pub struct SocketAddr;

pub type SocketHandle = u64;

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

pub trait NetworkProvider: Provider {
    fn create_socket(&self, proto: Protocol) -> Result<SocketHandle, NetError>;
    fn bind(&self, handle: SocketHandle, addr: SocketAddr) -> Result<(), NetError>;
    fn connect(&self, handle: SocketHandle, addr: SocketAddr) -> Result<(), NetError>;
    fn send(&self, handle: SocketHandle, data: &[u8]) -> Result<usize, NetError>;
    fn recv(&self, handle: SocketHandle, buf: &mut [u8]) -> Result<usize, NetError>;
}

#[derive(Debug)]
pub enum NetError {
    ProtocolNotSupported,
    SocketError,
    PermissionDenied,
}

pub struct NetStack {
    aggregator: Aggregator<dyn NetworkProvider>,
    // Mapping protocol -> provider name
    protocol_map: BTreeMap<Protocol, String>,
}

impl NetStack {
    pub fn new() -> Self {
        Self {
            aggregator: Aggregator::new(),
            protocol_map: BTreeMap::new(),
        }
    }

    pub fn register_provider(&mut self, provider: Box<dyn NetworkProvider>) -> Result<(), crate::aggregator::AggregatorError> {
        self.aggregator.register_provider(provider)
    }

    pub fn set_protocol_provider(&mut self, proto: Protocol, provider_name: String) {
        self.protocol_map.insert(proto, provider_name);
    }

    fn get_provider_for(&self, proto: Protocol) -> Option<&dyn NetworkProvider> {
        if let Some(name) = self.protocol_map.get(&proto) {
             self.aggregator.get_provider(name)
        } else {
            // Fallback to "best" provider if generic
            self.aggregator.get_best_provider()
        }
    }

    pub fn create_socket(&self, proto: Protocol) -> Result<SocketHandle, NetError> {
        let provider = self.get_provider_for(proto).ok_or(NetError::ProtocolNotSupported)?;
        provider.create_socket(proto)
    }
}
