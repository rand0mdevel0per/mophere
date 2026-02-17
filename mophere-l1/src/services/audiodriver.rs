//! audiodriver.k - Audio Aggregator Service
//! 
//! Routes audio streams to hardware backends (ALSA, PulseAudio, ASIO, etc.)

use crate::aggregator::{Aggregator, Provider};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::boxed::Box;

pub type StreamHandle = u64;
pub type DeviceId = u32;

pub struct AudioDevice {
    pub id: DeviceId,
    pub name: String,
}

pub struct StreamConfig {
    pub sample_rate: u32,
    pub channels: u8,
    pub buffer_size: u32,
}

pub trait AudioProvider: Provider {
    fn enumerate_devices(&self) -> Vec<AudioDevice>;
    fn open_stream(&self, device: DeviceId, config: StreamConfig) -> Result<StreamHandle, AudioError>;
    fn write_samples(&self, stream: StreamHandle, samples: &[f32]) -> Result<usize, AudioError>;
}

#[derive(Debug)]
pub enum AudioError {
    DeviceNotFound,
    StreamError,
    Busy,
}

pub struct AudioDriver {
    aggregator: Aggregator<dyn AudioProvider>,
}

impl AudioDriver {
    pub fn new() -> Self {
        Self {
            aggregator: Aggregator::new(),
        }
    }

    pub fn register_provider(&mut self, provider: Box<dyn AudioProvider>) -> Result<(), crate::aggregator::AggregatorError> {
        self.aggregator.register_provider(provider)
    }

    // Enumerates validation across all providers
    pub fn enumerate_all_devices(&self) -> Vec<(String, AudioDevice)> {
        // In real impl, iterate all providers.
        // My Aggregator struct doesn't expose iteration over all providers easily yet.
        // For MVP, just use best provider.
        if let Some(provider) = self.aggregator.get_best_provider() {
            provider.enumerate_devices().into_iter()
                .map(|d| (provider.name().to_string(), d))
                .collect()
        } else {
            Vec::new()
        }
    }
}
