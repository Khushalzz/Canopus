//! Low-latency PCM ring buffer implementing `chimera_abi::media::AudioSink` (backs `winmm` / `WASAPI` -> `AAudio`).

use chimera_abi::media::{AudioFormat, AudioSink, MediaError};
use std::collections::{BTreeMap, VecDeque};

struct StreamState {
    format: AudioFormat,
    capacity_bytes: usize,
    ring: VecDeque<u8>,
    underruns: u64,
}

/// Bounded PCM ring-buffer audio sink ready to feed an Android `AAudio` callback.
pub struct RingBufferAudioSink {
    next_stream_id: u64,
    default_capacity_bytes: usize,
    streams: BTreeMap<u64, StreamState>,
}

impl Default for RingBufferAudioSink {
    fn default() -> Self {
        Self::new(64 * 1024)
    }
}

impl RingBufferAudioSink {
    pub fn new(default_capacity_bytes: usize) -> Self {
        Self {
            next_stream_id: 0,
            default_capacity_bytes: default_capacity_bytes.max(4096),
            streams: BTreeMap::new(),
        }
    }

    /// Drain PCM bytes as an `AAudio` hardware callback would; zero-fills on underrun.
    pub fn drain_callback(&mut self, stream_id: u64, out: &mut [u8]) -> Result<usize, MediaError> {
        let s = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| MediaError::AudioUnavailable(format!("unknown stream {stream_id}")))?;
        let avail = s.ring.len().min(out.len());
        for slot in out.iter_mut().take(avail) {
            *slot = s.ring.pop_front().unwrap_or(0);
        }
        if avail < out.len() {
            out[avail..].fill(0);
            s.underruns += 1;
        }
        Ok(avail)
    }

    pub fn buffered_bytes(&self, stream_id: u64) -> Option<usize> {
        self.streams.get(&stream_id).map(|s| s.ring.len())
    }

    pub fn format(&self, stream_id: u64) -> Option<AudioFormat> {
        self.streams.get(&stream_id).map(|s| s.format)
    }
}

impl AudioSink for RingBufferAudioSink {
    fn open(&mut self, format: AudioFormat) -> Result<u64, MediaError> {
        if format.sample_rate_hz == 0
            || format.channels == 0
            || !matches!(format.bits_per_sample, 16 | 32)
        {
            return Err(MediaError::AudioUnavailable("invalid PCM format".into()));
        }
        self.next_stream_id += 1;
        let id = self.next_stream_id;
        self.streams.insert(
            id,
            StreamState {
                format,
                capacity_bytes: self.default_capacity_bytes,
                ring: VecDeque::with_capacity(self.default_capacity_bytes),
                underruns: 0,
            },
        );
        Ok(id)
    }

    fn write_pcm(&mut self, stream_id: u64, pcm_bytes: &[u8]) -> Result<usize, MediaError> {
        let s = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| MediaError::AudioUnavailable(format!("unknown stream {stream_id}")))?;
        let free = s.capacity_bytes.saturating_sub(s.ring.len());
        let to_write = pcm_bytes.len().min(free);
        s.ring.extend(&pcm_bytes[..to_write]);
        Ok(to_write)
    }
}
