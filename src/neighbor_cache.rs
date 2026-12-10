//! Shared retention rules for passive LLDP/CDP neighbor captures so TTL
//! eviction, withdrawal, and the neighbor cap change in one place.

use crate::contract::{Device, TopologyLink};
use std::collections::BTreeMap;
use std::time::Instant;

pub const MAX_NEIGHBORS: usize = 512;

pub type Neighbors = BTreeMap<String, (Device, TopologyLink, Instant)>;

/// Evict neighbors whose advertised TTL has elapsed since their last frame.
pub fn expire(neighbors: &mut Neighbors, now: Instant) {
    neighbors.retain(|_, (device, _, seen)| {
        now.saturating_duration_since(*seen).as_secs()
            < device.observations[0].raw["ttl"].as_u64().unwrap_or(0)
    });
}

/// Retain one parsed advertisement under a protocol-specific dedupe key.
/// A TTL of zero withdraws the neighbor; `false` means a new neighbor was
/// omitted because the cap is reached.
pub fn retain_neighbor(
    neighbors: &mut Neighbors,
    device: Device,
    link: TopologyLink,
    key: String,
    now: Instant,
) -> bool {
    expire(neighbors, now);
    if device.observations[0].raw["ttl"] == 0 {
        neighbors.remove(&key);
    } else if neighbors.len() < MAX_NEIGHBORS || neighbors.contains_key(&key) {
        neighbors.insert(key, (device, link, now));
    } else {
        return false;
    }
    true
}
