use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const MAX_SENDERS: usize = 500;
const MAX_ADDRESSES: usize = 8;
const MAX_PORTS_PER_SENDER: usize = 16;
const MAX_TRACKED_PORTS: usize = 512;
const MAX_BATCH_BYTES: usize = 240_000;
const MAX_FACT_BYTES: usize = 8_192;
const MAX_TEXT: usize = 256;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PassivePolicy {
    pub configuration_id: String,
    pub expires_at: String,
    pub generation: String,
    pub interface: String,
    #[serde(default)]
    pub adapter_mac: Option<String>,
    pub interval_minutes: u16,
    pub protocols: Protocols,
    pub ranges: Vec<String>,
    pub version: u8,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Protocols {
    pub arp: bool,
    pub cdp: bool,
    pub io_link: bool,
    pub lldp: bool,
    pub profinet: bool,
}

impl PassivePolicy {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.validate_at(OffsetDateTime::now_utc())
    }

    pub fn validate_at(&self, now: OffsetDateTime) -> Result<(), &'static str> {
        if self.version != 1
            || self.configuration_id.is_empty()
            || self.configuration_id.len() > 128
            || self.generation.len() != 64
            || !self.generation.bytes().all(|byte| byte.is_ascii_hexdigit())
            || self.interface.is_empty()
            || self.interface.len() > 256
            || self.interface.chars().any(char::is_control)
            || !(1..=1440).contains(&self.interval_minutes)
            || self.ranges.len() > 1024
            || self.ranges.iter().any(|range| range.len() > 64)
        {
            return Err("invalid policy fields");
        }
        if let Some(mac) = &self.adapter_mac
            && crate::contract::mac_bytes(mac).is_none()
        {
            return Err("invalid policy adapter MAC");
        }
        let expiry = parse_time(&self.expires_at).ok_or("invalid policy expiry")?;
        if expiry <= now {
            return Err("passive policy expired");
        }
        Ok(())
    }

    fn allows(&self, protocol: &str) -> bool {
        match protocol {
            "arp" => self.protocols.arp,
            "cdp" => self.protocols.cdp,
            "lldp" => self.protocols.lldp,
            "profinet-dcp" => self.protocols.profinet,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TypedId {
    pub r#type: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortFact {
    pub source: String,
    pub chassis: TypedId,
    pub port: TypedId,
    pub observed_at: String,
    pub set: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct Observation {
    pub mac: String,
    pub segment: String,
    pub protocol: String,
    pub observed_at: String,
    pub address: Option<String>,
    pub port: Option<PortFact>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressClaim {
    pub address: String,
    pub observed_at: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sender {
    pub addresses: Vec<AddressClaim>,
    pub mac: String,
    pub ports: Vec<PortFact>,
    pub protocols: Vec<String>,
    pub segment: String,
    pub seen_at: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Batch {
    pub version: u8,
    pub batch_id: String,
    pub configuration_id: String,
    pub generation: String,
    pub interface: String,
    pub from: String,
    pub to: String,
    pub senders: Vec<Sender>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SenderKey {
    mac: String,
    segment: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PortKey {
    sender: SenderKey,
    source: String,
    chassis_type: String,
    chassis_value: String,
    port_type: String,
    port_value: String,
}

#[derive(Clone, Debug)]
struct SeenSender {
    seen_at: String,
    protocols: BTreeSet<String>,
    addresses: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
struct CurrentPort {
    fact: PortFact,
    last_seen: String,
}

#[derive(Default)]
pub struct Accumulator {
    window: BTreeMap<SenderKey, SeenSender>,
    current_ports: BTreeMap<PortKey, CurrentPort>,
    acknowledged_ports: BTreeMap<PortKey, CurrentPort>,
    dropped: u64,
}

impl Accumulator {
    pub fn observe(&mut self, observation: Observation) {
        let sender_key = SenderKey {
            mac: observation.mac.clone(),
            segment: observation.segment.clone(),
        };
        if !self.window.contains_key(&sender_key) && self.window.len() >= MAX_SENDERS {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let sender = self
            .window
            .entry(sender_key.clone())
            .or_insert_with(|| SeenSender {
                seen_at: observation.observed_at.clone(),
                protocols: BTreeSet::new(),
                addresses: BTreeMap::new(),
            });
        if is_after(&observation.observed_at, &sender.seen_at) {
            sender.seen_at.clone_from(&observation.observed_at);
        }
        sender.protocols.insert(observation.protocol);
        if let Some(address) = observation.address {
            if !sender.addresses.contains_key(&address) && sender.addresses.len() >= MAX_ADDRESSES {
                if let Some(oldest) = sender
                    .addresses
                    .iter()
                    .min_by_key(|(_, seen_at)| time_key(seen_at))
                    .map(|(address, _)| address.clone())
                {
                    sender.addresses.remove(&oldest);
                    self.dropped = self.dropped.saturating_add(1);
                }
            }
            sender
                .addresses
                .insert(address, observation.observed_at.clone());
        }
        if let Some(fact) = observation.port {
            let key = PortKey {
                sender: sender_key,
                source: fact.source.clone(),
                chassis_type: fact.chassis.r#type.clone(),
                chassis_value: fact.chassis.value.clone(),
                port_type: fact.port.r#type.clone(),
                port_value: fact.port.value.clone(),
            };
            if !self.current_ports.contains_key(&key) {
                let per_sender = self
                    .current_ports
                    .keys()
                    .filter(|known| known.sender == key.sender)
                    .count();
                if per_sender >= MAX_PORTS_PER_SENDER {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                }
                if self.current_ports.len() >= MAX_TRACKED_PORTS {
                    let oldest = self
                        .current_ports
                        .iter()
                        .min_by_key(|(_, port)| time_key(&port.last_seen))
                        .map(|(key, _)| key.clone());
                    if let Some(oldest) = oldest {
                        self.current_ports.remove(&oldest);
                        self.acknowledged_ports.remove(&oldest);
                        self.dropped = self.dropped.saturating_add(1);
                    }
                }
            }
            let current = self
                .current_ports
                .entry(key)
                .or_insert_with(|| CurrentPort {
                    fact: fact.clone(),
                    last_seen: fact.observed_at.clone(),
                });
            if !is_after(&fact.observed_at, &current.last_seen) {
                return;
            }
            current.last_seen.clone_from(&fact.observed_at);
            if fact.withdrawn == Some(true) {
                current.fact.withdrawn = Some(true);
                current.fact.observed_at = fact.observed_at;
                current.fact.set.clear();
            } else {
                current.fact.withdrawn = None;
                current.fact.observed_at = fact.observed_at;
                current.fact.set.extend(fact.set);
            }
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn freeze(&mut self, policy: &PassivePolicy, from: &str, to: &str) -> Option<FrozenBatch> {
        if self.window.is_empty()
            || parse_time(from)
                .zip(parse_time(to))
                .is_none_or(|(from, to)| from >= to)
        {
            return None;
        }
        let mut senders: Vec<Sender> = self
            .window
            .iter()
            .map(|(key, seen)| Sender {
                addresses: seen
                    .addresses
                    .iter()
                    .map(|(address, observed_at)| AddressClaim {
                        address: address.clone(),
                        observed_at: observed_at.clone(),
                    })
                    .collect(),
                mac: key.mac.clone(),
                ports: Vec::new(),
                protocols: seen.protocols.iter().cloned().collect(),
                segment: key.segment.clone(),
                seen_at: seen.seen_at.clone(),
            })
            .collect();
        let sender_indexes: BTreeMap<_, _> = senders
            .iter()
            .enumerate()
            .map(|(index, sender)| {
                (
                    SenderKey {
                        mac: sender.mac.clone(),
                        segment: sender.segment.clone(),
                    },
                    index,
                )
            })
            .collect();
        let mut updates = BTreeMap::new();
        for (key, current) in &self.current_ports {
            let Some(&index) = sender_indexes.get(&key.sender) else {
                continue;
            };
            let previous = self.acknowledged_ports.get(key);
            let changed: Map<String, Value> = current
                .fact
                .set
                .iter()
                .filter(|(field, value)| {
                    previous.is_none_or(|old| old.fact.set.get(*field) != Some(*value))
                })
                .map(|(field, value)| (field.clone(), value.clone()))
                .collect();
            let withdrawal_changed = current.fact.withdrawn == Some(true)
                && previous.is_none_or(|old| old.fact.withdrawn != Some(true));
            let restore_changed = current.fact.withdrawn.is_none()
                && previous.is_some_and(|old| old.fact.withdrawn == Some(true));
            if changed.is_empty() && !withdrawal_changed && !restore_changed {
                continue;
            }
            let fact = PortFact {
                source: current.fact.source.clone(),
                chassis: current.fact.chassis.clone(),
                port: current.fact.port.clone(),
                observed_at: current.fact.observed_at.clone(),
                set: changed,
                withdrawn: withdrawal_changed.then_some(true),
            };
            senders[index].ports.push(fact);
            updates.insert(key.clone(), current.clone());
        }
        self.window.clear();
        let mut batch = Batch {
            version: 1,
            batch_id: uuid::Uuid::new_v4().to_string(),
            configuration_id: policy.configuration_id.clone(),
            generation: policy.generation.clone(),
            interface: policy.interface.clone(),
            from: from.to_owned(),
            to: to.to_owned(),
            senders,
        };
        self.dropped = self.dropped.saturating_add(trim_batch(&mut batch) as u64);
        let kept_keys: BTreeSet<_> = batch
            .senders
            .iter()
            .flat_map(|sender| {
                sender.ports.iter().map(move |fact| PortKey {
                    sender: SenderKey {
                        mac: sender.mac.clone(),
                        segment: sender.segment.clone(),
                    },
                    source: fact.source.clone(),
                    chassis_type: fact.chassis.r#type.clone(),
                    chassis_value: fact.chassis.value.clone(),
                    port_type: fact.port.r#type.clone(),
                    port_value: fact.port.value.clone(),
                })
            })
            .collect();
        updates.retain(|key, _| kept_keys.contains(key));
        Some(FrozenBatch { batch, updates })
    }

    pub fn acknowledge(&mut self, frozen: FrozenBatch) {
        for (key, current) in frozen.updates {
            let previous = self
                .acknowledged_ports
                .entry(key)
                .or_insert_with(|| CurrentPort {
                    fact: current.fact.clone(),
                    last_seen: current.last_seen.clone(),
                });
            previous.fact.set.extend(current.fact.set);
            previous.fact.withdrawn = current.fact.withdrawn;
            previous.fact.observed_at = current.fact.observed_at;
            previous.last_seen = current.last_seen;
        }
    }

    pub fn discard_window(&mut self) {
        self.dropped = self.dropped.saturating_add(self.window.len() as u64);
        self.window.clear();
        self.current_ports.clear();
        self.acknowledged_ports.clear();
    }
}

pub struct FrozenBatch {
    pub batch: Batch,
    updates: BTreeMap<PortKey, CurrentPort>,
}

fn trim_batch(batch: &mut Batch) -> usize {
    let mut encoded = serde_json::to_vec(batch).unwrap_or_default();
    let mut dropped = 0;
    while encoded.len() > MAX_BATCH_BYTES {
        let oldest_port = batch
            .senders
            .iter()
            .enumerate()
            .flat_map(|(sender_index, sender)| {
                sender
                    .ports
                    .iter()
                    .enumerate()
                    .map(move |(port_index, fact)| {
                        (time_key(&fact.observed_at), sender_index, port_index)
                    })
            })
            .min_by_key(|entry| entry.0);
        if let Some((_, sender_index, port_index)) = oldest_port {
            batch.senders[sender_index].ports.remove(port_index);
        } else if let Some((sender_index, address_index, _)) = batch
            .senders
            .iter()
            .enumerate()
            .flat_map(|(sender_index, sender)| {
                sender
                    .addresses
                    .iter()
                    .enumerate()
                    .map(move |(address_index, claim)| {
                        (sender_index, address_index, time_key(&claim.observed_at))
                    })
            })
            .min_by_key(|entry| entry.2)
        {
            batch.senders[sender_index].addresses.remove(address_index);
        } else {
            break;
        }
        dropped += 1;
        encoded = serde_json::to_vec(batch).unwrap_or_default();
    }
    dropped
}

pub fn parse_frame(
    frame: &[u8],
    policy: &PassivePolicy,
    local_mac: &str,
    attached_ranges: &[String],
) -> Option<Observation> {
    parse_frame_at(frame, policy, local_mac, attached_ranges, &crate::now())
}

pub fn parse_frame_at(
    frame: &[u8],
    policy: &PassivePolicy,
    local_mac: &str,
    attached_ranges: &[String],
    observed_at: &str,
) -> Option<Observation> {
    if frame.len() < 14 || crate::contract::mac_bytes(local_mac)? == frame[6..12] {
        return None;
    }
    let source = frame.get(6..12)?;
    if source[0] & 1 != 0 || source == [0; 6] || source == [0xff; 6] {
        return None;
    }
    let mac = crate::contract::format_mac(source);
    let (ethertype, offset, vlans) = ethernet_payload(frame)?;
    let segment = match vlans.as_slice() {
        [] => "untagged".to_owned(),
        tags => format!(
            "vlan:{}",
            tags.iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join("/")
        ),
    };
    let (protocol, address, port) = match ethertype {
        0x0806 if policy.allows("arp") => {
            let claim = parse_arp(frame, offset, source, policy, attached_ranges)?;
            ("arp", claim, None)
        }
        0x88cc if policy.allows("lldp") => {
            let Some(fact) = parse_lldp(frame, offset, observed_at) else {
                return None;
            };
            ("lldp", None, Some(fact))
        }
        0x8892 if policy.allows("profinet-dcp") => {
            let Some((address, fact)) =
                parse_dcp(frame, offset, &mac, observed_at, policy, attached_ranges)
            else {
                return None;
            };
            ("profinet-dcp", address, fact)
        }
        length if length <= 1500 && policy.allows("cdp") => {
            let Some(fact) = parse_cdp(frame, offset, observed_at) else {
                return None;
            };
            ("cdp", None, Some(fact))
        }
        _ => return None,
    };
    Some(Observation {
        mac,
        segment,
        protocol: protocol.into(),
        observed_at: observed_at.into(),
        address,
        port,
    })
}

fn ethernet_payload(frame: &[u8]) -> Option<(u16, usize, Vec<u16>)> {
    let mut offset = 12;
    let mut ethertype = u16::from_be_bytes(frame.get(offset..offset + 2)?.try_into().ok()?);
    let mut vlans = Vec::new();
    for _ in 0..2 {
        if !matches!(ethertype, 0x8100 | 0x88a8) {
            break;
        }
        let tci = u16::from_be_bytes(frame.get(offset + 2..offset + 4)?.try_into().ok()?);
        vlans.push(tci & 0x0fff);
        offset += 4;
        ethertype = u16::from_be_bytes(frame.get(offset..offset + 2)?.try_into().ok()?);
    }
    if matches!(ethertype, 0x8100 | 0x88a8) {
        return None;
    }
    Some((ethertype, offset + 2, vlans))
}

fn parse_arp(
    frame: &[u8],
    offset: usize,
    ethernet_source: &[u8],
    policy: &PassivePolicy,
    attached_ranges: &[String],
) -> Option<Option<String>> {
    let arp = frame.get(offset..offset + 28)?;
    if arp[..8] != [0, 1, 8, 0, 6, 4, 0, 1] && arp[..8] != [0, 1, 8, 0, 6, 4, 0, 2] {
        return None;
    }
    if &arp[8..14] != ethernet_source {
        return None;
    }
    let address = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
    Some(eligible_address(address, policy, attached_ranges).then(|| address.to_string()))
}

fn parse_lldp(frame: &[u8], offset: usize, observed_at: &str) -> Option<PortFact> {
    if !matches!(
        frame.get(..6)?,
        [1, 0x80, 0xc2, 0, 0, 0] | [1, 0x80, 0xc2, 0, 0, 3] | [1, 0x80, 0xc2, 0, 0, 0x0e]
    ) {
        return None;
    }
    let mut offset = offset;
    let mut mandatory = 1;
    let mut chassis = None;
    let mut port = None;
    let mut ttl = None;
    let mut set = Map::new();
    let mut ended = false;
    for _ in 0..64 {
        let header = u16::from_be_bytes(frame.get(offset..offset + 2)?.try_into().ok()?);
        offset += 2;
        let kind = (header >> 9) as u8;
        let length = usize::from(header & 0x1ff);
        let value = frame.get(offset..offset + length)?;
        offset += length;
        if kind == 0 {
            if length != 0 || mandatory != 4 {
                return None;
            }
            ended = true;
            break;
        }
        if mandatory < 4 {
            if kind != mandatory {
                return None;
            }
            mandatory += 1;
        } else if kind <= 3 {
            return None;
        }
        match kind {
            1 | 2 => {
                let (&subtype, id) = value.split_first()?;
                if !(1..=7).contains(&subtype) || id.is_empty() {
                    return None;
                }
                if (kind == 1 && subtype == 4 || kind == 2 && subtype == 3) && id.len() != 6 {
                    return None;
                }
                let text = std::str::from_utf8(id)
                    .ok()
                    .filter(|text| safe_text(text, MAX_TEXT));
                let value = text.map(str::to_owned).unwrap_or_else(|| hex(id));
                if value.len() > MAX_TEXT {
                    return None;
                }
                let id = TypedId {
                    r#type: lldp_id_type(kind, subtype).into(),
                    value,
                };
                if kind == 1 {
                    chassis = Some(id);
                } else {
                    port = Some(id);
                }
            }
            3 if value.len() == 2 => ttl = Some(u16::from_be_bytes(value.try_into().ok()?)),
            3 => return None,
            4 | 5 | 6 => {
                let name = match kind {
                    4 => "portDescription",
                    5 => "systemName",
                    _ => "systemDescription",
                };
                if let Ok(text) = std::str::from_utf8(value)
                    && safe_text(text, MAX_TEXT)
                    && !text.trim().is_empty()
                {
                    set.insert(name.into(), json!(text.trim()));
                }
            }
            7 if value.len() == 4 => {
                set.insert(
                    "capabilities".into(),
                    json!({"supported": u16::from_be_bytes([value[0], value[1]]),
                           "enabled": u16::from_be_bytes([value[2], value[3]])}),
                );
            }
            7 => return None,
            127 if value.len() >= 6 && value[..3] == [0, 0x80, 0xc2] && value[3] == 1 => {
                set.insert(
                    "portVlanId".into(),
                    json!(u16::from_be_bytes([value[4], value[5]]) & 0x0fff),
                );
            }
            _ => {}
        }
    }
    if !ended {
        return None;
    }
    let ttl = ttl?;
    let withdrawn = ttl == 0;
    if serde_json::to_vec(&set).ok()?.len() > MAX_FACT_BYTES {
        return None;
    }
    Some(PortFact {
        source: "lldp".into(),
        chassis: chassis?,
        port: port?,
        observed_at: observed_at.into(),
        set,
        withdrawn: withdrawn.then_some(true),
    })
}

fn lldp_id_type(kind: u8, subtype: u8) -> &'static str {
    match (kind, subtype) {
        (1, 1) => "chassis-component",
        (1, 2) => "interface-alias",
        (1, 3) => "port-component",
        (1, 4) => "mac",
        (1, 5) => "network-address",
        (1, 6) => "interface-name",
        (1, 7) => "local",
        (2, 1) => "interface-alias",
        (2, 2) => "port-component",
        (2, 3) => "mac",
        (2, 4) => "network-address",
        (2, 5) => "interface-name",
        _ => "local",
    }
}

fn parse_cdp(frame: &[u8], mut offset: usize, observed_at: &str) -> Option<PortFact> {
    if frame.get(..6)? != [1, 0, 0x0c, 0xcc, 0xcc, 0xcc] {
        return None;
    }
    let mut vlans = 0;
    for _ in 0..2 {
        if matches!(frame.get(offset..offset + 2)?, [0x81, 0] | [0x88, 0xa8]) {
            offset += 4;
            vlans += 1;
        } else {
            break;
        }
    }
    let length = usize::from(u16::from_be_bytes(
        frame.get(offset - 2..offset)?.try_into().ok()?,
    ));
    if !(12..=1500).contains(&length) || vlans > 2 {
        return None;
    }
    let payload = frame.get(offset..offset + length)?;
    if payload.get(..8)? != [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0] {
        return None;
    }
    let cdp = &payload[8..];
    if cdp.len() < 4 || !matches!(cdp[0], 1 | 2) || !valid_cdp_checksum(cdp) {
        return None;
    }
    let ttl = cdp[1];
    let mut device = None;
    let mut port_id = None;
    let mut set = Map::new();
    let mut cursor = 4;
    for _ in 0..64 {
        if cursor == cdp.len() {
            break;
        }
        let kind = u16::from_be_bytes(cdp.get(cursor..cursor + 2)?.try_into().ok()?);
        let length = usize::from(u16::from_be_bytes(
            cdp.get(cursor + 2..cursor + 4)?.try_into().ok()?,
        ));
        if length < 4 {
            return None;
        }
        let value = cdp.get(cursor + 4..cursor + length)?;
        match kind {
            1 | 3 | 5 | 6 | 20 => {
                let text = std::str::from_utf8(value).ok()?.trim_end_matches('\0');
                if !safe_text(text, MAX_TEXT) || text.trim().is_empty() {
                    return None;
                }
                match kind {
                    1 if device.replace(text.trim().to_owned()).is_none() => {}
                    1 => return None,
                    3 if port_id.replace(text.trim().to_owned()).is_none() => {}
                    3 => return None,
                    5 => {
                        set.insert("softwareDescription".into(), json!(text.trim()));
                    }
                    6 => {
                        set.insert("platform".into(), json!(text.trim()));
                    }
                    20 => {
                        set.insert("systemName".into(), json!(text.trim()));
                    }
                    _ => {}
                }
            }
            4 if value.len() == 4 => {
                set.insert(
                    "capabilities".into(),
                    json!(u32::from_be_bytes(value.try_into().ok()?)),
                );
            }
            10 if value.len() == 2 => {
                set.insert(
                    "nativeVlan".into(),
                    json!(u16::from_be_bytes(value.try_into().ok()?)),
                );
            }
            11 if value.len() == 1 && value[0] <= 1 => {
                set.insert(
                    "duplex".into(),
                    json!(if value[0] == 1 { "full" } else { "half" }),
                );
            }
            16 if value.len() == 2 => {
                set.insert(
                    "powerConsumption".into(),
                    json!(u16::from_be_bytes(value.try_into().ok()?)),
                );
            }
            17 if value.len() == 4 => {
                set.insert(
                    "maximumFrameSize".into(),
                    json!(u32::from_be_bytes(value.try_into().ok()?)),
                );
            }
            _ => {}
        }
        cursor += length;
    }
    if cursor != cdp.len() || serde_json::to_vec(&set).ok()?.len() > MAX_FACT_BYTES {
        return None;
    }
    Some(PortFact {
        source: "cdp".into(),
        chassis: TypedId {
            r#type: "cdp-device-id".into(),
            value: device?,
        },
        port: TypedId {
            r#type: "cdp-port-id".into(),
            value: port_id?,
        },
        observed_at: observed_at.into(),
        set,
        withdrawn: (ttl == 0).then_some(true),
    })
}

fn valid_cdp_checksum(packet: &[u8]) -> bool {
    let mut sum = packet.chunks(2).fold(0_u32, |sum, pair| {
        sum + u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))
    });
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn parse_dcp(
    frame: &[u8],
    offset: usize,
    mac: &str,
    observed_at: &str,
    policy: &PassivePolicy,
    attached_ranges: &[String],
) -> Option<(Option<String>, Option<PortFact>)> {
    let header = frame.get(offset..offset + 12)?;
    if !matches!(header, [0xfe, 0xff, 0x03 | 0x05 | 0x06, 0x01, ..]) || header[8..10] != [0, 0] {
        return None;
    }
    let length = usize::from(u16::from_be_bytes(header[10..12].try_into().ok()?));
    if length > 1400 {
        return None;
    }
    let end = offset.checked_add(12)?.checked_add(length)?;
    let data = frame.get(offset + 12..end)?;
    let mut cursor = 0;
    let mut set = Map::new();
    let mut address = None;
    while cursor < data.len() {
        let header = data.get(cursor..cursor + 4)?;
        let option = header[0];
        let suboption = header[1];
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let padded = length.checked_add(length % 2)?;
        cursor += 4;
        let value = data.get(cursor..cursor + length)?;
        if cursor.checked_add(padded)? > data.len() {
            return None;
        }
        let has_info = matches!(option, 1 | 2 | 3 | 6 | 7);
        if has_info && length < 2 {
            return None;
        }
        let block_info = if has_info {
            u16::from_be_bytes([value[0], value[1]])
        } else {
            0
        };
        let payload = if has_info { &value[2..] } else { value };
        match (option, suboption) {
            (1, 2 | 3) if payload.len() >= 12 => {
                let ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let mask = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
                let gateway = Ipv4Addr::new(payload[8], payload[9], payload[10], payload[11]);
                let conflict = block_info & 0x80 != 0;
                set.insert("ipAddress".into(), json!(ip.to_string()));
                set.insert("networkMask".into(), json!(mask.to_string()));
                set.insert("gatewayAddress".into(), json!(gateway.to_string()));
                set.insert("ipConflict".into(), json!(conflict));
                if option == 1 && suboption == 3 && payload.len() >= 28 {
                    set.insert(
                        "dnsServers".into(),
                        json!(
                            payload[12..28]
                                .chunks_exact(4)
                                .map(|octets| {
                                    Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])
                                        .to_string()
                                })
                                .collect::<Vec<_>>()
                        ),
                    );
                }
                if !conflict && eligible_address(ip, policy, attached_ranges) {
                    address = Some(ip.to_string());
                }
            }
            (1, 2 | 3) => return None,
            (2, 1 | 2 | 6) => {
                let text = std::str::from_utf8(payload).ok()?.trim_end_matches('\0');
                if !safe_text(text, MAX_TEXT) || text.trim().is_empty() {
                    return None;
                }
                let name = match suboption {
                    1 => "model",
                    2 => "stationName",
                    _ => "aliasName",
                };
                set.insert(name.into(), json!(text.trim()));
            }
            (2, 3) if payload.len() >= 4 => {
                set.insert(
                    "vendorId".into(),
                    json!(u16::from_be_bytes([payload[0], payload[1]])),
                );
                set.insert(
                    "deviceId".into(),
                    json!(u16::from_be_bytes([payload[2], payload[3]])),
                );
            }
            (2, 3) => return None,
            (2, 4) if !payload.is_empty() => {
                set.insert("deviceRole".into(), json!(payload[0]));
            }
            (2, 5) if payload.len() % 2 == 0 => {
                set.insert(
                    "deviceOptions".into(),
                    json!(
                        payload
                            .chunks_exact(2)
                            .map(|pair| json!({"option":pair[0],"suboption":pair[1]}))
                            .collect::<Vec<_>>()
                    ),
                );
            }
            (2, 7) if payload.len() >= 2 => {
                set.insert(
                    "deviceInstance".into(),
                    json!(u16::from_be_bytes([payload[0], payload[1]])),
                );
            }
            _ => {}
        }
        cursor += padded;
    }
    if serde_json::to_vec(&set).ok()?.len() > MAX_FACT_BYTES {
        return None;
    }
    let fact = (!set.is_empty()).then(|| PortFact {
        source: "profinet-dcp".into(),
        chassis: TypedId {
            r#type: "mac".into(),
            value: mac.into(),
        },
        port: TypedId {
            r#type: "dcp-device".into(),
            value: "device".into(),
        },
        observed_at: observed_at.into(),
        set,
        withdrawn: None,
    });
    Some((address, fact))
}

fn eligible_address(address: Ipv4Addr, policy: &PassivePolicy, attached_ranges: &[String]) -> bool {
    !address.is_unspecified()
        && !address.is_broadcast()
        && !address.is_multicast()
        && policy
            .ranges
            .iter()
            .any(|range| in_ipv4_range(address, range))
        && attached_ranges
            .iter()
            .any(|range| in_ipv4_range(address, range))
}

fn in_ipv4_range(address: Ipv4Addr, range: &str) -> bool {
    let Some((network, prefix)) = parse_ipv4_range(range) else {
        return false;
    };
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(address) & mask) == (u32::from(network) & mask)
}

fn parse_ipv4_range(range: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = range.split_once('/').unwrap_or((range, "32"));
    let address = address.parse().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    (prefix <= 32).then_some((address, prefix))
}

fn safe_text(text: &str, max: usize) -> bool {
    text.len() <= max && !text.chars().any(char::is_control)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

fn parse_time(input: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(input, &Rfc3339).ok()
}

fn time_key(input: &str) -> OffsetDateTime {
    parse_time(input).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn is_after(left: &str, right: &str) -> bool {
    parse_time(left)
        .zip(parse_time(right))
        .is_some_and(|(left, right)| left > right)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> PassivePolicy {
        PassivePolicy {
            configuration_id: "config".into(),
            expires_at: (OffsetDateTime::now_utc() + time::Duration::minutes(5))
                .format(&Rfc3339)
                .unwrap(),
            generation: "a".repeat(64),
            interface: "eth0".into(),
            adapter_mac: Some("02:00:00:00:00:01".into()),
            interval_minutes: 60,
            protocols: Protocols {
                arp: true,
                cdp: true,
                io_link: false,
                lldp: true,
                profinet: true,
            },
            ranges: vec!["192.0.2.0/24".into()],
            version: 1,
        }
    }

    fn time(offset: i64) -> String {
        (OffsetDateTime::now_utc() + time::Duration::seconds(offset))
            .format(&Rfc3339)
            .unwrap()
    }

    fn fact(value: u64, observed_at: String) -> PortFact {
        PortFact {
            source: "lldp".into(),
            chassis: TypedId {
                r#type: "mac".into(),
                value: "02:00:00:00:00:02".into(),
            },
            port: TypedId {
                r#type: "interface-name".into(),
                value: "port-3".into(),
            },
            observed_at,
            set: Map::from_iter([("portVlanId".into(), json!(value))]),
            withdrawn: None,
        }
    }

    fn observation(value: u64, seen: String) -> Observation {
        Observation {
            mac: "02:00:00:00:00:02".into(),
            segment: "untagged".into(),
            protocol: "lldp".into(),
            observed_at: seen.clone(),
            address: None,
            port: Some(fact(value, seen)),
        }
    }

    fn ethernet(destination: [u8; 6], source: [u8; 6], kind: u16) -> Vec<u8> {
        let mut frame = Vec::from(destination);
        frame.extend(source);
        frame.extend(kind.to_be_bytes());
        frame
    }

    fn lldp_frame() -> Vec<u8> {
        let mut frame = ethernet([1, 0x80, 0xc2, 0, 0, 0x0e], [2, 0, 0, 0, 0, 2], 0x88cc);
        for (kind, value) in [
            (1_u16, &[4, 2, 0, 0, 0, 0, 2][..]),
            (2, b"\x05port-3"),
            (3, &[0, 120]),
            (127, &[0, 0x80, 0xc2, 1, 0, 32]),
            (0, &[]),
        ] {
            frame.extend(((kind << 9) | value.len() as u16).to_be_bytes());
            frame.extend(value);
        }
        frame
    }

    fn cdp_frame() -> Vec<u8> {
        let mut cdp = vec![2, 180, 0, 0];
        for (kind, value) in [
            (1_u16, b"switch-1".as_slice()),
            (3, b"Gi1/1"),
            (10, &[0, 32]),
        ] {
            cdp.extend(kind.to_be_bytes());
            cdp.extend(u16::try_from(value.len() + 4).unwrap().to_be_bytes());
            cdp.extend(value);
        }
        let mut sum = cdp.chunks(2).fold(0_u32, |sum, pair| {
            sum + u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))
        });
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        cdp[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let mut frame = ethernet(
            [1, 0, 0x0c, 0xcc, 0xcc, 0xcc],
            [2, 0, 0, 0, 0, 2],
            u16::try_from(cdp.len() + 8).unwrap(),
        );
        frame.extend([0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0]);
        frame.extend(cdp);
        frame
    }

    fn dcp_frame() -> Vec<u8> {
        let mut data = Vec::new();
        let station = b"station-1";
        data.extend([2, 2]);
        data.extend(u16::try_from(station.len() + 2).unwrap().to_be_bytes());
        data.extend([0, 0]);
        data.extend(station);
        if station.len() % 2 == 1 {
            data.push(0);
        }
        data.extend([2, 3, 0, 6, 0, 0, 0x00, 0x2a, 0x01, 0x02]);
        let mut frame = ethernet([1, 0x0e, 0xcf, 0, 0, 0], [2, 0, 0, 0, 0, 2], 0x8892);
        frame.extend([0xfe, 0xff, 5, 1]);
        frame.extend([0, 0, 0, 1, 0, 0]);
        frame.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        frame.extend(data);
        frame
    }

    fn arp_frame(sender: [u8; 6], address: [u8; 4]) -> Vec<u8> {
        let mut frame = ethernet([0xff; 6], sender, 0x0806);
        frame.extend([0, 1, 8, 0, 6, 4, 0, 1]);
        frame.extend(sender);
        frame.extend(address);
        frame.extend([0; 10]);
        frame
    }

    #[test]
    fn policy_rejects_expired_or_malformed_scope() {
        let mut value = policy();
        value.validate().unwrap();
        value.generation = "x".into();
        assert!(value.validate().is_err());
        let mut value = policy();
        value.expires_at = time(-60);
        assert_eq!(value.validate(), Err("passive policy expired"));
    }

    #[test]
    fn vlan_reversal_is_retained_while_an_earlier_batch_is_unacknowledged() {
        let mut accumulator = Accumulator::default();
        let first = time(-5);
        accumulator.observe(observation(10, first.clone()));
        let a = accumulator.freeze(&policy(), &time(-6), &time(-4)).unwrap();
        accumulator.acknowledge(a);

        accumulator.observe(observation(20, time(-3)));
        let pending_20 = accumulator.freeze(&policy(), &time(-4), &time(-2)).unwrap();
        accumulator.observe(observation(10, time(-1)));
        accumulator.acknowledge(pending_20);

        let reversal = accumulator.freeze(&policy(), &time(-2), &time(0)).unwrap();
        assert_eq!(reversal.batch.senders[0].ports[0].set["portVlanId"], 10);
    }

    #[test]
    fn identical_advertisements_advance_sender_presence_without_repeating_port_facts() {
        let mut accumulator = Accumulator::default();
        accumulator.observe(observation(10, time(-4)));
        let first = accumulator.freeze(&policy(), &time(-5), &time(-3)).unwrap();
        accumulator.acknowledge(first);
        accumulator.observe(observation(10, time(-2)));
        let second = accumulator.freeze(&policy(), &time(-3), &time(-1)).unwrap();
        assert!(second.batch.senders[0].ports.is_empty());
        assert_eq!(second.batch.senders.len(), 1);
    }

    #[test]
    fn empty_window_is_skipped_and_frame_parsers_reject_truncation() {
        let mut accumulator = Accumulator::default();
        assert!(accumulator.freeze(&policy(), &time(-2), &time(0)).is_none());
        let frame = [0_u8; 20];
        assert!(parse_frame(&frame, &policy(), "02:00:00:00:00:01", &[]).is_none());
        assert!(parse_arp(&[0; 28], 0, &[2, 0, 0, 0, 0, 2], &policy(), &[]).is_none());
    }

    #[test]
    fn arp_activity_requires_matching_ethernet_and_arp_sender_macs_and_both_scopes() {
        let frame = arp_frame([2, 0, 0, 0, 0, 2], [192, 0, 2, 8]);
        let parsed = parse_frame(
            &frame,
            &policy(),
            "02:00:00:00:00:01",
            &["192.0.2.0/24".into()],
        )
        .unwrap();
        assert_eq!(parsed.protocol, "arp");
        assert_eq!(parsed.address.as_deref(), Some("192.0.2.8"));

        let mut spoofed = frame;
        spoofed[22] = 4;
        assert!(
            parse_frame(
                &spoofed,
                &policy(),
                "02:00:00:00:00:01",
                &["192.0.2.0/24".into()]
            )
            .is_none()
        );
    }

    #[test]
    fn lldp_cdp_and_dcp_extract_only_bounded_advertised_facts() {
        let frame = lldp_frame();
        assert!(matches!(
            frame.get(..6).unwrap(),
            [1, 0x80, 0xc2, 0, 0, 0x0e]
        ));
        assert_eq!(ethernet_payload(&frame).unwrap().0, 0x88cc);
        assert!(parse_lldp(&frame, 14, &time(0)).is_some());
        let lldp = parse_frame(&frame, &policy(), "02:00:00:00:00:01", &[]).unwrap();
        assert_eq!(lldp.port.unwrap().set["portVlanId"], 32);

        let cdp = parse_frame(&cdp_frame(), &policy(), "02:00:00:00:00:01", &[]).unwrap();
        assert_eq!(cdp.protocol, "cdp");
        assert_eq!(cdp.port.unwrap().set["nativeVlan"], 32);

        let frame = dcp_frame();
        assert_eq!(ethernet_payload(&frame).unwrap().0, 0x8892);
        assert!(parse_dcp(&frame, 14, "02:00:00:00:00:02", &time(0), &policy(), &[]).is_some());
        let dcp = parse_frame(&frame, &policy(), "02:00:00:00:00:01", &[]).unwrap();
        assert_eq!(dcp.protocol, "profinet-dcp");
        assert_eq!(dcp.port.unwrap().set["stationName"], "station-1");
    }

    #[test]
    fn malformed_protocol_frames_are_rejected_without_retaining_partial_facts() {
        for frame in [lldp_frame(), cdp_frame(), dcp_frame()] {
            for end in 0..frame.len() {
                assert!(
                    parse_frame(
                        &frame[..end],
                        &policy(),
                        "02:00:00:00:00:01",
                        &["192.0.2.0/24".into()]
                    )
                    .is_none(),
                    "accepted truncated frame at byte {end}"
                );
            }
        }
    }

    #[test]
    fn immutable_frozen_body_does_not_change_when_the_next_window_changes() {
        let mut accumulator = Accumulator::default();
        accumulator.observe(observation(20, time(-4)));
        let frozen = accumulator.freeze(&policy(), &time(-5), &time(-3)).unwrap();
        let bytes = serde_json::to_vec(&frozen.batch).unwrap();
        accumulator.observe(observation(10, time(-2)));
        assert_eq!(serde_json::to_vec(&frozen.batch).unwrap(), bytes);
    }

    #[test]
    fn packet_scope_and_self_filter_prevent_unscoped_address_claims() {
        assert!(eligible_address(
            "192.0.2.8".parse().unwrap(),
            &policy(),
            &["192.0.2.0/24".into()]
        ));
        assert!(!eligible_address(
            "198.51.100.8".parse().unwrap(),
            &policy(),
            &["198.51.100.0/24".into()]
        ));
    }
}
