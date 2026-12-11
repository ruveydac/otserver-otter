use crate::contract::{Device, NetworkInterface, Observation, Source, mac_bytes, normalize_mac};
use crate::profinet::CaptureInterface;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use uuid::Uuid;

const MAX_TEXT_LEN: usize = 256;

#[derive(Clone, Debug, Default)]
pub struct SelfReportOutput {
    pub device: Option<Device>,
    pub unresolved: Option<Observation>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HostFacts {
    hostname: Option<String>,
    fqdn: Option<String>,
    operating_system: Option<String>,
    operating_system_version: Option<String>,
    operating_system_vendor: Option<String>,
    kernel_version: Option<String>,
    architecture: String,
    vendor: Option<String>,
    model: Option<String>,
    product_family: Option<String>,
    part_number: Option<String>,
    serial_number: Option<String>,
    hardware_version: Option<String>,
    firmware_version: Option<String>,
    bios_vendor: Option<String>,
    bios_date: Option<String>,
    board_vendor: Option<String>,
    board_name: Option<String>,
    board_version: Option<String>,
    chassis_vendor: Option<String>,
    chassis_type: Option<String>,
    product_uuid: Option<String>,
    hypervisor: Option<String>,
    local_time_zone: Option<String>,
    cpu_model: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AdapterFacts {
    name: String,
    friendly_name: String,
    description: String,
    mac_address: Option<String>,
    ip_addresses: Vec<String>,
    ipv4_netmask: Option<String>,
    gateway_address: Option<String>,
    oper_status: Option<String>,
    speed: Option<u64>,
    mtu: Option<u64>,
    is_loopback: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SmbiosFacts {
    bios_vendor: Option<String>,
    bios_version: Option<String>,
    bios_date: Option<String>,
    system_vendor: Option<String>,
    system_model: Option<String>,
    system_version: Option<String>,
    system_serial: Option<String>,
    system_uuid: Option<String>,
    system_sku: Option<String>,
    system_family: Option<String>,
    board_vendor: Option<String>,
    board_name: Option<String>,
    board_version: Option<String>,
    board_serial: Option<String>,
    chassis_vendor: Option<String>,
    chassis_type: Option<String>,
    chassis_serial: Option<String>,
}

pub fn collect(
    selected_interface: &str,
    selected_source_mac: &str,
    capture_interfaces: &[CaptureInterface],
) -> SelfReportOutput {
    let host = collect_host_facts();
    let adapters = collect_adapters(capture_interfaces);
    build_output(
        &host,
        &adapters,
        selected_interface,
        selected_source_mac,
        &crate::now(),
    )
}

fn build_output(
    host: &HostFacts,
    adapters: &[AdapterFacts],
    selected_interface: &str,
    selected_source_mac: &str,
    observed_at: &str,
) -> SelfReportOutput {
    let non_loopback: Vec<&AdapterFacts> = adapters
        .iter()
        .filter(|adapter| !adapter.is_loopback)
        .collect();
    let primary = select_primary_adapter(&non_loopback, selected_interface);

    let primary_mac = primary
        .and_then(|adapter| adapter.mac_address.as_deref())
        .and_then(valid_unicast_mac)
        .or_else(|| valid_unicast_mac(selected_source_mac))
        .or_else(|| {
            non_loopback
                .iter()
                .find_map(|adapter| adapter.mac_address.as_deref().and_then(valid_unicast_mac))
        });

    let primary_ip = primary
        .and_then(|adapter| first_ipv4(&adapter.ip_addresses))
        .or_else(|| {
            non_loopback
                .iter()
                .find_map(|adapter| first_ipv4(&adapter.ip_addresses))
        });
    let primary_netmask = primary
        .and_then(|adapter| adapter.ipv4_netmask.clone())
        .or_else(|| {
            non_loopback
                .iter()
                .find_map(|adapter| adapter.ipv4_netmask.clone())
        });
    let primary_gateway = primary
        .and_then(|adapter| adapter.gateway_address.clone())
        .or_else(|| {
            non_loopback
                .iter()
                .find_map(|adapter| adapter.gateway_address.clone())
        });
    let adapter_vendor = primary_mac
        .as_deref()
        .and_then(|mac| oui_data::lookup(mac).map(|entry| entry.organization().to_owned()));

    let mut fields = BTreeMap::new();
    fields.insert("protocols".into(), json!(["self-report"]));
    fields.insert("status".into(), json!("online"));
    fields.insert("lastSeen".into(), json!(observed_at));

    if let Some(mac) = &primary_mac {
        fields.insert("macAddress".into(), json!(mac));
    }
    if let Some(ip) = &primary_ip {
        fields.insert("ipAddress".into(), json!(ip));
    }
    if let Some(mask) = &primary_netmask {
        fields.insert("networkMask".into(), json!(mask));
    }
    if let Some(gateway) = &primary_gateway {
        fields.insert("gatewayAddress".into(), json!(gateway));
    }
    if let Some(hostname) = &host.hostname {
        fields.insert("name".into(), json!(hostname));
        fields.insert("hostname".into(), json!(hostname));
    }
    if let Some(summary) = host_summary(host) {
        fields.insert("description".into(), json!(summary));
    }
    insert_opt_field(&mut fields, "vendor", host.vendor.as_deref());
    insert_opt_field(&mut fields, "model", host.model.as_deref());
    insert_opt_field(&mut fields, "productFamily", host.product_family.as_deref());
    insert_opt_field(&mut fields, "partNumber", host.part_number.as_deref());
    insert_opt_field(&mut fields, "serialNumber", host.serial_number.as_deref());
    insert_opt_field(
        &mut fields,
        "hardwareVersion",
        host.hardware_version.as_deref(),
    );
    insert_opt_field(
        &mut fields,
        "firmwareVersion",
        host.firmware_version.as_deref(),
    );
    if let Some(os) = &host.operating_system {
        fields.insert("operatingSystem".into(), json!(os));
        fields.insert("osAccuracy".into(), json!(100));
    }
    insert_opt_field(
        &mut fields,
        "operatingSystemVersion",
        host.operating_system_version.as_deref(),
    );
    insert_opt_field(
        &mut fields,
        "operatingSystemVendor",
        host.operating_system_vendor.as_deref(),
    );
    insert_opt_field(
        &mut fields,
        "networkAdapterVendor",
        adapter_vendor.as_deref(),
    );
    insert_opt_field(&mut fields, "hypervisor", host.hypervisor.as_deref());
    insert_opt_field(
        &mut fields,
        "localTimeZone",
        host.local_time_zone.as_deref(),
    );

    let mut raw = Map::new();
    raw.insert("observationId".into(), json!(Uuid::new_v4().to_string()));
    if let Some(mac) = &primary_mac {
        raw.insert(
            "subject".into(),
            json!({ "kind": "device", "macAddress": mac }),
        );
    } else if let Some(ip) = &primary_ip {
        raw.insert(
            "subject".into(),
            json!({ "kind": "endpoint", "ipAddress": ip }),
        );
    }
    raw.insert("architecture".into(), json!(host.architecture));
    raw.insert("adapterCount".into(), json!(non_loopback.len()));
    insert_opt_raw(&mut raw, "fqdn", host.fqdn.as_deref());
    insert_opt_raw(&mut raw, "kernelVersion", host.kernel_version.as_deref());
    insert_opt_raw(&mut raw, "cpuModel", host.cpu_model.as_deref());
    insert_opt_raw(&mut raw, "productUuid", host.product_uuid.as_deref());
    insert_opt_raw(&mut raw, "biosVendor", host.bios_vendor.as_deref());
    insert_opt_raw(&mut raw, "biosDate", host.bios_date.as_deref());
    insert_opt_raw(&mut raw, "boardVendor", host.board_vendor.as_deref());
    insert_opt_raw(&mut raw, "boardName", host.board_name.as_deref());
    insert_opt_raw(&mut raw, "boardVersion", host.board_version.as_deref());
    insert_opt_raw(&mut raw, "chassisVendor", host.chassis_vendor.as_deref());
    insert_opt_raw(&mut raw, "chassisType", host.chassis_type.as_deref());

    let observation = Observation {
        source: Source::SelfReport,
        observed_at: observed_at.to_owned(),
        ip_address: primary_ip,
        mac_address: primary_mac.clone(),
        fields,
        raw: Value::Object(raw),
        warnings: Vec::new(),
    };

    let Some(mac_address) = primary_mac else {
        return SelfReportOutput {
            device: None,
            unresolved: Some(observation),
            warnings: vec![
                "Self-report could not find a non-loopback unicast MAC address; recorded host observation as unresolved."
                    .into(),
            ],
        };
    };

    let mut mac_addresses = BTreeSet::new();
    mac_addresses.insert(mac_address.clone());
    for adapter in &non_loopback {
        if let Some(mac) = adapter.mac_address.as_deref().and_then(valid_unicast_mac) {
            mac_addresses.insert(mac);
        }
    }

    let mut ip_addresses = BTreeSet::new();
    for adapter in &non_loopback {
        for ip in &adapter.ip_addresses {
            ip_addresses.insert(ip.clone());
        }
    }

    let interfaces = non_loopback
        .iter()
        .map(|adapter| adapter_to_network_interface(adapter))
        .collect();

    SelfReportOutput {
        device: Some(Device {
            mac_address,
            mac_addresses: mac_addresses.into_iter().collect(),
            ip_addresses: ip_addresses.into_iter().collect(),
            observations: vec![observation],
            interfaces,
            ports: Vec::new(),
        }),
        unresolved: None,
        warnings: Vec::new(),
    }
}

fn adapter_to_network_interface(adapter: &AdapterFacts) -> NetworkInterface {
    let mut raw = Map::new();
    if !adapter.friendly_name.is_empty() && adapter.friendly_name != adapter.name {
        raw.insert("friendlyName".into(), json!(adapter.friendly_name));
    }
    if let Some(mac) = &adapter.mac_address
        && let Some(entry) = oui_data::lookup(mac)
    {
        raw.insert("ouiVendor".into(), json!(entry.organization()));
    }
    if let Some(mask) = &adapter.ipv4_netmask {
        raw.insert("networkMask".into(), json!(mask));
    }
    if let Some(gw) = &adapter.gateway_address {
        raw.insert("gatewayAddress".into(), json!(gw));
    }
    let description = if !adapter.description.is_empty() && adapter.description != adapter.name {
        Some(adapter.description.clone())
    } else if !adapter.friendly_name.is_empty() && adapter.friendly_name != adapter.name {
        Some(adapter.friendly_name.clone())
    } else {
        None
    };

    NetworkInterface {
        key: format!("self-report:{}", adapter.name),
        source: Source::SelfReport.label().into(),
        name: Some(adapter.name.clone()),
        description,
        mac_address: adapter.mac_address.clone(),
        ip_addresses: adapter.ip_addresses.clone(),
        admin_status: None,
        oper_status: adapter.oper_status.clone(),
        speed: adapter.speed,
        mtu: adapter.mtu,
        raw: if raw.is_empty() {
            Value::Null
        } else {
            Value::Object(raw)
        },
    }
}

fn select_primary_adapter<'a>(
    non_loopback: &[&'a AdapterFacts],
    selected_interface: &str,
) -> Option<&'a AdapterFacts> {
    if !selected_interface.is_empty()
        && let Some(matched) = non_loopback.iter().copied().find(|adapter| {
            adapter.name == selected_interface
                || adapter.friendly_name == selected_interface
                || (cfg!(windows)
                    && (adapter.name.eq_ignore_ascii_case(selected_interface)
                        || adapter
                            .friendly_name
                            .eq_ignore_ascii_case(selected_interface)))
        })
        && matched
            .mac_address
            .as_deref()
            .and_then(valid_unicast_mac)
            .is_some()
    {
        return Some(matched);
    }

    non_loopback
        .iter()
        .copied()
        .find(|adapter| {
            adapter
                .mac_address
                .as_deref()
                .and_then(valid_unicast_mac)
                .is_some()
                && adapter.oper_status.as_deref() == Some("up")
                && first_ipv4(&adapter.ip_addresses).is_some()
        })
        .or_else(|| {
            non_loopback.iter().copied().find(|adapter| {
                adapter
                    .mac_address
                    .as_deref()
                    .and_then(valid_unicast_mac)
                    .is_some()
                    && !adapter.ip_addresses.is_empty()
            })
        })
        .or_else(|| {
            non_loopback.iter().copied().find(|adapter| {
                adapter
                    .mac_address
                    .as_deref()
                    .and_then(valid_unicast_mac)
                    .is_some()
            })
        })
}

fn first_ipv4(addresses: &[String]) -> Option<String> {
    addresses
        .iter()
        .find(|addr| addr.parse::<Ipv4Addr>().is_ok())
        .cloned()
}

fn valid_unicast_mac(value: &str) -> Option<String> {
    let normalized = normalize_mac(value)?;
    let bytes = mac_bytes(&normalized)?;
    if bytes == [0; 6] || bytes == [0xff; 6] || (bytes[0] & 0x01) != 0 {
        return None;
    }
    Some(normalized)
}

fn host_summary(host: &HostFacts) -> Option<String> {
    let hw = match (&host.vendor, &host.model) {
        (Some(v), Some(m)) => {
            if m.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) {
                Some(m.clone())
            } else {
                Some(format!("{v} {m}"))
            }
        }
        (None, Some(m)) => Some(m.clone()),
        (Some(v), None) => Some(v.clone()),
        (None, None) => None,
    };
    let summary = match (hw, &host.operating_system) {
        (Some(hw), Some(os)) => format!("{hw} — {os} ({})", host.architecture),
        (None, Some(os)) => format!("{os} ({})", host.architecture),
        (Some(hw), None) => format!("{hw} ({})", host.architecture),
        (None, None) => format!("Otter scanner host ({})", host.architecture),
    };
    clean_text(&summary)
}

fn insert_opt_field(fields: &mut BTreeMap<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value.and_then(clean_text) {
        fields.insert(key.into(), json!(value));
    }
}

fn insert_opt_raw(raw: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value.and_then(clean_text) {
        raw.insert(key.into(), json!(value));
    }
}

fn clean_text(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .trim_matches('\0')
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT_LEN)
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn clean_hardware_field(raw: &str) -> Option<String> {
    let text = clean_text(raw)?;
    if is_placeholder_hardware_value(&text) {
        return None;
    }
    Some(text)
}

fn is_placeholder_hardware_value(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "" | "to be filled by o.e.m."
            | "to be filled by oem"
            | "default string"
            | "system product name"
            | "system manufacturer"
            | "system serial number"
            | "system version"
            | "chassis serial number"
            | "chassis manufacture"
            | "chassis manufacturer"
            | "base board product"
            | "base board manufacturer"
            | "base board serial number"
            | "board serial number"
            | "not specified"
            | "not applicable"
            | "not available"
            | "unknown"
            | "none"
            | "n/a"
            | "na"
            | "oem"
            | "standard pc"
            | "0123456789"
            | "1234567890"
            | "0000000000"
            | "all zero"
            | "invalid"
            | "empty"
    ) {
        return true;
    }
    let alnum: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    !alnum.is_empty()
        && (alnum.bytes().all(|b| b == b'0')
            || alnum.bytes().all(|b| b == b'f')
            || alnum.bytes().all(|b| b == b'x'))
}

fn prefix_len_to_netmask(prefix: u8) -> Option<String> {
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Some(Ipv4Addr::from(mask).to_string())
}

fn format_utc_offset(offset: time::UtcOffset) -> String {
    let total_minutes = offset.whole_minutes();
    if total_minutes == 0 {
        return "UTC".into();
    }
    let sign = if total_minutes < 0 { '-' } else { '+' };
    let abs = total_minutes.abs();
    format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60)
}

fn detect_hypervisor(
    candidates: &[Option<&str>],
    linux_sys_hypervisor: Option<&str>,
) -> Option<String> {
    if let Some(sys_hv) = linux_sys_hypervisor.and_then(clean_text) {
        let lower = sys_hv.to_ascii_lowercase();
        if lower.contains("xen") {
            return Some("Xen".into());
        }
        if lower.contains("kvm") {
            return Some("KVM".into());
        }
        if lower.contains("hyperv") || lower.contains("microsoft") {
            return Some("Hyper-V".into());
        }
        if lower.contains("vmware") {
            return Some("VMware".into());
        }
        return Some(sys_hv);
    }

    let has_microsoft = candidates
        .iter()
        .flatten()
        .any(|c| c.to_ascii_lowercase().contains("microsoft"));
    for candidate in candidates.iter().flatten() {
        let lower = candidate.to_ascii_lowercase();
        if lower.contains("vmware") {
            return Some("VMware".into());
        }
        if lower.contains("virtualbox") || lower.contains("innotek") || lower == "vbox" {
            return Some("VirtualBox".into());
        }
        if (has_microsoft && lower.contains("virtual")) || lower.contains("hyper-v") {
            return Some("Hyper-V".into());
        }
        if lower.contains("kvm") {
            return Some("KVM".into());
        }
        if lower.contains("qemu") {
            return Some("QEMU".into());
        }
        if lower.contains("xen") {
            return Some("Xen".into());
        }
        if lower.contains("parallels") {
            return Some("Parallels".into());
        }
        if lower.contains("bochs") {
            return Some("Bochs".into());
        }
        if lower.contains("proxmox") {
            return Some("Proxmox".into());
        }
        if lower.contains("bhyve") {
            return Some("bhyve".into());
        }
        if lower.contains("nutanix") || lower.contains("ahv") {
            return Some("Nutanix AHV".into());
        }
    }
    None
}

#[allow(dead_code)]
fn parse_smbios_table(raw: &[u8]) -> SmbiosFacts {
    let mut facts = SmbiosFacts::default();
    let mut pos = 0;
    while pos + 4 <= raw.len() {
        let handle_type = raw[pos];
        let length = raw[pos + 1] as usize;
        if length < 4 || pos + length > raw.len() {
            break;
        }
        let formatted = &raw[pos..pos + length];
        let strings_start = pos + length;
        let (strings, next_pos) = read_smbios_strings(raw, strings_start);
        match handle_type {
            0 => {
                // Type 0: BIOS Information
                facts.bios_vendor = smbios_string(formatted, 4, &strings);
                facts.bios_version = smbios_string(formatted, 5, &strings);
                facts.bios_date = smbios_string(formatted, 8, &strings);
            }
            1 => {
                // Type 1: System Information
                facts.system_vendor = smbios_string(formatted, 4, &strings);
                facts.system_model = smbios_string(formatted, 5, &strings);
                facts.system_version = smbios_string(formatted, 6, &strings);
                facts.system_serial = smbios_string(formatted, 7, &strings);
                if formatted.len() >= 24 {
                    facts.system_uuid = format_smbios_uuid(&formatted[8..24]);
                }
                facts.system_sku = smbios_string(formatted, 25, &strings);
                facts.system_family = smbios_string(formatted, 26, &strings);
            }
            2 => {
                // Type 2: Baseboard Information
                facts.board_vendor = smbios_string(formatted, 4, &strings);
                facts.board_name = smbios_string(formatted, 5, &strings);
                facts.board_version = smbios_string(formatted, 6, &strings);
                facts.board_serial = smbios_string(formatted, 7, &strings);
            }
            3 => {
                // Type 3: System Enclosure or Chassis
                facts.chassis_vendor = smbios_string(formatted, 4, &strings);
                if let Some(&code) = formatted.get(5) {
                    facts.chassis_type = smbios_chassis_type(code & 0x7f).map(str::to_owned);
                }
                facts.chassis_serial = smbios_string(formatted, 7, &strings);
            }
            127 => break, // End-of-table
            _ => {}
        }
        pos = next_pos;
    }
    facts
}

fn read_smbios_strings(raw: &[u8], start: usize) -> (Vec<String>, usize) {
    let mut strings = Vec::new();
    let mut cursor = start;
    if cursor + 1 < raw.len() && raw[cursor] == 0 && raw[cursor + 1] == 0 {
        return (strings, cursor + 2);
    }
    while cursor < raw.len() {
        let mut end = cursor;
        while end < raw.len() && raw[end] != 0 {
            end += 1;
        }
        if end == cursor {
            return (strings, (end + 1).min(raw.len()));
        }
        if let Ok(text) = std::str::from_utf8(&raw[cursor..end]) {
            strings.push(text.to_owned());
        } else {
            strings.push(String::from_utf8_lossy(&raw[cursor..end]).into_owned());
        }
        cursor = end + 1;
        if cursor < raw.len() && raw[cursor] == 0 {
            return (strings, cursor + 1);
        }
    }
    (strings, raw.len())
}

fn smbios_string(formatted: &[u8], offset: usize, strings: &[String]) -> Option<String> {
    let index = *formatted.get(offset)? as usize;
    if index == 0 {
        return None;
    }
    strings
        .get(index - 1)
        .and_then(|value| clean_hardware_field(value))
}

fn format_smbios_uuid(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 {
        return None;
    }
    if bytes.iter().all(|&b| b == 0) || bytes.iter().all(|&b| b == 0xff) {
        return None;
    }
    // SMBIOS 2.6+ encodes the first three UUID fields little-endian.
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

fn smbios_chassis_type(code: u8) -> Option<&'static str> {
    match code {
        1 => Some("Other"),
        3 => Some("Desktop"),
        4 => Some("Low Profile Desktop"),
        5 => Some("Pizza Box"),
        6 => Some("Mini Tower"),
        7 => Some("Tower"),
        8 => Some("Portable"),
        9 => Some("Laptop"),
        10 => Some("Notebook"),
        11 => Some("Hand Held"),
        12 => Some("Docking Station"),
        13 => Some("All in One"),
        14 => Some("Sub Notebook"),
        15 => Some("Space-saving"),
        16 => Some("Lunch Box"),
        17 => Some("Main Server Chassis"),
        18 => Some("Expansion Chassis"),
        19 => Some("SubChassis"),
        20 => Some("Bus Expansion Chassis"),
        21 => Some("Peripheral Chassis"),
        22 => Some("RAID Chassis"),
        23 => Some("Rack Mount Chassis"),
        24 => Some("Sealed-case PC"),
        30 => Some("Tablet"),
        31 => Some("Convertible"),
        32 => Some("Detachable"),
        33 => Some("IoT Gateway"),
        34 => Some("Embedded PC"),
        35 => Some("Mini PC"),
        36 => Some("Stick PC"),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::CStr;
    use std::path::Path;

    pub(super) fn collect_host_facts() -> HostFacts {
        let mut facts = HostFacts {
            architecture: std::env::consts::ARCH.into(),
            ..HostFacts::default()
        };

        let (uname_sysname, uname_release, uname_machine) = read_uname();
        if let Some(machine) = uname_machine {
            facts.architecture = machine;
        }
        facts.kernel_version = uname_release.clone();

        let (hostname, fqdn) = read_linux_hostname();
        facts.hostname = hostname;
        facts.fqdn = fqdn;

        if let Ok(os_release) = std::fs::read_to_string("/etc/os-release") {
            let parsed = parse_os_release(&os_release, uname_sysname.as_deref());
            facts.operating_system = parsed.operating_system;
            facts.operating_system_vendor = parsed.operating_system_vendor;
            let version = match (parsed.version_id, &facts.kernel_version) {
                (Some(ver), Some(kernel)) => Some(format!("{ver} (kernel {kernel})")),
                (Some(ver), None) => Some(ver),
                (None, Some(kernel)) => Some(format!("kernel {kernel}")),
                (None, None) => None,
            };
            facts.operating_system_version = version;
        } else {
            facts.operating_system = uname_sysname;
            facts.operating_system_version = facts
                .kernel_version
                .as_ref()
                .map(|kernel| format!("kernel {kernel}"));
        }

        // DMI sysfs (world-readable except root-only serial/UUID on most distros)
        facts.vendor = read_dmi("sys_vendor");
        facts.model = read_dmi("product_name").or_else(|| read_devicetree("model"));
        facts.hardware_version = read_dmi("product_version");
        facts.product_family = read_dmi("product_family");
        facts.part_number = read_dmi("product_sku");
        facts.serial_number = read_dmi("product_serial")
            .or_else(|| read_dmi("board_serial"))
            .or_else(|| read_dmi("chassis_serial"))
            .or_else(|| read_devicetree("serial-number"));
        facts.product_uuid = read_dmi("product_uuid");
        facts.bios_vendor = read_dmi("bios_vendor");
        facts.firmware_version = read_dmi("bios_version");
        facts.bios_date = read_dmi("bios_date");
        facts.board_vendor = read_dmi("board_vendor");
        facts.board_name = read_dmi("board_name");
        facts.board_version = read_dmi("board_version");
        facts.chassis_vendor = read_dmi("chassis_vendor");
        facts.chassis_type = read_dmi("chassis_type")
            .and_then(|raw| raw.parse::<u8>().ok())
            .and_then(smbios_chassis_type)
            .map(str::to_owned);

        if facts.vendor.is_none() {
            facts.vendor = facts
                .board_vendor
                .clone()
                .or_else(|| facts.chassis_vendor.clone());
        }
        if facts.model.is_none() {
            facts.model = facts.board_name.clone();
        }
        if facts.hardware_version.is_none() {
            facts.hardware_version = facts.board_version.clone();
        }

        let sys_hv = std::fs::read_to_string("/sys/hypervisor/type").ok();
        facts.hypervisor = detect_hypervisor(
            &[
                facts.vendor.as_deref(),
                facts.model.as_deref(),
                facts.product_family.as_deref(),
                facts.bios_vendor.as_deref(),
                facts.board_vendor.as_deref(),
                facts.board_name.as_deref(),
                facts.chassis_vendor.as_deref(),
            ],
            sys_hv.as_deref(),
        );
        facts.local_time_zone = read_linux_timezone();
        if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
            facts.cpu_model = parse_proc_cpuinfo(&cpuinfo);
        }
        facts
    }

    pub(super) fn collect_adapters(capture_interfaces: &[CaptureInterface]) -> Vec<AdapterFacts> {
        let gateways = std::fs::read_to_string("/proc/net/route")
            .ok()
            .map(|text| parse_proc_net_route(&text))
            .unwrap_or_default();

        capture_interfaces
            .iter()
            .map(|iface| {
                let sys_path = Path::new("/sys/class/net").join(&iface.name);
                let iface_type = std::fs::read_to_string(sys_path.join("type"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok());
                let is_loopback = iface.name == "lo" || iface_type == Some(772);
                let oper_status = std::fs::read_to_string(sys_path.join("operstate"))
                    .ok()
                    .and_then(|s| clean_text(&s))
                    .map(|s| s.to_ascii_lowercase())
                    .filter(|s| s != "unknown");
                let mtu = std::fs::read_to_string(sys_path.join("mtu"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                let speed = std::fs::read_to_string(sys_path.join("speed"))
                    .ok()
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .and_then(|mbps| {
                        u64::try_from(mbps)
                            .ok()
                            .filter(|&mbps| mbps > 0)
                            .and_then(|mbps| mbps.checked_mul(1_000_000))
                    });

                let mut ip_addresses = Vec::new();
                let mut mac_address = None;
                for addr in &iface.addresses {
                    if let Some(mac) = valid_unicast_mac(addr) {
                        mac_address.get_or_insert(mac);
                    } else if let Ok(ip) = addr.parse::<IpAddr>()
                        && !ip.is_loopback()
                    {
                        ip_addresses.push(ip.to_string());
                    }
                }
                let ipv4_netmask = crate::profinet::interface_ipv4_prefixes(&iface.name)
                    .ok()
                    .and_then(|prefixes| {
                        prefixes
                            .first()
                            .and_then(|cidr| cidr.split_once('/'))
                            .and_then(|(_, bits)| bits.parse::<u8>().ok())
                            .and_then(prefix_len_to_netmask)
                    });

                AdapterFacts {
                    name: iface.name.clone(),
                    friendly_name: iface.friendly_name.clone(),
                    description: iface.description.clone(),
                    mac_address,
                    ip_addresses,
                    ipv4_netmask,
                    gateway_address: gateways.get(&iface.name).cloned(),
                    oper_status,
                    speed,
                    mtu,
                    is_loopback,
                }
            })
            .collect()
    }

    fn read_dmi(file: &str) -> Option<String> {
        let path = Path::new("/sys/class/dmi/id").join(file);
        std::fs::read_to_string(path)
            .ok()
            .and_then(|value| clean_hardware_field(&value))
    }

    fn read_devicetree(file: &str) -> Option<String> {
        let path = Path::new("/proc/device-tree").join(file);
        std::fs::read(path)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|value| clean_hardware_field(&value))
    }

    fn read_uname() -> (Option<String>, Option<String>, Option<String>) {
        // SAFETY: utsname is plain old data initialized by libc::uname.
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut uts) } != 0 {
            return (None, None, None);
        }
        let sysname = cstr_array(&uts.sysname);
        let release = cstr_array(&uts.release);
        let machine = cstr_array(&uts.machine);
        (sysname, release, machine)
    }

    fn cstr_array(buf: &[libc::c_char]) -> Option<String> {
        let bytes: Vec<u8> = buf
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        std::str::from_utf8(&bytes).ok().and_then(clean_text)
    }

    fn read_linux_hostname() -> (Option<String>, Option<String>) {
        let mut buf = [0_u8; 256];
        let raw_host = if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
            buf[buf.len() - 1] = 0;
            CStr::from_bytes_until_nul(&buf)
                .ok()
                .and_then(|c| c.to_str().ok())
                .and_then(clean_text)
        } else {
            None
        }
        .or_else(|| {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .and_then(|s| clean_text(&s))
        })
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .and_then(|s| clean_text(&s))
        });

        let Some(host) = raw_host else {
            return (None, None);
        };
        let mut domain_buf = [0_u8; 256];
        let domain = if unsafe {
            libc::getdomainname(domain_buf.as_mut_ptr().cast(), domain_buf.len())
        } == 0
        {
            domain_buf[domain_buf.len() - 1] = 0;
            CStr::from_bytes_until_nul(&domain_buf)
                .ok()
                .and_then(|c| c.to_str().ok())
                .and_then(clean_text)
                .filter(|d| d != "(none)")
        } else {
            None
        };

        if let Some((short, _)) = host.split_once('.') {
            (clean_text(short), Some(host))
        } else if let Some(domain) = domain {
            let fqdn = format!("{host}.{domain}");
            (Some(host), Some(fqdn))
        } else {
            (Some(host), None)
        }
    }

    fn read_linux_timezone() -> Option<String> {
        if let Ok(target) = std::fs::read_link("/etc/localtime")
            && let Some(zone) = timezone_from_localtime_target(&target)
        {
            return Some(zone);
        }
        if let Ok(tz) = std::env::var("TZ")
            && let Some(zone) = clean_text(&tz)
            && !zone.starts_with(':')
        {
            return Some(zone);
        }
        time::UtcOffset::current_local_offset()
            .ok()
            .map(format_utc_offset)
    }

    pub(super) fn timezone_from_localtime_target(target: &Path) -> Option<String> {
        let text = target.to_string_lossy();
        let zone = text.split("zoneinfo/").nth(1)?;
        clean_text(zone)
    }

    pub(super) struct OsReleaseFacts {
        pub operating_system: Option<String>,
        pub operating_system_vendor: Option<String>,
        pub version_id: Option<String>,
    }

    pub(super) fn parse_os_release(content: &str, fallback_os: Option<&str>) -> OsReleaseFacts {
        let mut values = HashMap::<&str, String>::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, val)) = line.split_once('=')
                && let Some(cleaned) = clean_text(val.trim_matches(['"', '\'']))
            {
                values.insert(key.trim(), cleaned);
            }
        }

        let pretty = values.get("PRETTY_NAME").cloned();
        let name = values.get("NAME").cloned();
        let version_id = values.get("VERSION_ID").cloned();
        let id = values.get("ID").map(|s| s.to_ascii_lowercase());

        let operating_system = pretty
            .or_else(|| match (&name, &version_id) {
                (Some(n), Some(v)) => Some(format!("{n} {v}")),
                (Some(n), None) => Some(n.clone()),
                (None, _) => fallback_os.map(str::to_owned),
            })
            .and_then(|s| clean_text(&s));

        let operating_system_vendor = match id.as_deref() {
            Some("ubuntu") => Some("Canonical".into()),
            Some("debian") => Some("Debian".into()),
            Some("rhel" | "fedora" | "centos" | "rocky" | "almalinux") => Some("Red Hat".into()),
            Some("sles" | "sled" | "opensuse" | "opensuse-leap" | "opensuse-tumbleweed") => {
                Some("SUSE".into())
            }
            Some("alpine") => Some("Alpine Linux".into()),
            Some("arch") => Some("Arch Linux".into()),
            Some("raspbian") => Some("Raspberry Pi".into()),
            _ => name,
        };

        OsReleaseFacts {
            operating_system,
            operating_system_vendor,
            version_id,
        }
    }

    pub(super) fn parse_proc_net_route(content: &str) -> BTreeMap<String, String> {
        let mut gateways = BTreeMap::new();
        for line in content.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let Some(iface) = cols.next() else { continue };
            let Some(dest) = cols.next() else { continue };
            let Some(gw) = cols.next() else { continue };
            if dest == "00000000"
                && let Ok(val) = u32::from_str_radix(gw, 16)
            {
                let ip = Ipv4Addr::from(val.to_ne_bytes());
                if !ip.is_unspecified() {
                    gateways.entry(iface.to_owned()).or_insert(ip.to_string());
                }
            }
        }
        gateways
    }

    pub(super) fn parse_proc_cpuinfo(content: &str) -> Option<String> {
        for key in ["model name", "Model", "Hardware", "Processor"] {
            for line in content.lines() {
                if let Some((lhs, rhs)) = line.split_once(':')
                    && lhs.trim().eq_ignore_ascii_case(key)
                    && let Some(val) = clean_text(rhs)
                {
                    return Some(val);
                }
            }
        }
        None
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::CStr;
    use std::net::Ipv6Addr;
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN};
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
    };
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsFullyQualified, ComputerNameDnsHostname, GetComputerNameExW,
        GetNativeSystemInfo, GetSystemFirmwareTable, OSVERSIONINFOW, PROCESSOR_ARCHITECTURE_AMD64,
        PROCESSOR_ARCHITECTURE_ARM, PROCESSOR_ARCHITECTURE_ARM64, PROCESSOR_ARCHITECTURE_INTEL,
        SYSTEM_INFO,
    };

    pub(super) fn collect_host_facts() -> HostFacts {
        let mut facts = HostFacts {
            architecture: windows_architecture(),
            hostname: computer_name(ComputerNameDnsHostname).or_else(|| {
                std::env::var("COMPUTERNAME")
                    .ok()
                    .and_then(|s| clean_text(&s))
            }),
            fqdn: computer_name(ComputerNameDnsFullyQualified),
            operating_system_vendor: Some("Microsoft".into()),
            ..HostFacts::default()
        };
        if facts.fqdn.as_deref() == facts.hostname.as_deref() {
            facts.fqdn = None;
        }

        populate_windows_os(&mut facts);

        let smbios = read_windows_smbios().unwrap_or_default();
        facts.vendor = smbios.system_vendor.or_else(|| {
            read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer")
                .and_then(|s| clean_hardware_field(&s))
        });
        facts.model = smbios.system_model.or_else(|| {
            read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName")
                .and_then(|s| clean_hardware_field(&s))
        });
        facts.hardware_version = smbios
            .system_version
            .or(smbios.board_version.clone())
            .or_else(|| {
                read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemVersion")
                    .and_then(|s| clean_hardware_field(&s))
            });
        facts.product_family = smbios.system_family.or_else(|| {
            read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemFamily")
                .and_then(|s| clean_hardware_field(&s))
        });
        facts.part_number = smbios.system_sku.or_else(|| {
            read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemSKU")
                .and_then(|s| clean_hardware_field(&s))
        });
        facts.serial_number = smbios
            .system_serial
            .or(smbios.board_serial.clone())
            .or(smbios.chassis_serial.clone());
        facts.product_uuid = smbios.system_uuid;
        facts.bios_vendor = smbios.bios_vendor.or_else(|| {
            read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVendor")
                .and_then(|s| clean_hardware_field(&s))
        });
        facts.firmware_version = smbios.bios_version.or_else(|| {
            read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVersion")
                .and_then(|s| clean_hardware_field(&s))
        });
        facts.bios_date = smbios.bios_date;
        facts.board_vendor = smbios.board_vendor.or_else(|| {
            read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardManufacturer")
                .and_then(|s| clean_hardware_field(&s))
        });
        facts.board_name = smbios.board_name.or_else(|| {
            read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardProduct")
                .and_then(|s| clean_hardware_field(&s))
        });
        facts.board_version = smbios.board_version;
        facts.chassis_vendor = smbios.chassis_vendor;
        facts.chassis_type = smbios.chassis_type;

        if facts.vendor.is_none() {
            facts.vendor = facts
                .board_vendor
                .clone()
                .or_else(|| facts.chassis_vendor.clone());
        }
        if facts.model.is_none() {
            facts.model = facts.board_name.clone();
        }

        facts.hypervisor = detect_hypervisor(
            &[
                facts.vendor.as_deref(),
                facts.model.as_deref(),
                facts.product_family.as_deref(),
                facts.bios_vendor.as_deref(),
                facts.board_vendor.as_deref(),
                facts.board_name.as_deref(),
                facts.chassis_vendor.as_deref(),
            ],
            None,
        );
        facts.local_time_zone = read_reg_sz(
            r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
            "TimeZoneKeyName",
        )
        .and_then(|s| clean_text(&s))
        .or_else(|| {
            time::UtcOffset::current_local_offset()
                .ok()
                .map(format_utc_offset)
        });
        facts.cpu_model = read_reg_sz(
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        )
        .and_then(|s| clean_text(&s));
        facts
    }

    pub(super) fn collect_adapters(capture_interfaces: &[CaptureInterface]) -> Vec<AdapterFacts> {
        let mut size = 16_384_u32;
        let mut buffer = vec![0_u8; size as usize];
        let mut status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW && size > 0 {
            buffer.resize(size as usize, 0);
            status = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    GAA_FLAG_INCLUDE_GATEWAYS,
                    std::ptr::null_mut(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
        }
        if status != 0 {
            return capture_interfaces
                .iter()
                .map(|iface| AdapterFacts {
                    name: iface.name.clone(),
                    friendly_name: iface.friendly_name.clone(),
                    description: iface.description.clone(),
                    mac_address: iface
                        .addresses
                        .iter()
                        .find_map(|addr| valid_unicast_mac(addr)),
                    ip_addresses: iface
                        .addresses
                        .iter()
                        .filter_map(|addr| addr.parse::<IpAddr>().ok())
                        .filter(|ip| !ip.is_loopback())
                        .map(|ip| ip.to_string())
                        .collect(),
                    ..AdapterFacts::default()
                })
                .collect();
        }

        let mut result = Vec::new();
        let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !current.is_null() {
            // SAFETY: current points to a valid IP_ADAPTER_ADDRESSES_LH node inside `buffer`.
            let adapter = unsafe { &*current };
            let name = unsafe { CStr::from_ptr(adapter.AdapterName.cast()) }
                .to_string_lossy()
                .into_owned();
            let friendly_name =
                wide_ptr_to_string(adapter.FriendlyName).unwrap_or_else(|| name.clone());
            let description =
                wide_ptr_to_string(adapter.Description).unwrap_or_else(|| friendly_name.clone());
            let mac_address = (adapter.PhysicalAddressLength == 6)
                .then(|| crate::contract::format_mac(&adapter.PhysicalAddress[..6]))
                .and_then(|mac| valid_unicast_mac(&mac));

            let mut ip_addresses = Vec::new();
            let mut ipv4_netmask = None;
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                let item = unsafe { &*unicast };
                if !item.Address.lpSockaddr.is_null() {
                    let family = unsafe { (*item.Address.lpSockaddr).sa_family as u32 };
                    if family == AF_INET as u32 {
                        let sockaddr = unsafe { &*(item.Address.lpSockaddr.cast::<SOCKADDR_IN>()) };
                        let ip =
                            Ipv4Addr::from(u32::from_be(unsafe { sockaddr.sin_addr.S_un.S_addr }));
                        if !ip.is_loopback() {
                            ip_addresses.push(ip.to_string());
                            if ipv4_netmask.is_none() && item.OnLinkPrefixLength <= 32 {
                                ipv4_netmask = prefix_len_to_netmask(item.OnLinkPrefixLength);
                            }
                        }
                    } else if family == AF_INET6 as u32 {
                        let sockaddr =
                            unsafe {
                                &*(item.Address.lpSockaddr
                                .cast::<windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6>())
                            };
                        let ip = Ipv6Addr::from(unsafe { sockaddr.sin6_addr.u.Byte });
                        if !ip.is_loopback() {
                            ip_addresses.push(ip.to_string());
                        }
                    }
                }
                unicast = item.Next;
            }

            let mut gateway_address = None;
            let mut gw = adapter.FirstGatewayAddress;
            while !gw.is_null() {
                let item = unsafe { &*gw };
                if !item.Address.lpSockaddr.is_null()
                    && unsafe { (*item.Address.lpSockaddr).sa_family as u32 } == AF_INET as u32
                {
                    let sockaddr = unsafe { &*(item.Address.lpSockaddr.cast::<SOCKADDR_IN>()) };
                    let ip = Ipv4Addr::from(u32::from_be(unsafe { sockaddr.sin_addr.S_un.S_addr }));
                    if !ip.is_unspecified() {
                        gateway_address = Some(ip.to_string());
                        break;
                    }
                }
                gw = item.Next;
            }

            let is_loopback = adapter.IfType == 24;
            let oper_status = Some(if adapter.OperStatus == IfOperStatusUp {
                "up".into()
            } else {
                "down".into()
            });
            let mtu = (adapter.Mtu > 0 && adapter.Mtu < u32::MAX).then_some(u64::from(adapter.Mtu));
            let speed = (adapter.TransmitLinkSpeed > 0 && adapter.TransmitLinkSpeed < u64::MAX)
                .then_some(adapter.TransmitLinkSpeed);

            result.push(AdapterFacts {
                name,
                friendly_name,
                description,
                mac_address,
                ip_addresses,
                ipv4_netmask,
                gateway_address,
                oper_status,
                speed,
                mtu,
                is_loopback,
            });
            current = adapter.Next;
        }
        result
    }

    fn windows_architecture() -> String {
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe { GetNativeSystemInfo(&mut info) };
        let arch = unsafe { info.Anonymous.Anonymous.wProcessorArchitecture };
        match arch {
            PROCESSOR_ARCHITECTURE_AMD64 => "x86_64".into(),
            PROCESSOR_ARCHITECTURE_ARM64 => "aarch64".into(),
            PROCESSOR_ARCHITECTURE_INTEL => "x86".into(),
            PROCESSOR_ARCHITECTURE_ARM => "arm".into(),
            _ => std::env::consts::ARCH.into(),
        }
    }

    fn populate_windows_os(facts: &mut HostFacts) {
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn RtlGetVersion(version: *mut OSVERSIONINFOW) -> i32;
        }

        let mut version = OSVERSIONINFOW {
            dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
            dwMajorVersion: 0,
            dwMinorVersion: 0,
            dwBuildNumber: 0,
            dwPlatformId: 0,
            szCSDVersion: [0; 128],
        };
        let rtl_ok = unsafe { RtlGetVersion(&mut version) } == 0;
        let product_name = read_reg_sz(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "ProductName",
        );
        let display_version = read_reg_sz(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "DisplayVersion",
        );
        let ubr = read_reg_dword(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR");

        if rtl_ok {
            let kernel = match ubr {
                Some(ubr) => format!(
                    "{}.{}.{}.{}",
                    version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber, ubr
                ),
                None => format!(
                    "{}.{}.{}",
                    version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber
                ),
            };
            facts.kernel_version = Some(kernel.clone());
            facts.operating_system_version = Some(match &display_version {
                Some(dv) => format!("{kernel} ({dv})"),
                None => kernel,
            });
            // Registry ProductName still reports "Windows 10 ..." on Windows 11 builds >= 22000.
            let base_name = product_name.map(|name| {
                if version.dwMajorVersion == 10 && version.dwBuildNumber >= 22000 {
                    name.replacen("Windows 10", "Windows 11", 1)
                } else {
                    name
                }
            });
            facts.operating_system = match (base_name, &display_version) {
                (Some(name), Some(dv)) => Some(format!("{name} {dv}")),
                (Some(name), None) => Some(name),
                (None, _) => Some(format!(
                    "Windows {}.{}.{}",
                    version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber
                )),
            };
        } else {
            facts.operating_system = product_name.or_else(|| Some("Windows".into()));
            facts.operating_system_version = display_version;
        }
    }

    fn computer_name(name_type: i32) -> Option<String> {
        let mut size = 0_u32;
        unsafe { GetComputerNameExW(name_type, std::ptr::null_mut(), &mut size) };
        if size == 0 {
            return None;
        }
        let mut buf = vec![0_u16; size as usize];
        if unsafe { GetComputerNameExW(name_type, buf.as_mut_ptr(), &mut size) } == 0 {
            return None;
        }
        let text = String::from_utf16_lossy(&buf[..size as usize]);
        clean_text(&text)
    }

    fn read_windows_smbios() -> Option<SmbiosFacts> {
        let sig = u32::from_be_bytes(*b"RSMB");
        let needed = unsafe { GetSystemFirmwareTable(sig, 0, std::ptr::null_mut(), 0) };
        if needed <= 8 {
            return None;
        }
        let mut buf = vec![0_u8; needed as usize];
        let written = unsafe { GetSystemFirmwareTable(sig, 0, buf.as_mut_ptr(), needed) };
        if written <= 8 || written as usize > buf.len() {
            return None;
        }
        // RawSMBIOSData header is 8 bytes: Used20CallingMethod, SMBIOSMajorVersion,
        // SMBIOSMinorVersion, DmiRevision, Length (u32 LE).
        Some(parse_smbios_table(&buf[8..written as usize]))
    }

    fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        clean_text(&String::from_utf16_lossy(slice))
    }

    fn to_wide_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_sz(subkey: &str, value: &str) -> Option<String> {
        let subkey_w = to_wide_nul(subkey);
        let value_w = to_wide_nul(value);
        let mut size = 0_u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                value_w.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if status != 0 || !(2..=64 * 1024).contains(&size) {
            return None;
        }
        let mut buf = vec![0_u16; (size as usize).div_ceil(2)];
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                value_w.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        clean_text(&String::from_utf16_lossy(&buf[..len]))
    }

    fn read_reg_dword(subkey: &str, value: &str) -> Option<u32> {
        let subkey_w = to_wide_nul(subkey);
        let value_w = to_wide_nul(value);
        let mut out = 0_u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                value_w.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut out as *mut u32).cast(),
                &mut size,
            )
        };
        (status == 0).then_some(out)
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::*;

    pub(super) fn collect_host_facts() -> HostFacts {
        HostFacts {
            architecture: std::env::consts::ARCH.into(),
            operating_system: Some(std::env::consts::OS.into()),
            local_time_zone: time::UtcOffset::current_local_offset()
                .ok()
                .map(format_utc_offset),
            ..HostFacts::default()
        }
    }

    pub(super) fn collect_adapters(capture_interfaces: &[CaptureInterface]) -> Vec<AdapterFacts> {
        capture_interfaces
            .iter()
            .map(|iface| AdapterFacts {
                name: iface.name.clone(),
                friendly_name: iface.friendly_name.clone(),
                description: iface.description.clone(),
                mac_address: iface
                    .addresses
                    .iter()
                    .find_map(|addr| valid_unicast_mac(addr)),
                ip_addresses: iface
                    .addresses
                    .iter()
                    .filter_map(|addr| addr.parse::<IpAddr>().ok())
                    .filter(|ip| !ip.is_loopback())
                    .map(|ip| ip.to_string())
                    .collect(),
                ..AdapterFacts::default()
            })
            .collect()
    }
}

use platform::{collect_adapters, collect_host_facts};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{InterfaceRef, ScanExport, ScanInfo, ScannerInfo, validate};

    #[test]
    fn parses_smbios_types_0_1_2_3_and_filters_placeholders() {
        // Synthetic SMBIOS table with Type 0, Type 1, Type 2, Type 3, Type 127.
        let mut table = Vec::new();
        // Type 0: length 0x12, strings: 1=American Megatrends, 2=2.14, 3=01/15/2026
        let mut t0 = vec![0_u8; 0x12];
        t0[0] = 0;
        t0[1] = 0x12;
        t0[4] = 1;
        t0[5] = 2;
        t0[8] = 3;
        table.extend_from_slice(&t0);
        table.extend_from_slice(b"American Megatrends\x002.14\x0001/15/2026\0\0");

        // Type 1: length 0x1b, UUID little-endian first 3 groups, strings:
        // 1=Siemens AG, 2=SIMATIC IPC627E, 3=To Be Filled By O.E.M., 4=SN-IPC-99, 5=6ES7647-8BD30, 6=SIMATIC IPC
        let mut t1 = vec![0_u8; 0x1b];
        t1[0] = 1;
        t1[1] = 0x1b;
        t1[4] = 1;
        t1[5] = 2;
        t1[6] = 3;
        t1[7] = 4;
        t1[8..24].copy_from_slice(&[
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        t1[25] = 5;
        t1[26] = 6;
        table.extend_from_slice(&t1);
        table.extend_from_slice(
            b"Siemens AG\0SIMATIC IPC627E\0To Be Filled By O.E.M.\0SN-IPC-99\x006ES7647-8BD30\0SIMATIC IPC\0\0",
        );

        // Type 2: length 0x08
        let mut t2 = vec![0_u8; 0x08];
        t2[0] = 2;
        t2[1] = 0x08;
        t2[4] = 1;
        t2[5] = 2;
        table.extend_from_slice(&t2);
        table.extend_from_slice(b"Siemens AG\0A5E123456\0\0");

        // Type 3: length 0x09, chassis type 34 (Embedded PC)
        let mut t3 = vec![0_u8; 0x09];
        t3[0] = 3;
        t3[1] = 0x09;
        t3[4] = 1;
        t3[5] = 34;
        table.extend_from_slice(&t3);
        table.extend_from_slice(b"Siemens AG\0\0");

        // Type 127: End of table
        table.extend_from_slice(&[127, 4, 0, 0, 0, 0]);

        let parsed = parse_smbios_table(&table);
        assert_eq!(parsed.bios_vendor.as_deref(), Some("American Megatrends"));
        assert_eq!(parsed.bios_version.as_deref(), Some("2.14"));
        assert_eq!(parsed.bios_date.as_deref(), Some("01/15/2026"));
        assert_eq!(parsed.system_vendor.as_deref(), Some("Siemens AG"));
        assert_eq!(parsed.system_model.as_deref(), Some("SIMATIC IPC627E"));
        assert_eq!(parsed.system_version, None); // placeholder filtered
        assert_eq!(parsed.system_serial.as_deref(), Some("SN-IPC-99"));
        assert_eq!(
            parsed.system_uuid.as_deref(),
            Some("00112233-4455-6677-8899-aabbccddeeff")
        );
        assert_eq!(parsed.system_sku.as_deref(), Some("6ES7647-8BD30"));
        assert_eq!(parsed.system_family.as_deref(), Some("SIMATIC IPC"));
        assert_eq!(parsed.board_name.as_deref(), Some("A5E123456"));
        assert_eq!(parsed.chassis_type.as_deref(), Some("Embedded PC"));
    }

    #[test]
    fn placeholder_filter_rejects_generic_and_zero_strings() {
        assert_eq!(clean_hardware_field("Default string"), None);
        assert_eq!(clean_hardware_field("0000-0000-0000"), None);
        assert_eq!(clean_hardware_field("FFFFFFFFFF"), None);
        assert_eq!(
            clean_hardware_field("  SN-12345\0 "),
            Some("SN-12345".into())
        );
    }

    #[test]
    fn detects_hypervisors_and_leaves_bare_metal_none() {
        assert_eq!(
            detect_hypervisor(&[Some("VMware, Inc."), Some("VMware20,1")], None).as_deref(),
            Some("VMware")
        );
        assert_eq!(
            detect_hypervisor(
                &[Some("Microsoft Corporation"), Some("Virtual Machine")],
                None
            )
            .as_deref(),
            Some("Hyper-V")
        );
        assert_eq!(
            detect_hypervisor(
                &[Some("QEMU"), Some("Standard PC (Q35 + ICH9, 2009)")],
                None
            )
            .as_deref(),
            Some("QEMU")
        );
        assert_eq!(
            detect_hypervisor(&[Some("Siemens AG"), Some("SIMATIC IPC627E")], None),
            None
        );
    }

    #[test]
    fn builds_schema_valid_self_report_device_without_serial_claim() {
        let host = HostFacts {
            hostname: Some("otter-node-1".into()),
            fqdn: Some("otter-node-1.plant.local".into()),
            operating_system: Some("Debian GNU/Linux 13 (trixie)".into()),
            operating_system_version: Some("13 (kernel 6.12.0)".into()),
            operating_system_vendor: Some("Debian".into()),
            kernel_version: Some("6.12.0".into()),
            architecture: "x86_64".into(),
            vendor: Some("Siemens AG".into()),
            model: Some("SIMATIC IPC627E".into()),
            product_family: Some("SIMATIC IPC".into()),
            part_number: Some("6ES7647-8BD30".into()),
            serial_number: Some("SN-IPC-99".into()),
            hardware_version: Some("Rev 2".into()),
            firmware_version: Some("V24.01".into()),
            local_time_zone: Some("Europe/Berlin".into()),
            ..HostFacts::default()
        };
        let adapters = vec![
            AdapterFacts {
                name: "lo".into(),
                friendly_name: "lo".into(),
                is_loopback: true,
                ip_addresses: vec!["127.0.0.1".into()],
                ..AdapterFacts::default()
            },
            AdapterFacts {
                name: "eth0".into(),
                friendly_name: "eth0".into(),
                description: "Intel I210".into(),
                mac_address: Some("00:1B:1B:01:02:03".into()),
                ip_addresses: vec!["192.168.10.25".into()],
                ipv4_netmask: Some("255.255.255.0".into()),
                gateway_address: Some("192.168.10.1".into()),
                oper_status: Some("up".into()),
                speed: Some(1_000_000_000),
                mtu: Some(1500),
                is_loopback: false,
            },
            AdapterFacts {
                name: "eth1".into(),
                friendly_name: "eth1".into(),
                mac_address: Some("00:1B:1B:01:02:04".into()),
                ip_addresses: vec!["10.0.0.5".into()],
                ipv4_netmask: Some("255.255.255.0".into()),
                oper_status: Some("up".into()),
                is_loopback: false,
                ..AdapterFacts::default()
            },
        ];

        let out = build_output(
            &host,
            &adapters,
            "eth0",
            "00:1B:1B:01:02:03",
            "2026-12-11T12:00:00Z",
        );
        assert!(out.unresolved.is_none());
        let device = out.device.expect("device");
        assert_eq!(device.mac_address, "00:1B:1B:01:02:03");
        assert_eq!(
            device.mac_addresses,
            vec!["00:1B:1B:01:02:03", "00:1B:1B:01:02:04"]
        );
        assert_eq!(device.ip_addresses, vec!["10.0.0.5", "192.168.10.25"]);
        assert_eq!(device.interfaces.len(), 2);
        let obs = &device.observations[0];
        assert_eq!(obs.source, Source::SelfReport);
        assert_eq!(obs.fields["protocols"], json!(["self-report"]));
        assert_eq!(obs.fields["hostname"], json!("otter-node-1"));
        assert_eq!(obs.fields["networkMask"], json!("255.255.255.0"));
        assert_eq!(obs.fields["gatewayAddress"], json!("192.168.10.1"));
        assert_eq!(obs.fields["operatingSystemVendor"], json!("Debian"));
        let expected_oui = oui_data::lookup("00:1B:1B:01:02:03")
            .unwrap()
            .organization();
        assert_eq!(obs.fields["networkAdapterVendor"], json!(expected_oui));
        assert_eq!(obs.fields["osAccuracy"], json!(100));
        assert!(!obs.fields.contains_key("hypervisor"));
        assert!(obs.raw.get("serialClaim").is_none());

        let export = ScanExport {
            format: "otserver-scan".into(),
            schema_version: 2,
            scanner: ScannerInfo {
                name: "OTserver Otter".into(),
                version: "0.4.0".into(),
                npcap_version: None,
            },
            scan: ScanInfo {
                id: Uuid::new_v4().to_string(),
                started_at: "2026-12-11T12:00:00Z".into(),
                finished_at: "2026-12-11T12:00:01Z".into(),
                targets: vec!["192.168.10.0/24".into()],
                interface: InterfaceRef {
                    id: "eth0".into(),
                    name: "eth0".into(),
                    mac_address: Some("00:1B:1B:01:02:03".into()),
                    addresses: vec!["192.168.10.25".into()],
                    ip_route_policy: Some("operating-system".into()),
                },
                partial: false,
            },
            devices: vec![device],
            links: Vec::new(),
            unresolved: Vec::new(),
            warnings: Vec::new(),
            errors: Vec::new(),
        };
        validate(&export).unwrap();
    }

    #[test]
    fn emits_unresolved_when_no_valid_non_loopback_mac_exists() {
        let host = HostFacts {
            hostname: Some("isolated".into()),
            architecture: "x86_64".into(),
            ..HostFacts::default()
        };
        let adapters = vec![AdapterFacts {
            name: "lo".into(),
            is_loopback: true,
            ip_addresses: vec!["127.0.0.1".into()],
            ..AdapterFacts::default()
        }];
        let out = build_output(
            &host,
            &adapters,
            "lo",
            "00:00:00:00:00:00",
            "2026-12-11T12:00:00Z",
        );
        assert!(out.device.is_none());
        let obs = out.unresolved.expect("unresolved");
        assert_eq!(obs.source, Source::SelfReport);
        assert_eq!(obs.fields["hostname"], json!("isolated"));
        assert!(!out.warnings.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_linux_os_release_route_timezone_and_cpuinfo() {
        let os = platform::parse_os_release(
            "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n",
            Some("Linux"),
        );
        assert_eq!(os.operating_system.as_deref(), Some("Ubuntu 24.04.1 LTS"));
        assert_eq!(os.operating_system_vendor.as_deref(), Some("Canonical"));
        assert_eq!(os.version_id.as_deref(), Some("24.04"));

        let gw_hex = format!("{:08X}", u32::from_ne_bytes([192, 168, 1, 1]));
        let route = format!(
            "Iface\tDestination\tGateway\tFlags\neth0\t00000000\t{gw_hex}\t0003\neth0\t0001A8C0\t00000000\t0001\n"
        );
        let routes = platform::parse_proc_net_route(&route);
        assert_eq!(routes.get("eth0").map(String::as_str), Some("192.168.1.1"));

        assert_eq!(
            platform::timezone_from_localtime_target(std::path::Path::new(
                "/usr/share/zoneinfo/Europe/Berlin"
            ))
            .as_deref(),
            Some("Europe/Berlin")
        );
        assert_eq!(
            platform::parse_proc_cpuinfo("processor\t: 0\nmodel name\t: Intel(R) Atom(TM) x5\n")
                .as_deref(),
            Some("Intel(R) Atom(TM) x5")
        );
    }
}
