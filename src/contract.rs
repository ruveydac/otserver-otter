use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanExport {
    pub format: String,
    pub schema_version: u8,
    pub scanner: ScannerInfo,
    pub scan: ScanInfo,
    pub devices: Vec<Device>,
    pub links: Vec<TopologyLink>,
    pub unresolved: Vec<Observation>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerInfo {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub npcap_version: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanInfo {
    pub id: String,
    pub started_at: String,
    pub finished_at: String,
    pub targets: Vec<String>,
    pub interface: InterfaceRef,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceRef {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_route_policy: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub mac_address: String,
    #[serde(default)]
    pub mac_addresses: Vec<String>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(default)]
    pub observations: Vec<Observation>,
    #[serde(default)]
    pub interfaces: Vec<NetworkInterface>,
    #[serde(default)]
    pub ports: Vec<Port>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub source: Source,
    pub observed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, Value>,
    #[serde(default)]
    pub raw: Value,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Arp,
    Bacnet,
    BeckhoffAds,
    Cdp,
    Dnp3,
    EthernetIp,
    Http,
    Https,
    Iec61850,
    Lldp,
    ModbusTcp,
    Netbios,
    NiagaraFox,
    OmronFins,
    OpcUa,
    OsFingerprint,
    ProfinetDcp,
    S7,
    SelfReport,
    Snmp,
    Unknown,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Self::Arp => "arp",
            Self::Bacnet => "bacnet",
            Self::BeckhoffAds => "beckhoff-ads",
            Self::Cdp => "cdp",
            Self::Dnp3 => "dnp3",
            Self::EthernetIp => "ethernet-ip",
            Self::Http => "http",
            Self::Https => "https",
            Self::Iec61850 => "iec61850",
            Self::Lldp => "lldp",
            Self::ModbusTcp => "modbus-tcp",
            Self::Netbios => "netbios",
            Self::NiagaraFox => "niagara-fox",
            Self::OmronFins => "omron-fins",
            Self::OpcUa => "opc-ua",
            Self::OsFingerprint => "os-fingerprint",
            Self::ProfinetDcp => "profinet-dcp",
            Self::S7 => "s7",
            Self::SelfReport => "self-report",
            Self::Snmp => "snmp",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterface {
    pub key: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oper_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u64>,
    #[serde(default)]
    pub raw: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Port {
    pub key: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub vlans: Vec<u16>,
    #[serde(default)]
    pub raw: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologyLink {
    pub source: Source,
    pub observed_at: String,
    pub local: Endpoint,
    pub remote: Endpoint,
    #[serde(default)]
    pub raw: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Endpoint {
    pub mac_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub station_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_mac: Option<String>,
}

pub fn normalize_mac(value: &str) -> Option<String> {
    let hex: String = value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect();
    if hex.len() != 12 {
        return None;
    }
    Some(
        hex.as_bytes()
            .chunks(2)
            .map(|part| std::str::from_utf8(part).unwrap().to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub fn mac_bytes(value: &str) -> Option<[u8; 6]> {
    let normalized = normalize_mac(value)?;
    let mut bytes = [0; 6];
    for (index, part) in normalized.split(':').enumerate() {
        bytes[index] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(bytes)
}

pub fn format_mac(value: &[u8]) -> String {
    value
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

pub fn merge_devices(devices: Vec<Device>) -> Vec<Device> {
    let mut merged = BTreeMap::<String, Device>::new();
    let mut retained = Vec::new();
    for mut device in devices {
        let Some(mac) = normalize_mac(&device.mac_address) else {
            // Retain it so validate reports the malformed MAC instead of the
            // export silently losing a discovered device.
            retained.push(device);
            continue;
        };
        device.mac_address = mac.clone();
        let target = merged.entry(mac.clone()).or_insert_with(|| Device {
            mac_address: mac.clone(),
            mac_addresses: vec![mac],
            ..Device::default()
        });
        target.mac_addresses.append(&mut device.mac_addresses);
        target.ip_addresses.append(&mut device.ip_addresses);
        target.observations.append(&mut device.observations);
        target.interfaces.append(&mut device.interfaces);
        target.ports.append(&mut device.ports);
    }
    for device in merged.values_mut() {
        device.mac_addresses = device
            .mac_addresses
            .iter()
            .filter_map(|value| normalize_mac(value))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        device.ip_addresses.sort();
        device.ip_addresses.dedup();
    }
    merged.into_values().chain(retained).collect()
}

pub fn unique_ip_identities(devices: &[Device]) -> BTreeMap<String, String> {
    let mut values = BTreeMap::<String, BTreeSet<String>>::new();
    for device in devices {
        for ip in &device.ip_addresses {
            values
                .entry(ip.clone())
                .or_default()
                .insert(device.mac_address.clone());
        }
    }
    values
        .into_iter()
        .filter_map(|(ip, macs)| (macs.len() == 1).then(|| (ip, macs.into_iter().next().unwrap())))
        .collect()
}

pub fn validate(scan: &ScanExport) -> Result<(), String> {
    if scan.format != "otserver-scan" || scan.schema_version != 2 {
        return Err("Unsupported scanner file. Expected otserver-scan schemaVersion 2.".into());
    }
    if scan.scan.targets.is_empty() {
        return Err("At least one scan target is required.".into());
    }
    let mut identities = BTreeSet::new();
    for device in &scan.devices {
        let Some(mac) = normalize_mac(&device.mac_address) else {
            return Err(format!(
                "Invalid device MAC address: {}",
                device.mac_address
            ));
        };
        if mac != device.mac_address || !identities.insert(mac) {
            return Err(format!(
                "Duplicate or non-normalized device MAC: {}",
                device.mac_address
            ));
        }
        if device.observations.is_empty() {
            return Err(format!(
                "Device {} has no observations.",
                device.mac_address
            ));
        }
    }
    let value = serde_json::to_value(scan).map_err(|error| error.to_string())?;
    validate_json(&value)
}

pub fn validate_json(value: &Value) -> Result<(), String> {
    let schema: Value =
        serde_json::from_str(include_str!("../contracts/otserver-scan-v2.schema.json"))
            .map_err(|error| format!("Invalid canonical scan schema: {error}"))?;
    let validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .map_err(|error| format!("Invalid canonical scan schema: {error}"))?;
    validator
        .validate(value)
        .map_err(|error| format!("Scan export does not match the canonical schema: {error}"))?;
    reject_secrets(value, "")
}

fn reject_secrets(value: &Value, path: &str) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                let lower = key.to_ascii_lowercase();
                if ["community", "password", "secret"]
                    .iter()
                    .any(|needle| lower.contains(needle))
                {
                    return Err(format!(
                        "Export contains a secret-like field at {path}/{key}."
                    ));
                }
                reject_secrets(value, &format!("{path}/{key}"))?;
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                reject_secrets(value, &format!("{path}/{index}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Defense in depth beyond key-name matching: a configured credential value
/// must not appear anywhere in the export. Only values of at least 8 bytes are
/// checked, so harmless words such as the default community "public" cannot
/// fail an export.
pub fn reject_credential_values(scan: &ScanExport, secrets: &[String]) -> Result<(), String> {
    let value = serde_json::to_value(scan).map_err(|error| error.to_string())?;
    reject_secret_values(&value, secrets, "")
}

fn reject_secret_values(value: &Value, secrets: &[String], path: &str) -> Result<(), String> {
    match value {
        Value::String(text) => {
            if secrets.iter().any(|secret| {
                secret.len() >= 8 && !secret.is_empty() && text.contains(secret.as_str())
            }) {
                return Err(format!(
                    "Export contains a configured credential value at {path}."
                ));
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                reject_secret_values(value, secrets, &format!("{path}/{key}"))?;
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                reject_secret_values(value, secrets, &format!("{path}/{index}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn observation() -> Observation {
        Observation {
            source: Source::Arp,
            observed_at: "2026-08-11T00:00:00Z".into(),
            ip_address: None,
            mac_address: None,
            fields: BTreeMap::new(),
            raw: Value::Null,
            warnings: vec![],
        }
    }

    fn export(devices: Vec<Device>) -> ScanExport {
        ScanExport {
            format: "otserver-scan".into(),
            schema_version: 2,
            scanner: ScannerInfo {
                name: "OTserver Otter".into(),
                version: "0.2.0".into(),
                npcap_version: None,
            },
            scan: ScanInfo {
                id: uuid::Uuid::new_v4().to_string(),
                started_at: "2026-08-11T00:00:00Z".into(),
                finished_at: "2026-08-11T00:01:00Z".into(),
                targets: vec!["192.0.2.0/24".into()],
                interface: InterfaceRef {
                    id: "test".into(),
                    name: "test".into(),
                    mac_address: None,
                    addresses: vec![],
                    ip_route_policy: None,
                },
                partial: false,
            },
            devices,
            links: vec![],
            unresolved: vec![],
            warnings: vec![],
            errors: vec![],
        }
    }

    #[test]
    fn normalizes_and_merges_only_by_mac() {
        assert_eq!(
            normalize_mac("00-1a-2b-3c-4d-5e").as_deref(),
            Some("00:1A:2B:3C:4D:5E")
        );
        assert!(normalize_mac("192.0.2.1").is_none());
        let devices = merge_devices(vec![
            Device {
                mac_address: "00-1a-2b-3c-4d-5e".into(),
                ip_addresses: vec!["192.0.2.1".into()],
                ..Device::default()
            },
            Device {
                mac_address: "00:1A:2B:3C:4D:5E".into(),
                ip_addresses: vec!["192.0.2.2".into()],
                ..Device::default()
            },
        ]);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].ip_addresses.len(), 2);

        // A malformed MAC is retained so validate reports it loudly instead of
        // the export silently losing a discovered device.
        let retained = merge_devices(vec![Device {
            mac_address: "not-a-mac".into(),
            ..Device::default()
        }]);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].mac_address, "not-a-mac");
    }

    #[test]
    fn converts_between_mac_text_and_bytes() {
        let bytes = mac_bytes("00-1a-2b-3c-4d-5e").unwrap();
        assert_eq!(bytes, [0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);
        assert_eq!(format_mac(&bytes), "00:1A:2B:3C:4D:5E");
        assert!(mac_bytes("192.0.2.1").is_none());
    }

    #[test]
    fn validates_contract_and_rejects_secret_material() {
        let valid_device = || Device {
            mac_address: "00:1A:2B:3C:4D:5E".into(),
            observations: vec![observation()],
            ..Device::default()
        };
        assert!(validate(&export(vec![valid_device()])).is_ok());

        let mut invalid = export(vec![valid_device()]);
        invalid.format = "other".into();
        assert!(validate(&invalid).unwrap_err().contains("schemaVersion"));
        invalid = export(vec![valid_device()]);
        invalid.scan.targets.clear();
        assert!(validate(&invalid).unwrap_err().contains("target"));
        invalid = export(vec![Device {
            mac_address: "invalid".into(),
            observations: vec![observation()],
            ..Device::default()
        }]);
        assert!(
            validate(&invalid)
                .unwrap_err()
                .contains("Invalid device MAC")
        );
        invalid = export(vec![Device {
            mac_address: "00-1A-2B-3C-4D-5E".into(),
            observations: vec![observation()],
            ..Device::default()
        }]);
        assert!(validate(&invalid).unwrap_err().contains("non-normalized"));
        invalid = export(vec![valid_device(), valid_device()]);
        assert!(validate(&invalid).unwrap_err().contains("Duplicate"));
        invalid = export(vec![Device {
            mac_address: "00:1A:2B:3C:4D:5E".into(),
            ..Device::default()
        }]);
        assert!(validate(&invalid).unwrap_err().contains("no observations"));

        assert!(reject_secrets(&json!({ "nested": [{ "password": "secret" }] }), "").is_err());
        assert!(reject_secrets(&json!([1, "safe"]), "").is_ok());
        assert_eq!(hex(&[0xaa, 0x01]), "AA01");
    }

    #[test]
    fn rejects_configured_credential_values_under_benign_keys() {
        let mut scan = export(vec![Device {
            mac_address: "00:1A:2B:3C:4D:5E".into(),
            ..Device::default()
        }]);
        scan.warnings.push("note: using s3cr3t-passphrase".into());
        let secrets = vec!["s3cr3t-passphrase".to_string()];
        let error = reject_credential_values(&scan, &secrets).unwrap_err();
        assert!(error.contains("configured credential value"));
        // The 8-byte floor keeps harmless words such as the default community
        // from failing an export.
        scan.warnings.clear();
        scan.warnings.push("public interface".into());
        assert!(reject_credential_values(&scan, &["public".to_string()]).is_ok());
        scan.warnings.clear();
        assert!(reject_credential_values(&scan, &[]).is_ok());
    }

    #[test]
    fn validates_shared_nonempty_fixtures_against_the_canonical_schema() {
        let fixture: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2-valid.json")).unwrap();
        let valid: ScanExport = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(serde_json::to_value(&valid).unwrap(), fixture);
        assert!(validate(&valid).is_ok());
        assert_eq!(valid.devices.len(), 2);
        assert_eq!(valid.links.len(), 2);

        let invalid: ScanExport =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2-invalid.json"))
                .unwrap();
        let error = validate(&invalid).unwrap_err();
        assert!(error.contains("canonical schema") && error.contains("uuid"));
    }

    #[test]
    fn validates_original_json_before_deserialization_can_drop_unknown_fields() {
        let mut raw: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2-valid.json")).unwrap();
        raw["unexpected"] = json!(true);
        let lossy: ScanExport = serde_json::from_value(raw.clone()).unwrap();

        assert!(validate(&lossy).is_ok());
        assert!(
            validate_json(&raw)
                .unwrap_err()
                .contains("canonical schema")
        );
    }

    #[test]
    fn netbios_observation_roundtrips_with_the_canonical_source() {
        let mut scan = export(vec![]);
        scan.unresolved.push(Observation {
            source: Source::Netbios,
            fields: BTreeMap::from([("name".into(), json!("ENGINEERING"))]),
            raw: json!({ "unitId": "00:11:22:33:44:55" }),
            ..observation()
        });
        validate(&scan).unwrap();
        let value = serde_json::to_value(scan).unwrap();
        let source = &value["unresolved"][0]["source"];
        assert_eq!(source, "netbios");
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2.schema.json"))
                .unwrap();
        assert!(
            schema["$defs"]["observation"]["properties"]["source"]["enum"]
                .as_array()
                .unwrap()
                .contains(source)
        );
        let restored: ScanExport = serde_json::from_value(value).unwrap();
        assert_eq!(restored.unresolved[0].source, Source::Netbios);
        assert_eq!(restored.unresolved[0].mac_address, None);
    }

    #[test]
    fn self_report_observation_roundtrips_with_the_canonical_source() {
        let mut scan = export(vec![]);
        scan.unresolved.push(Observation {
            source: Source::SelfReport,
            fields: BTreeMap::from([("hostname".into(), json!("otter-host"))]),
            raw: json!({ "architecture": "x86_64" }),
            ..observation()
        });
        validate(&scan).unwrap();
        let value = serde_json::to_value(scan).unwrap();
        let source = &value["unresolved"][0]["source"];
        assert_eq!(source, "self-report");
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/otserver-scan-v2.schema.json"))
                .unwrap();
        assert!(
            schema["$defs"]["observation"]["properties"]["source"]["enum"]
                .as_array()
                .unwrap()
                .contains(source)
        );
        let restored: ScanExport = serde_json::from_value(value).unwrap();
        assert_eq!(restored.unresolved[0].source, Source::SelfReport);
    }

    #[test]
    fn labels_all_sources_and_discards_invalid_merge_identities() {
        let labels = [
            Source::Arp,
            Source::Bacnet,
            Source::Dnp3,
            Source::Cdp,
            Source::EthernetIp,
            Source::Iec61850,
            Source::Lldp,
            Source::ModbusTcp,
            Source::Netbios,
            Source::NiagaraFox,
            Source::OmronFins,
            Source::OpcUa,
            Source::OsFingerprint,
            Source::ProfinetDcp,
            Source::S7,
            Source::SelfReport,
            Source::Snmp,
            Source::Unknown,
        ]
        .map(Source::label);
        assert_eq!(labels[0], "arp");
        assert_eq!(labels[2], "dnp3");
        assert_eq!(labels[3], "cdp");
        assert_eq!(labels[7], "modbus-tcp");
        assert_eq!(labels[8], "netbios");
        assert_eq!(labels[11], "opc-ua");
        assert_eq!(labels[15], "self-report");
        assert_eq!(labels[17], "unknown");
        let devices = merge_devices(vec![
            Device {
                mac_address: "invalid".into(),
                ..Device::default()
            },
            Device {
                mac_address: "00:1A:2B:3C:4D:5E".into(),
                mac_addresses: vec!["invalid".into(), "00-1a-2b-3c-4d-5e".into()],
                ip_addresses: vec!["192.0.2.1".into(), "192.0.2.1".into()],
                ..Device::default()
            },
        ]);
        // The valid device normalizes and deduplicates; a malformed primary
        // MAC is retained so validate reports it loudly instead of the export
        // silently losing a discovered device.
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].mac_addresses, ["00:1A:2B:3C:4D:5E"]);
        assert_eq!(devices[0].ip_addresses, ["192.0.2.1"]);
        assert_eq!(devices[1].mac_address, "invalid");
    }
}
