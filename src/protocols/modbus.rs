use super::{Finding, TIMEOUT, port};
use crate::contract::{Source, hex};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const PORT: u16 = 502;

const INITIAL_TX_ID: u16 = 0x0001;
const PROTOCOL_ID: u16 = 0x0000;
const UNIT_ID_CANDIDATES: [u8; 3] = [0xFF, 0x01, 0x00];
const MAX_DEVICE_ID_PAGES: usize = 8;

const FC_REPORT_SERVER_ID: u8 = 0x11;
const FC_REPORT_SERVER_ID_EXCEPTION: u8 = FC_REPORT_SERVER_ID | 0x80; // 0x91
const FC_ENCAP_INTERFACE: u8 = 0x2B;
const FC_ENCAP_EXCEPTION: u8 = FC_ENCAP_INTERFACE | 0x80; // 0xAB
const MEI_READ_DEVICE_ID: u8 = 0x0E;

const READ_DEVICE_ID_BASIC: u8 = 0x01;
const READ_DEVICE_ID_REGULAR: u8 = 0x02;
const READ_DEVICE_ID_EXTENDED: u8 = 0x03;
const EXTENDED_START_OBJECT_ID: u8 = 0x80;

const EXC_ILLEGAL_FUNCTION: u8 = 0x01;
const EXC_ILLEGAL_DATA_ADDRESS: u8 = 0x02;
const EXC_ILLEGAL_DATA_VALUE: u8 = 0x03;
const EXC_GATEWAY_PATH_UNAVAILABLE: u8 = 0x0A;
const EXC_GATEWAY_TARGET_FAILED: u8 = 0x0B;

const OBJECT_VENDOR_NAME: u8 = 0x00;
const OBJECT_PRODUCT_CODE: u8 = 0x01;
const OBJECT_MAJOR_MINOR_REVISION: u8 = 0x02;
const OBJECT_VENDOR_URL: u8 = 0x03;
const OBJECT_PRODUCT_NAME: u8 = 0x04;
const OBJECT_MODEL_NAME: u8 = 0x05;
const OBJECT_USER_APPLICATION_NAME: u8 = 0x06;

// Modbus TCP ADU max is 260 bytes (7-byte MBAP + 253-byte PDU).
const MAX_MODBUS_TCP_FRAME: usize = 260;
const MIN_MBAP_LEN: usize = 3; // Unit ID (1) + at least 2 PDU bytes
const MAX_MBAP_LEN: usize = 254; // Unit ID (1) + max 253 PDU bytes

pub async fn probe(target: Ipv4Addr) -> Result<Option<Finding>, String> {
    probe_port(target, PORT).await
}

enum ExchangeError {
    /// Timeout or peer closed/reset connection; safe to reconnect and try next Unit ID.
    IoRecoverable(String),
    /// Malformed or unsolicited MBAP/PDU frame; fail the probe.
    Protocol(String),
}

struct ModbusSession {
    target: Ipv4Addr,
    port_number: u16,
    address: SocketAddr,
    stream: Option<TcpStream>,
    next_tx_id: u16,
}

impl ModbusSession {
    fn new(target: Ipv4Addr, port_number: u16, stream: TcpStream) -> Self {
        Self {
            target,
            port_number,
            address: SocketAddr::new(IpAddr::V4(target), port_number),
            stream: Some(stream),
            next_tx_id: INITIAL_TX_ID,
        }
    }

    async fn ensure_connected(&mut self) -> Result<&mut TcpStream, ExchangeError> {
        if self.stream.is_none() {
            crate::traffic::wait().await;
            let stream = match timeout(TIMEOUT, TcpStream::connect(self.address)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    return Err(ExchangeError::IoRecoverable(format!(
                        "reconnect failed: {error}"
                    )));
                }
                Err(_) => {
                    return Err(ExchangeError::IoRecoverable(
                        "reconnect timed out".to_string(),
                    ));
                }
            };
            self.stream = Some(stream);
        }
        Ok(self.stream.as_mut().expect("stream initialized"))
    }

    async fn exchange(&mut self, unit_id: u8, pdu: &[u8]) -> Result<Vec<u8>, ExchangeError> {
        let tx_id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.wrapping_add(1);
        if self.next_tx_id == 0 {
            self.next_tx_id = 1;
        }

        let (target, port_number) = (self.target, self.port_number);
        let request = build_mbap_frame(tx_id, unit_id, pdu);
        crate::traffic::wait().await;
        let stream = self.ensure_connected().await?;

        match timeout(TIMEOUT, stream.write_all(&request)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                self.stream = None;
                return Err(ExchangeError::IoRecoverable(format!(
                    "write failed: {error}"
                )));
            }
            Err(_) => {
                self.stream = None;
                return Err(ExchangeError::IoRecoverable("write timed out".to_string()));
            }
        }

        let mut header = [0u8; 7];
        match timeout(TIMEOUT, stream.read_exact(&mut header)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) if is_recoverable_io_error(&error) => {
                self.stream = None;
                return Err(ExchangeError::IoRecoverable(format!(
                    "peer closed connection: {error}"
                )));
            }
            Ok(Err(error)) => {
                self.stream = None;
                return Err(ExchangeError::IoRecoverable(format!(
                    "read failed: {error}"
                )));
            }
            Err(_) => {
                self.stream = None;
                return Err(ExchangeError::IoRecoverable(
                    "response timed out".to_string(),
                ));
            }
        }

        let mbap_len = validate_mbap_header(&header, tx_id, unit_id).map_err(|reason| {
            ExchangeError::Protocol(format!("Modbus TCP {target}:{port_number}: {reason}"))
        })?;

        let pdu_len = mbap_len - 1;
        let mut response_pdu = vec![0u8; pdu_len];
        match timeout(TIMEOUT, stream.read_exact(&mut response_pdu)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                self.stream = None;
                return Err(ExchangeError::IoRecoverable(format!(
                    "response body failed: {error}"
                )));
            }
            Err(_) => {
                self.stream = None;
                return Err(ExchangeError::IoRecoverable(
                    "response body timed out".to_string(),
                ));
            }
        }

        let mut frame = Vec::with_capacity(7 + pdu_len);
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&response_pdu);
        Ok(frame)
    }
}

fn is_recoverable_io_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::ConnectionAborted
    )
}

#[derive(Debug)]
struct DeviceIdPage {
    read_device_id_code: u8,
    conformity_level: u8,
    more_follows: u8,
    next_object_id: u8,
    objects: Vec<(u8, String)>,
}

enum DeviceIdOutcome {
    Page(DeviceIdPage, Vec<u8>),
    Exception(u8, Vec<u8>),
}

#[derive(Debug)]
struct ReportServerIdData {
    server_id: u8,
    run_indicator_status: Option<u8>,
    payload_hex: String,
    ascii: Option<String>,
    response_hex: String,
}

enum ReportServerIdOutcome {
    Data(ReportServerIdData),
    Exception(u8, Vec<u8>),
}

async fn probe_port(target: Ipv4Addr, port_number: u16) -> Result<Option<Finding>, String> {
    let address = SocketAddr::new(IpAddr::V4(target), port_number);
    crate::traffic::wait().await;
    let stream = match timeout(TIMEOUT, TcpStream::connect(address)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => return Ok(None),
        Ok(Err(error)) => return Err(format!("Modbus TCP {target}:{port_number}: {error}")),
        Err(_) => return Ok(None),
    };

    let mut session = ModbusSession::new(target, port_number, stream);
    let mut warnings = Vec::new();
    let mut last_io_error: Option<String> = None;
    let mut last_gateway_exception: Option<(u8, u8, Vec<u8>)> = None;
    let mut active_unit_id: Option<u8> = None;
    let mut initial_outcome: Option<DeviceIdOutcome> = None;

    // 1. Unit ID Fallback (0xFF -> 0x01 -> 0x00) using FC 0x2B / MEI 0x0E Regular (0x02).
    for unit_id in UNIT_ID_CANDIDATES {
        let pdu = [
            FC_ENCAP_INTERFACE,
            MEI_READ_DEVICE_ID,
            READ_DEVICE_ID_REGULAR,
            OBJECT_VENDOR_NAME,
        ];
        match session.exchange(unit_id, &pdu).await {
            Ok(frame) => {
                let outcome = parse_device_id_frame(&frame, unit_id, READ_DEVICE_ID_REGULAR)
                    .map_err(|reason| format!("Modbus TCP {target}:{port_number}: {reason}"))?;
                match &outcome {
                    DeviceIdOutcome::Exception(code, _)
                        if matches!(
                            *code,
                            EXC_GATEWAY_PATH_UNAVAILABLE | EXC_GATEWAY_TARGET_FAILED
                        ) =>
                    {
                        let exc_name = exception_name(*code);
                        warnings.push(format!(
                            "Modbus TCP {target}:{port_number}: unit ID 0x{unit_id:02X} returned gateway exception 0x{code:02X} ({exc_name})."
                        ));
                        last_gateway_exception = Some((unit_id, *code, frame));
                    }
                    _ => {
                        active_unit_id = Some(unit_id);
                        initial_outcome = Some(outcome);
                        break;
                    }
                }
            }
            Err(ExchangeError::IoRecoverable(reason)) => {
                warnings.push(format!(
                    "Modbus TCP {target}:{port_number}: unit ID 0x{unit_id:02X} {reason}."
                ));
                last_io_error = Some(format!("Modbus TCP {target}:{port_number}: {reason}"));
            }
            Err(ExchangeError::Protocol(reason)) => return Err(reason),
        }
    }

    let unit_id = match active_unit_id {
        Some(unit_id) => unit_id,
        None => {
            if let Some((unit_id, code, frame)) = last_gateway_exception {
                return Ok(Some(build_exception_finding(
                    target,
                    port_number,
                    unit_id,
                    FC_ENCAP_EXCEPTION,
                    code,
                    &frame,
                    warnings,
                )));
            }
            return Err(last_io_error.unwrap_or_else(|| {
                format!("Modbus TCP {target}:{port_number}: no unit ID responded")
            }));
        }
    };

    // 2. FC 0x2B / MEI 0x0E Regular -> Basic fallback on 0x01/0x03.
    let mut initial_request_code = READ_DEVICE_ID_REGULAR;
    let mut outcome = initial_outcome.expect("initial outcome set when unit_id is Some");
    if let DeviceIdOutcome::Exception(code, _) = &outcome
        && matches!(*code, EXC_ILLEGAL_FUNCTION | EXC_ILLEGAL_DATA_VALUE)
    {
        warnings.push(format!(
            "Modbus TCP {target}:{port_number}: Regular Read Device Identification (0x02) returned exception 0x{code:02X} ({}); falling back to Basic (0x01).",
            exception_name(*code)
        ));
        initial_request_code = READ_DEVICE_ID_BASIC;
        let pdu = [
            FC_ENCAP_INTERFACE,
            MEI_READ_DEVICE_ID,
            READ_DEVICE_ID_BASIC,
            OBJECT_VENDOR_NAME,
        ];
        match session.exchange(unit_id, &pdu).await {
            Ok(frame) => {
                outcome = parse_device_id_frame(&frame, unit_id, READ_DEVICE_ID_BASIC)
                    .map_err(|reason| format!("Modbus TCP {target}:{port_number}: {reason}"))?;
            }
            Err(ExchangeError::IoRecoverable(reason)) => {
                warnings.push(format!(
                    "Modbus TCP {target}:{port_number}: Basic Read Device Identification (0x01) {reason}."
                ));
            }
            Err(ExchangeError::Protocol(reason)) => return Err(reason),
        }
    }

    let mut collected_objects: BTreeMap<u8, String> = BTreeMap::new();
    let mut last_device_id_frame: Option<Vec<u8>> = None;
    let mut initial_device_id_code: Option<u8> = None;
    let mut conformity_level: Option<u8> = None;
    let mut last_more_follows: Option<u8> = None;
    let mut last_next_object_id: Option<u8> = None;
    let mut device_id_exception: Option<(u8, Vec<u8>)> = None;
    let mut should_try_report_server_id = false;

    match outcome {
        DeviceIdOutcome::Page(page, frame) => {
            initial_device_id_code = Some(page.read_device_id_code);
            conformity_level = Some(page.conformity_level);
            last_more_follows = Some(page.more_follows);
            last_next_object_id = Some(page.next_object_id);
            last_device_id_frame = Some(frame);
            for (obj_id, value) in page.objects {
                collected_objects.entry(obj_id).or_insert(value);
            }

            // Bounded pagination for initial category (Regular or Basic).
            if page.more_follows == 0xFF {
                paginate_device_id(
                    &mut session,
                    unit_id,
                    initial_request_code,
                    OBJECT_VENDOR_NAME,
                    page.next_object_id,
                    &mut collected_objects,
                    &mut last_more_follows,
                    &mut last_next_object_id,
                    &mut last_device_id_frame,
                    &mut warnings,
                )
                .await?;
            }

            // Bounded Extended (0x03) read if conformity_level supports Extended.
            if matches!(page.conformity_level, 0x03 | 0x83)
                && initial_request_code != READ_DEVICE_ID_EXTENDED
            {
                let ext_pdu = [
                    FC_ENCAP_INTERFACE,
                    MEI_READ_DEVICE_ID,
                    READ_DEVICE_ID_EXTENDED,
                    EXTENDED_START_OBJECT_ID,
                ];
                match session.exchange(unit_id, &ext_pdu).await {
                    Ok(ext_frame) => {
                        match parse_device_id_frame(&ext_frame, unit_id, READ_DEVICE_ID_EXTENDED)
                            .map_err(|reason| {
                                format!("Modbus TCP {target}:{port_number}: {reason}")
                            })? {
                            DeviceIdOutcome::Page(ext_page, ext_raw_frame) => {
                                for (obj_id, value) in ext_page.objects {
                                    collected_objects.entry(obj_id).or_insert(value);
                                }
                                last_device_id_frame = Some(ext_raw_frame);
                                if ext_page.more_follows == 0xFF {
                                    let mut ext_more = Some(ext_page.more_follows);
                                    let mut ext_next = Some(ext_page.next_object_id);
                                    paginate_device_id(
                                        &mut session,
                                        unit_id,
                                        READ_DEVICE_ID_EXTENDED,
                                        EXTENDED_START_OBJECT_ID,
                                        ext_page.next_object_id,
                                        &mut collected_objects,
                                        &mut ext_more,
                                        &mut ext_next,
                                        &mut last_device_id_frame,
                                        &mut warnings,
                                    )
                                    .await?;
                                }
                            }
                            DeviceIdOutcome::Exception(code, _) => {
                                warnings.push(format!(
                                    "Modbus TCP {target}:{port_number}: Extended Read Device Identification (0x03) returned exception 0x{code:02X} ({}).",
                                    exception_name(code)
                                ));
                            }
                        }
                    }
                    Err(ExchangeError::IoRecoverable(reason)) => {
                        warnings.push(format!(
                            "Modbus TCP {target}:{port_number}: Extended Read Device Identification (0x03) {reason}."
                        ));
                    }
                    Err(ExchangeError::Protocol(reason)) => return Err(reason),
                }
            }

            if collected_objects.is_empty() {
                should_try_report_server_id = true;
            }
        }
        DeviceIdOutcome::Exception(code, frame) => {
            let exc_name = exception_name(code);
            warnings.push(format!(
                "Modbus TCP {target}:{port_number}: device returned exception 0x{code:02X} ({exc_name}) for Read Device Identification (FC 0x2B/0x0E)."
            ));
            device_id_exception = Some((code, frame));
            if matches!(
                code,
                EXC_ILLEGAL_FUNCTION | EXC_ILLEGAL_DATA_ADDRESS | EXC_ILLEGAL_DATA_VALUE
            ) {
                should_try_report_server_id = true;
            }
        }
    }

    // 3. FC 0x11 (Report Server ID) Fallback.
    let mut report_server_id: Option<ReportServerIdOutcome> = None;
    if should_try_report_server_id {
        match session.exchange(unit_id, &[FC_REPORT_SERVER_ID]).await {
            Ok(frame) => {
                let parsed = parse_report_server_id_frame(&frame, unit_id)
                    .map_err(|reason| format!("Modbus TCP {target}:{port_number}: {reason}"))?;
                if let ReportServerIdOutcome::Exception(code, _) = &parsed {
                    warnings.push(format!(
                        "Modbus TCP {target}:{port_number}: Report Server ID (FC 0x11) returned exception 0x{code:02X} ({}).",
                        exception_name(*code)
                    ));
                }
                report_server_id = Some(parsed);
            }
            Err(ExchangeError::IoRecoverable(reason)) => {
                warnings.push(format!(
                    "Modbus TCP {target}:{port_number}: Report Server ID (FC 0x11) {reason}."
                ));
            }
            Err(ExchangeError::Protocol(reason)) => return Err(reason),
        }
    }

    // Build final Finding.
    let ports = vec![port(
        "tcp",
        port_number,
        Source::ModbusTcp,
        json!({ "state": "open" }),
    )];
    let mut fields = BTreeMap::from([("protocols".into(), json!(["modbus-tcp"]))]);
    let mut raw = Map::new();
    let mut field_sources = Map::new();
    raw.insert("unitId".into(), json!(unit_id));

    if !collected_objects.is_empty() {
        raw.insert(
            "functionCode".into(),
            json!(format!("0x{FC_ENCAP_INTERFACE:02X}")),
        );
        raw.insert(
            "meiType".into(),
            json!(format!("0x{MEI_READ_DEVICE_ID:02X}")),
        );
        if let Some(code) = initial_device_id_code {
            raw.insert("readDeviceIdCode".into(), json!(code));
        }
        if let Some(level) = conformity_level {
            raw.insert("conformityLevel".into(), json!(level));
        }
        if let Some(more) = last_more_follows {
            raw.insert("moreFollows".into(), json!(more));
        }
        if let Some(next) = last_next_object_id {
            raw.insert("nextObjectId".into(), json!(next));
        }
        if let Some(frame) = &last_device_id_frame {
            raw.insert("response".into(), json!(hex(frame)));
        }

        let mut objects_json = Map::new();
        for (obj_id, text) in &collected_objects {
            objects_json.insert(format!("0x{obj_id:02X}"), json!(text));
        }
        raw.insert("objects".into(), Value::Object(objects_json));

        apply_device_id_mapping(
            &collected_objects,
            &mut fields,
            &mut raw,
            &mut field_sources,
        );
    } else if let Some((code, frame)) = device_id_exception {
        raw.insert(
            "functionCode".into(),
            json!(format!("0x{FC_ENCAP_EXCEPTION:02X}")),
        );
        raw.insert("exceptionCode".into(), json!(code));
        raw.insert("exceptionName".into(), json!(exception_name(code)));
        raw.insert("response".into(), json!(hex(&frame)));
    } else if let Some(frame) = last_device_id_frame {
        raw.insert(
            "functionCode".into(),
            json!(format!("0x{FC_ENCAP_INTERFACE:02X}")),
        );
        raw.insert(
            "meiType".into(),
            json!(format!("0x{MEI_READ_DEVICE_ID:02X}")),
        );
        raw.insert("response".into(), json!(hex(&frame)));
    }

    if let Some(rsi) = report_server_id {
        match rsi {
            ReportServerIdOutcome::Data(data) => {
                let mut rsi_map = Map::from_iter([
                    ("serverId".into(), json!(data.server_id)),
                    ("payloadHex".into(), json!(data.payload_hex)),
                    ("response".into(), json!(data.response_hex)),
                ]);
                if let Some(status) = data.run_indicator_status {
                    rsi_map.insert("runIndicatorStatus".into(), json!(status));
                }
                if let Some(ascii) = data.ascii {
                    rsi_map.insert("ascii".into(), json!(ascii));
                    fields.insert("description".into(), json!(ascii));
                    field_sources.insert(
                        "description".into(),
                        json!({
                            "functionCode": format!("0x{FC_REPORT_SERVER_ID:02X}"),
                        }),
                    );
                }
                raw.insert("reportServerId".into(), Value::Object(rsi_map));
            }
            ReportServerIdOutcome::Exception(code, frame) => {
                raw.insert(
                    "reportServerId".into(),
                    json!({
                        "functionCode": format!("0x{FC_REPORT_SERVER_ID_EXCEPTION:02X}"),
                        "exceptionCode": code,
                        "exceptionName": exception_name(code),
                        "response": hex(&frame),
                    }),
                );
            }
        }
    }

    if !field_sources.is_empty() {
        raw.insert("fieldSources".into(), Value::Object(field_sources));
    }

    Ok(Some(Finding {
        source: Source::ModbusTcp,
        fields,
        raw: Value::Object(raw),
        ports,
        warnings,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn paginate_device_id(
    session: &mut ModbusSession,
    unit_id: u8,
    read_device_id_code: u8,
    initial_object_id: u8,
    first_next_object_id: u8,
    collected_objects: &mut BTreeMap<u8, String>,
    last_more_follows: &mut Option<u8>,
    last_next_object_id: &mut Option<u8>,
    last_frame: &mut Option<Vec<u8>>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let mut last_requested = initial_object_id;
    let mut seen_starts = BTreeSet::from([initial_object_id]);
    let mut next_object_id = first_next_object_id;
    let mut requests_made = 1usize; // Initial request already counted.

    loop {
        if requests_made >= MAX_DEVICE_ID_PAGES {
            warnings.push(format!(
                "Modbus TCP {}:{}: stopped Read Device Identification (0x{read_device_id_code:02X}) pagination after {MAX_DEVICE_ID_PAGES} requests.",
                session.target, session.port_number
            ));
            break;
        }
        if next_object_id <= last_requested || !seen_starts.insert(next_object_id) {
            warnings.push(format!(
                "Modbus TCP {}:{}: stopped Read Device Identification (0x{read_device_id_code:02X}) pagination due to non-monotonic next object ID 0x{next_object_id:02X}.",
                session.target, session.port_number
            ));
            break;
        }

        let pdu = [
            FC_ENCAP_INTERFACE,
            MEI_READ_DEVICE_ID,
            read_device_id_code,
            next_object_id,
        ];
        requests_made += 1;
        last_requested = next_object_id;

        match session.exchange(unit_id, &pdu).await {
            Ok(frame) => {
                match parse_device_id_frame(&frame, unit_id, read_device_id_code).map_err(
                    |reason| {
                        format!(
                            "Modbus TCP {}:{}: {reason}",
                            session.target, session.port_number
                        )
                    },
                )? {
                    DeviceIdOutcome::Page(page, raw_frame) => {
                        for (obj_id, value) in page.objects {
                            collected_objects.entry(obj_id).or_insert(value);
                        }
                        *last_more_follows = Some(page.more_follows);
                        *last_next_object_id = Some(page.next_object_id);
                        *last_frame = Some(raw_frame);
                        if page.more_follows != 0xFF {
                            break;
                        }
                        next_object_id = page.next_object_id;
                    }
                    DeviceIdOutcome::Exception(code, _) => {
                        warnings.push(format!(
                            "Modbus TCP {}:{}: Read Device Identification (0x{read_device_id_code:02X}) pagination at object 0x{last_requested:02X} returned exception 0x{code:02X} ({}).",
                            session.target,
                            session.port_number,
                            exception_name(code)
                        ));
                        break;
                    }
                }
            }
            Err(ExchangeError::IoRecoverable(reason)) => {
                warnings.push(format!(
                    "Modbus TCP {}:{}: Read Device Identification (0x{read_device_id_code:02X}) pagination {reason}.",
                    session.target, session.port_number
                ));
                break;
            }
            Err(ExchangeError::Protocol(reason)) => return Err(reason),
        }
    }

    Ok(())
}

fn device_id_source(object_id: u8) -> Value {
    json!({
        "functionCode": format!("0x{FC_ENCAP_INTERFACE:02X}"),
        "meiType": format!("0x{MEI_READ_DEVICE_ID:02X}"),
        "objectId": format!("0x{object_id:02X}"),
    })
}

fn apply_device_id_mapping(
    objects: &BTreeMap<u8, String>,
    fields: &mut BTreeMap<String, Value>,
    raw: &mut Map<String, Value>,
    field_sources: &mut Map<String, Value>,
) {
    if let Some(vendor) = objects.get(&OBJECT_VENDOR_NAME) {
        raw.insert("vendorName".into(), json!(vendor));
        fields.insert("vendor".into(), json!(vendor));
        field_sources.insert("vendor".into(), device_id_source(OBJECT_VENDOR_NAME));
    }

    if let Some(product_code) = objects.get(&OBJECT_PRODUCT_CODE) {
        raw.insert("productCode".into(), json!(product_code));
    }
    if let Some(rev) = objects.get(&OBJECT_MAJOR_MINOR_REVISION) {
        raw.insert("majorMinorRevision".into(), json!(rev));
        fields.insert("firmwareVersion".into(), json!(rev));
        field_sources.insert(
            "firmwareVersion".into(),
            device_id_source(OBJECT_MAJOR_MINOR_REVISION),
        );
    }
    if let Some(vendor_url) = objects.get(&OBJECT_VENDOR_URL) {
        raw.insert("vendorUrl".into(), json!(vendor_url));
    }
    if let Some(product_name) = objects.get(&OBJECT_PRODUCT_NAME) {
        raw.insert("productName".into(), json!(product_name));
    }
    if let Some(model_name) = objects.get(&OBJECT_MODEL_NAME) {
        raw.insert("modelName".into(), json!(model_name));
    }
    if let Some(user_app) = objects.get(&OBJECT_USER_APPLICATION_NAME) {
        raw.insert("userApplicationName".into(), json!(user_app));
        fields.insert("name".into(), json!(user_app));
        field_sources.insert(
            "name".into(),
            device_id_source(OBJECT_USER_APPLICATION_NAME),
        );
    }

    let model_name = objects.get(&OBJECT_MODEL_NAME);
    let product_code = objects.get(&OBJECT_PRODUCT_CODE);
    let product_name = objects.get(&OBJECT_PRODUCT_NAME);

    match (model_name, product_code) {
        (Some(mn), Some(pc)) => {
            fields.insert("model".into(), json!(mn));
            field_sources.insert("model".into(), device_id_source(OBJECT_MODEL_NAME));
            if mn != pc {
                fields.insert("catalogNumber".into(), json!(pc));
                field_sources.insert(
                    "catalogNumber".into(),
                    device_id_source(OBJECT_PRODUCT_CODE),
                );
            }
            if let Some(pn) = product_name {
                fields.insert("productFamily".into(), json!(pn));
                field_sources.insert(
                    "productFamily".into(),
                    device_id_source(OBJECT_PRODUCT_NAME),
                );
            }
        }
        (Some(mn), None) => {
            fields.insert("model".into(), json!(mn));
            field_sources.insert("model".into(), device_id_source(OBJECT_MODEL_NAME));
            if let Some(pn) = product_name {
                fields.insert("productFamily".into(), json!(pn));
                field_sources.insert(
                    "productFamily".into(),
                    device_id_source(OBJECT_PRODUCT_NAME),
                );
            }
        }
        (None, Some(pc)) => {
            fields.insert("model".into(), json!(pc));
            field_sources.insert("model".into(), device_id_source(OBJECT_PRODUCT_CODE));
            if let Some(pn) = product_name {
                fields.insert("productFamily".into(), json!(pn));
                field_sources.insert(
                    "productFamily".into(),
                    device_id_source(OBJECT_PRODUCT_NAME),
                );
            }
        }
        (None, None) => {
            if let Some(pn) = product_name {
                fields.insert("model".into(), json!(pn));
                field_sources.insert("model".into(), device_id_source(OBJECT_PRODUCT_NAME));
            }
        }
    }
}

fn build_exception_finding(
    target: Ipv4Addr,
    port_number: u16,
    unit_id: u8,
    function_code: u8,
    exception_code: u8,
    frame: &[u8],
    warnings: Vec<String>,
) -> Finding {
    let exc_name = exception_name(exception_code);
    let fields = BTreeMap::from([("protocols".into(), json!(["modbus-tcp"]))]);
    let raw = json!({
        "unitId": unit_id,
        "functionCode": format!("0x{function_code:02X}"),
        "exceptionCode": exception_code,
        "exceptionName": exc_name,
        "response": hex(frame),
    });
    let ports = vec![port(
        "tcp",
        port_number,
        Source::ModbusTcp,
        json!({ "state": "open" }),
    )];
    let _ = (target, port_number);
    Finding {
        source: Source::ModbusTcp,
        fields,
        raw,
        ports,
        warnings,
    }
}

fn build_mbap_frame(tx_id: u16, unit_id: u8, pdu: &[u8]) -> Vec<u8> {
    let [tx_hi, tx_lo] = tx_id.to_be_bytes();
    let mbap_len = (1 + pdu.len()) as u16;
    let [len_hi, len_lo] = mbap_len.to_be_bytes();
    let mut frame = Vec::with_capacity(7 + pdu.len());
    frame.extend_from_slice(&[tx_hi, tx_lo, 0x00, 0x00, len_hi, len_lo, unit_id]);
    frame.extend_from_slice(pdu);
    frame
}

fn validate_mbap_header(
    header: &[u8; 7],
    expected_tx_id: u16,
    expected_unit_id: u8,
) -> Result<usize, String> {
    let tx_id = u16::from_be_bytes([header[0], header[1]]);
    if tx_id != expected_tx_id {
        return Err(format!(
            "unsolicited or mismatched Transaction ID 0x{tx_id:04X} (expected 0x{expected_tx_id:04X})"
        ));
    }
    let proto_id = u16::from_be_bytes([header[2], header[3]]);
    if proto_id != PROTOCOL_ID {
        return Err(format!(
            "invalid MBAP Protocol ID 0x{proto_id:04X} (expected 0x0000)"
        ));
    }
    let mbap_len = u16::from_be_bytes([header[4], header[5]]) as usize;
    if !(MIN_MBAP_LEN..=MAX_MBAP_LEN).contains(&mbap_len) {
        return Err(format!(
            "invalid MBAP length {mbap_len} (must be between {MIN_MBAP_LEN} and {MAX_MBAP_LEN})"
        ));
    }
    let unit_id = header[6];
    if unit_id != expected_unit_id {
        return Err(format!(
            "mismatched Unit ID 0x{unit_id:02X} (expected 0x{expected_unit_id:02X})"
        ));
    }
    Ok(mbap_len)
}

fn validate_frame_pdu(
    frame: &[u8],
    expected_tx_id: Option<u16>,
    expected_unit_id: u8,
) -> Result<&[u8], String> {
    if frame.len() < 8 || frame.len() > MAX_MODBUS_TCP_FRAME {
        return Err(format!("invalid frame length {}", frame.len()));
    }
    let header: [u8; 7] = frame[..7]
        .try_into()
        .map_err(|_| "truncated MBAP header".to_string())?;
    let tx_id = expected_tx_id.unwrap_or_else(|| u16::from_be_bytes([header[0], header[1]]));
    let mbap_len = validate_mbap_header(&header, tx_id, expected_unit_id)?;
    if frame.len() != 6 + mbap_len {
        return Err(format!(
            "MBAP length {} does not match frame size {}",
            mbap_len,
            frame.len()
        ));
    }
    Ok(&frame[7..])
}

fn parse_device_id_frame(
    frame: &[u8],
    expected_unit_id: u8,
    expected_read_device_id_code: u8,
) -> Result<DeviceIdOutcome, String> {
    let pdu = validate_frame_pdu(frame, None, expected_unit_id)?;
    match pdu[0] {
        FC_ENCAP_EXCEPTION => {
            if pdu.len() != 2 {
                return Err(format!(
                    "malformed Modbus exception PDU length {}",
                    pdu.len()
                ));
            }
            Ok(DeviceIdOutcome::Exception(pdu[1], frame.to_vec()))
        }
        FC_ENCAP_INTERFACE => {
            if pdu.len() < 7 {
                return Err(format!(
                    "truncated FC 0x2B/0x0E response PDU (length {})",
                    pdu.len()
                ));
            }
            if pdu[1] != MEI_READ_DEVICE_ID {
                return Err(format!(
                    "unexpected MEI type 0x{:02X} (expected 0x{MEI_READ_DEVICE_ID:02X})",
                    pdu[1]
                ));
            }
            let read_device_id_code = pdu[2];
            if read_device_id_code != expected_read_device_id_code {
                return Err(format!(
                    "unexpected Read Device ID code 0x{read_device_id_code:02X} (expected 0x{expected_read_device_id_code:02X})"
                ));
            }
            let conformity_level = pdu[3];
            let more_follows = pdu[4];
            let next_object_id = pdu[5];
            let num_objects = pdu[6] as usize;

            let mut objects = Vec::with_capacity(num_objects);
            let mut offset = 7;
            for _ in 0..num_objects {
                if offset + 2 > pdu.len() {
                    return Err("truncated Read Device Identification object header".into());
                }
                let obj_id = pdu[offset];
                let obj_len = pdu[offset + 1] as usize;
                offset += 2;
                if offset + obj_len > pdu.len() {
                    return Err(format!(
                        "truncated Read Device Identification object 0x{obj_id:02X} value"
                    ));
                }
                if let Some(text) = sanitize_text(&pdu[offset..offset + obj_len]) {
                    objects.push((obj_id, text));
                }
                offset += obj_len;
            }
            if offset != pdu.len() {
                return Err(format!(
                    "trailing bytes in FC 0x2B/0x0E response ({} extra bytes)",
                    pdu.len() - offset
                ));
            }
            Ok(DeviceIdOutcome::Page(
                DeviceIdPage {
                    read_device_id_code,
                    conformity_level,
                    more_follows,
                    next_object_id,
                    objects,
                },
                frame.to_vec(),
            ))
        }
        other => Err(format!(
            "unexpected Modbus function code 0x{other:02X} (expected 0x2B or 0xAB)"
        )),
    }
}

fn parse_report_server_id_frame(
    frame: &[u8],
    expected_unit_id: u8,
) -> Result<ReportServerIdOutcome, String> {
    let pdu = validate_frame_pdu(frame, None, expected_unit_id)?;
    match pdu[0] {
        FC_REPORT_SERVER_ID_EXCEPTION => {
            if pdu.len() != 2 {
                return Err(format!(
                    "malformed Modbus exception PDU length {}",
                    pdu.len()
                ));
            }
            Ok(ReportServerIdOutcome::Exception(pdu[1], frame.to_vec()))
        }
        FC_REPORT_SERVER_ID => {
            if pdu.len() < 2 {
                return Err(format!(
                    "truncated FC 0x11 response PDU (length {})",
                    pdu.len()
                ));
            }
            let byte_count = pdu[1] as usize;
            if byte_count == 0 || pdu.len() != 2 + byte_count {
                return Err(format!(
                    "invalid FC 0x11 byte count {byte_count} for PDU length {}",
                    pdu.len()
                ));
            }
            let payload = &pdu[2..];
            let server_id = payload[0];
            let run_indicator_status = (payload.len() >= 2).then_some(payload[1]);
            let ascii = clean_ascii_extract(payload);
            Ok(ReportServerIdOutcome::Data(ReportServerIdData {
                server_id,
                run_indicator_status,
                payload_hex: hex(payload),
                ascii,
                response_hex: hex(frame),
            }))
        }
        other => Err(format!(
            "unexpected Modbus function code 0x{other:02X} (expected 0x11 or 0x91)"
        )),
    }
}

fn clean_ascii_extract(payload: &[u8]) -> Option<String> {
    if payload.len() <= 2 {
        return None;
    }
    let additional = &payload[2..];
    let trimmed_nul = match additional.iter().position(|&b| b == 0) {
        Some(idx) => &additional[..idx],
        None => additional,
    };
    if trimmed_nul.is_empty() {
        return None;
    }
    if !trimmed_nul
        .iter()
        .all(|&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return None;
    }
    let text = std::str::from_utf8(trimmed_nul).ok()?;
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (normalized.len() >= 2 && normalized.chars().any(|c| c.is_ascii_alphanumeric()))
        .then_some(normalized)
}

fn sanitize_text(bytes: &[u8]) -> Option<String> {
    let decoded = String::from_utf8_lossy(bytes);
    let mut cleaned = String::with_capacity(decoded.len());
    for ch in decoded.chars() {
        if ch == '\0' {
            break;
        }
        if ch.is_control() {
            if matches!(ch, '\t' | '\n' | '\r') {
                cleaned.push(' ');
            }
        } else {
            cleaned.push(ch);
        }
    }
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    (!trimmed.is_empty()).then_some(trimmed)
}

fn exception_name(code: u8) -> &'static str {
    match code {
        0x01 => "Illegal Function",
        0x02 => "Illegal Data Address",
        0x03 => "Illegal Data Value",
        0x04 => "Server Device Failure",
        0x05 => "Acknowledge",
        0x06 => "Server Device Busy",
        0x08 => "Memory Parity Error",
        0x0A => "Gateway Path Unavailable",
        0x0B => "Gateway Target Device Failed to Respond",
        _ => "Unknown Exception",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn build_device_id_response_ex(
        tx_id: u16,
        unit_id: u8,
        read_code: u8,
        conformity_level: u8,
        more_follows: u8,
        next_object_id: u8,
        objects: &[(u8, &[u8])],
    ) -> Vec<u8> {
        let mut pdu = vec![
            FC_ENCAP_INTERFACE,
            MEI_READ_DEVICE_ID,
            read_code,
            conformity_level,
            more_follows,
            next_object_id,
            objects.len() as u8,
        ];
        for (id, value) in objects {
            pdu.push(*id);
            pdu.push(value.len() as u8);
            pdu.extend_from_slice(value);
        }
        build_mbap_frame(tx_id, unit_id, &pdu)
    }

    fn build_exception_response(tx_id: u16, unit_id: u8, fc: u8, exc_code: u8) -> Vec<u8> {
        build_mbap_frame(tx_id, unit_id, &[fc | 0x80, exc_code])
    }

    async fn read_mbap_request(socket: &mut TcpStream) -> (u16, u8, Vec<u8>) {
        let mut header = [0u8; 7];
        socket.read_exact(&mut header).await.unwrap();
        let tx_id = u16::from_be_bytes([header[0], header[1]]);
        let mbap_len = u16::from_be_bytes([header[4], header[5]]) as usize;
        let unit_id = header[6];
        let mut pdu = vec![0u8; mbap_len - 1];
        socket.read_exact(&mut pdu).await.unwrap();
        (tx_id, unit_id, pdu)
    }

    #[test]
    fn build_mbap_frame_encodes_safe_readonly_fc2b_mei0e() {
        let req = build_mbap_frame(
            INITIAL_TX_ID,
            0xFF,
            &[
                FC_ENCAP_INTERFACE,
                MEI_READ_DEVICE_ID,
                READ_DEVICE_ID_REGULAR,
                OBJECT_VENDOR_NAME,
            ],
        );
        assert_eq!(
            req,
            [
                0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0xFF, 0x2B, 0x0E, 0x02, 0x00
            ]
        );
    }

    #[test]
    fn maps_device_id_fields_with_model_catalog_family_name_and_vendor_url() {
        let objects = BTreeMap::from([
            (OBJECT_VENDOR_NAME, "Schneider Electric".to_string()),
            (OBJECT_PRODUCT_CODE, "TM241CE24T".to_string()),
            (OBJECT_MAJOR_MINOR_REVISION, "V5.1.2".to_string()),
            (OBJECT_VENDOR_URL, "https://www.se.com".to_string()),
            (OBJECT_PRODUCT_NAME, "Modicon M241".to_string()),
            (OBJECT_MODEL_NAME, "M241 Logic Controller".to_string()),
            (OBJECT_USER_APPLICATION_NAME, "Line-3-PLC".to_string()),
            (0x80, "Extended-Serial-Like-Value".to_string()),
        ]);

        let mut fields = BTreeMap::new();
        let mut raw = Map::new();
        let mut field_sources = Map::new();
        apply_device_id_mapping(&objects, &mut fields, &mut raw, &mut field_sources);

        assert_eq!(fields["vendor"], json!("Schneider Electric"));
        assert_eq!(fields["model"], json!("M241 Logic Controller"));
        assert_eq!(fields["catalogNumber"], json!("TM241CE24T"));
        assert_eq!(fields["productFamily"], json!("Modicon M241"));
        assert_eq!(fields["firmwareVersion"], json!("V5.1.2"));
        assert_eq!(fields["name"], json!("Line-3-PLC"));
        assert!(!fields.contains_key("serialNumber"));
        assert_eq!(raw["vendorUrl"], json!("https://www.se.com"));
        assert_eq!(field_sources["model"]["objectId"], json!("0x05"));
        assert_eq!(field_sources["catalogNumber"]["objectId"], json!("0x01"));
        assert_eq!(field_sources["productFamily"]["objectId"], json!("0x04"));
        assert_eq!(field_sources["name"]["objectId"], json!("0x06"));
    }

    #[test]
    fn maps_product_name_as_model_fallback_when_model_name_and_product_code_absent() {
        let objects = BTreeMap::from([
            (OBJECT_VENDOR_NAME, "WAGO".to_string()),
            (OBJECT_PRODUCT_NAME, "750-8212".to_string()),
        ]);
        let mut fields = BTreeMap::new();
        let mut raw = Map::new();
        let mut field_sources = Map::new();
        apply_device_id_mapping(&objects, &mut fields, &mut raw, &mut field_sources);

        assert_eq!(fields["model"], json!("750-8212"));
        assert!(!fields.contains_key("productFamily"));
        assert_eq!(field_sources["model"]["objectId"], json!("0x04"));
    }

    #[test]
    fn rejects_truncated_oversized_and_mismatched_mbap_frames() {
        // Truncated (< 8 bytes)
        assert!(
            validate_frame_pdu(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0xFF], Some(1), 0xFF).is_err()
        );

        // Mismatched Transaction ID
        let mut wrong_tx = build_device_id_response_ex(
            0x0002,
            0xFF,
            READ_DEVICE_ID_BASIC,
            0x01,
            0x00,
            0x00,
            &[(0x00, b"Vendor")],
        );
        assert!(validate_frame_pdu(&wrong_tx, Some(INITIAL_TX_ID), 0xFF).is_err());

        // Non-zero Protocol ID
        wrong_tx[0..2].copy_from_slice(&INITIAL_TX_ID.to_be_bytes());
        wrong_tx[2..4].copy_from_slice(&[0x00, 0x01]);
        assert!(validate_frame_pdu(&wrong_tx, Some(INITIAL_TX_ID), 0xFF).is_err());

        // Wrong Unit ID
        let mut wrong_unit = build_device_id_response_ex(
            INITIAL_TX_ID,
            0xFF,
            READ_DEVICE_ID_BASIC,
            0x01,
            0x00,
            0x00,
            &[(0x00, b"Vendor")],
        );
        wrong_unit[6] = 0x01;
        assert!(parse_device_id_frame(&wrong_unit, 0xFF, READ_DEVICE_ID_BASIC).is_err());

        // MBAP length mismatch (trailing byte)
        let mut trailing = build_device_id_response_ex(
            INITIAL_TX_ID,
            0xFF,
            READ_DEVICE_ID_BASIC,
            0x01,
            0x00,
            0x00,
            &[(0x00, b"Vendor")],
        );
        trailing.push(0x99);
        assert!(parse_device_id_frame(&trailing, 0xFF, READ_DEVICE_ID_BASIC).is_err());

        // Oversized (> 260 bytes)
        let oversized = vec![0u8; 261];
        assert!(parse_device_id_frame(&oversized, 0xFF, READ_DEVICE_ID_BASIC).is_err());

        // Unexpected function code (e.g. 0x03 Read Holding Registers)
        let wrong_fc = [0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0xFF, 0x03, 0x00];
        assert!(parse_device_id_frame(&wrong_fc, 0xFF, READ_DEVICE_ID_BASIC).is_err());

        // Unexpected Read Device ID code
        let wrong_code = build_device_id_response_ex(
            INITIAL_TX_ID,
            0xFF,
            READ_DEVICE_ID_BASIC,
            0x01,
            0x00,
            0x00,
            &[(0x00, b"Vendor")],
        );
        assert!(parse_device_id_frame(&wrong_code, 0xFF, READ_DEVICE_ID_REGULAR).is_err());
    }

    #[tokio::test]
    async fn unit_id_fallback_handles_gateway_exceptions_0x0a_and_0x0b() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();

            // 1. Unit ID 0xFF -> 0x0A (Gateway Path Unavailable)
            let (tx1, uid1, pdu1) = read_mbap_request(&mut socket).await;
            assert_eq!(uid1, 0xFF);
            assert_eq!(pdu1, [0x2B, 0x0E, 0x02, 0x00]);
            socket
                .write_all(&build_exception_response(tx1, uid1, 0x2B, 0x0A))
                .await
                .unwrap();

            // 2. Unit ID 0x01 -> 0x0B (Gateway Target Device Failed)
            let (tx2, uid2, pdu2) = read_mbap_request(&mut socket).await;
            assert_eq!(tx2, tx1 + 1);
            assert_eq!(uid2, 0x01);
            assert_eq!(pdu2, [0x2B, 0x0E, 0x02, 0x00]);
            socket
                .write_all(&build_exception_response(tx2, uid2, 0x2B, 0x0B))
                .await
                .unwrap();

            // 3. Unit ID 0x00 -> Valid Regular response
            let (tx3, uid3, pdu3) = read_mbap_request(&mut socket).await;
            assert_eq!(tx3, tx2 + 1);
            assert_eq!(uid3, 0x00);
            assert_eq!(pdu3, [0x2B, 0x0E, 0x02, 0x00]);
            let reply = build_device_id_response_ex(
                tx3,
                uid3,
                READ_DEVICE_ID_REGULAR,
                0x02,
                0x00,
                0x00,
                &[
                    (OBJECT_VENDOR_NAME, b"Gateway Vendor"),
                    (OBJECT_MODEL_NAME, b"GW-100"),
                ],
            );
            socket.write_all(&reply).await.unwrap();
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding after unit ID fallback");
        server.await.unwrap();

        assert_eq!(finding.raw["unitId"], json!(0));
        assert_eq!(finding.fields["vendor"], json!("Gateway Vendor"));
        assert_eq!(finding.fields["model"], json!("GW-100"));
        assert_eq!(finding.warnings.len(), 2);
    }

    #[tokio::test]
    async fn unit_id_fallback_reconnects_after_peer_close() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            // First connection: read 0xFF request and close immediately.
            let (mut socket1, _) = listener.accept().await.unwrap();
            let (_tx1, uid1, _pdu1) = read_mbap_request(&mut socket1).await;
            assert_eq!(uid1, 0xFF);
            drop(socket1);

            // Second connection: read 0x01 request and reply.
            let (mut socket2, _) = listener.accept().await.unwrap();
            let (tx2, uid2, pdu2) = read_mbap_request(&mut socket2).await;
            assert_eq!(uid2, 0x01);
            assert_eq!(pdu2, [0x2B, 0x0E, 0x02, 0x00]);
            let reply = build_device_id_response_ex(
                tx2,
                uid2,
                READ_DEVICE_ID_REGULAR,
                0x02,
                0x00,
                0x00,
                &[(OBJECT_VENDOR_NAME, b"Reconnect PLC")],
            );
            socket2.write_all(&reply).await.unwrap();
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding after reconnect");
        server.await.unwrap();

        assert_eq!(finding.raw["unitId"], json!(1));
        assert_eq!(finding.fields["vendor"], json!("Reconnect PLC"));
        assert_eq!(finding.warnings.len(), 1);
    }

    #[tokio::test]
    async fn regular_to_basic_fallback_and_pagination_and_extended_support() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();

            // 1. Regular (0x02) on 0xFF -> Illegal Function (0x01)
            let (tx1, uid1, pdu1) = read_mbap_request(&mut socket).await;
            assert_eq!(uid1, 0xFF);
            assert_eq!(pdu1, [0x2B, 0x0E, 0x02, 0x00]);
            socket
                .write_all(&build_exception_response(tx1, uid1, 0x2B, 0x01))
                .await
                .unwrap();

            // 2. Basic (0x01) on 0xFF -> page 1 with more_follows=0xFF, next=0x02, conformity=0x83 (Extended)
            let (tx2, uid2, pdu2) = read_mbap_request(&mut socket).await;
            assert_eq!(uid2, 0xFF);
            assert_eq!(pdu2, [0x2B, 0x0E, 0x01, 0x00]);
            socket
                .write_all(&build_device_id_response_ex(
                    tx2,
                    uid2,
                    READ_DEVICE_ID_BASIC,
                    0x83,
                    0xFF,
                    0x02,
                    &[
                        (OBJECT_VENDOR_NAME, b"Acme OT"),
                        (OBJECT_PRODUCT_CODE, b"AC-1000"),
                    ],
                ))
                .await
                .unwrap();

            // 3. Basic (0x01) page 2 -> more_follows=0x00
            let (tx3, uid3, pdu3) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu3, [0x2B, 0x0E, 0x01, 0x02]);
            socket
                .write_all(&build_device_id_response_ex(
                    tx3,
                    uid3,
                    READ_DEVICE_ID_BASIC,
                    0x83,
                    0x00,
                    0x00,
                    &[(OBJECT_MAJOR_MINOR_REVISION, b"2.0.1")],
                ))
                .await
                .unwrap();

            // 4. Extended (0x03) at 0x80 -> object 0x80
            let (tx4, uid4, pdu4) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu4, [0x2B, 0x0E, 0x03, 0x80]);
            socket
                .write_all(&build_device_id_response_ex(
                    tx4,
                    uid4,
                    READ_DEVICE_ID_EXTENDED,
                    0x83,
                    0x00,
                    0x00,
                    &[(0x80, b"Rack-A-Slot-1")],
                ))
                .await
                .unwrap();
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding");
        server.await.unwrap();

        assert_eq!(finding.fields["vendor"], json!("Acme OT"));
        assert_eq!(finding.fields["model"], json!("AC-1000"));
        assert_eq!(finding.fields["firmwareVersion"], json!("2.0.1"));
        assert!(!finding.fields.contains_key("serialNumber"));
        assert_eq!(finding.raw["objects"]["0x80"], json!("Rack-A-Slot-1"));
        assert_eq!(
            finding.raw["fieldSources"]["vendor"]["objectId"],
            json!("0x00")
        );
    }

    #[tokio::test]
    async fn pagination_stops_on_non_monotonic_next_object_id() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (tx1, uid1, pdu1) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu1, [0x2B, 0x0E, 0x02, 0x00]);
            // Buggy stack returns more_follows=0xFF with next_object_id=0x00 (not > 0x00)
            socket
                .write_all(&build_device_id_response_ex(
                    tx1,
                    uid1,
                    READ_DEVICE_ID_REGULAR,
                    0x02,
                    0xFF,
                    0x00,
                    &[(OBJECT_VENDOR_NAME, b"LoopGuard Vendor")],
                ))
                .await
                .unwrap();
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding");
        server.await.unwrap();

        assert_eq!(finding.fields["vendor"], json!("LoopGuard Vendor"));
        assert!(
            finding
                .warnings
                .iter()
                .any(|w| w.contains("non-monotonic next object ID"))
        );
    }

    #[tokio::test]
    async fn falls_back_to_fc11_report_server_id_when_fc2b_unsupported() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();

            // 1. Regular (0x02) -> Illegal Function (0x01)
            let (tx1, uid1, pdu1) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu1, [0x2B, 0x0E, 0x02, 0x00]);
            socket
                .write_all(&build_exception_response(tx1, uid1, 0x2B, 0x01))
                .await
                .unwrap();

            // 2. Basic (0x01) -> Illegal Function (0x01)
            let (tx2, uid2, pdu2) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu2, [0x2B, 0x0E, 0x01, 0x00]);
            socket
                .write_all(&build_exception_response(tx2, uid2, 0x2B, 0x01))
                .await
                .unwrap();

            // 3. FC 0x11 Report Server ID -> [0x11, byte_count=12, server_id=0x07, run=0xFF, "Modicon PLC"]
            let (tx3, uid3, pdu3) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu3, [0x11]);
            let mut rsi_pdu = vec![0x11, 13, 0x07, 0xFF];
            rsi_pdu.extend_from_slice(b"Modicon PLC");
            socket
                .write_all(&build_mbap_frame(tx3, uid3, &rsi_pdu))
                .await
                .unwrap();
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding");
        server.await.unwrap();

        assert_eq!(finding.fields["description"], json!("Modicon PLC"));
        assert_eq!(finding.raw["reportServerId"]["serverId"], json!(7));
        assert_eq!(
            finding.raw["reportServerId"]["runIndicatorStatus"],
            json!(255)
        );
        assert_eq!(finding.raw["reportServerId"]["ascii"], json!("Modicon PLC"));
        assert_eq!(
            finding.raw["fieldSources"]["description"]["functionCode"],
            json!("0x11")
        );
    }

    #[tokio::test]
    async fn unit_id_fallback_handles_timeout_on_0xff() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            // 1. Accept 0xFF connection and hold it open without replying so client times out.
            let (mut socket1, _) = listener.accept().await.unwrap();
            let (_tx1, uid1, _pdu1) = read_mbap_request(&mut socket1).await;
            assert_eq!(uid1, 0xFF);

            // 2. Client reconnects for 0x01 and gets a valid response.
            let (mut socket2, _) = listener.accept().await.unwrap();
            let (tx2, uid2, pdu2) = read_mbap_request(&mut socket2).await;
            assert_eq!(uid2, 0x01);
            assert_eq!(pdu2, [0x2B, 0x0E, 0x02, 0x00]);
            let reply = build_device_id_response_ex(
                tx2,
                uid2,
                READ_DEVICE_ID_REGULAR,
                0x02,
                0x00,
                0x00,
                &[(OBJECT_VENDOR_NAME, b"Timeout Fallback PLC")],
            );
            socket2.write_all(&reply).await.unwrap();
            drop(socket1);
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding after timeout fallback");
        server.await.unwrap();

        assert_eq!(finding.raw["unitId"], json!(1));
        assert_eq!(finding.fields["vendor"], json!("Timeout Fallback PLC"));
        assert!(
            finding
                .warnings
                .iter()
                .any(|w| w.contains("0xFF") && w.contains("timed out"))
        );
    }

    #[tokio::test]
    async fn pagination_caps_at_max_device_id_pages() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for page in 0..MAX_DEVICE_ID_PAGES {
                let (tx, uid, pdu) = read_mbap_request(&mut socket).await;
                let expected_start = page as u8;
                assert_eq!(pdu, [0x2B, 0x0E, 0x02, expected_start]);
                let obj = if page == 0 {
                    vec![(OBJECT_VENDOR_NAME, b"Paged Vendor".as_slice())]
                } else {
                    vec![]
                };
                socket
                    .write_all(&build_device_id_response_ex(
                        tx,
                        uid,
                        READ_DEVICE_ID_REGULAR,
                        0x02,
                        0xFF,
                        expected_start + 1,
                        &obj,
                    ))
                    .await
                    .unwrap();
            }
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding");
        server.await.unwrap();

        assert_eq!(finding.fields["vendor"], json!("Paged Vendor"));
        assert!(
            finding
                .warnings
                .iter()
                .any(|w| w.contains("after 8 requests"))
        );
    }

    #[tokio::test]
    async fn fc11_binary_payload_does_not_populate_description() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (tx1, uid1, _) = read_mbap_request(&mut socket).await;
            socket
                .write_all(&build_exception_response(tx1, uid1, 0x2B, 0x01))
                .await
                .unwrap();

            let (tx2, uid2, _) = read_mbap_request(&mut socket).await;
            socket
                .write_all(&build_exception_response(tx2, uid2, 0x2B, 0x01))
                .await
                .unwrap();

            let (tx3, uid3, pdu3) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu3, [0x11]);
            let rsi_pdu = vec![0x11, 4, 0x02, 0x00, 0x80, 0xFF];
            socket
                .write_all(&build_mbap_frame(tx3, uid3, &rsi_pdu))
                .await
                .unwrap();
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding");
        server.await.unwrap();

        assert!(!finding.fields.contains_key("description"));
        assert_eq!(finding.raw["reportServerId"]["serverId"], json!(2));
        assert_eq!(
            finding.raw["reportServerId"]["runIndicatorStatus"],
            json!(0)
        );
        assert!(finding.raw["reportServerId"].get("ascii").is_none());
    }

    #[tokio::test]
    async fn probe_port_handles_connection_refused() {
        let closed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let none = probe_port(Ipv4Addr::LOCALHOST, closed_port).await.unwrap();
        assert!(none.is_none());
    }

    #[tokio::test]
    async fn all_unit_ids_returning_gateway_exception_build_exception_finding() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for (idx, expected_uid) in UNIT_ID_CANDIDATES.iter().enumerate() {
                let (tx, uid, _) = read_mbap_request(&mut socket).await;
                assert_eq!(uid, *expected_uid);
                let exc = if idx % 2 == 0 {
                    EXC_GATEWAY_PATH_UNAVAILABLE
                } else {
                    EXC_GATEWAY_TARGET_FAILED
                };
                socket
                    .write_all(&build_exception_response(tx, uid, 0x2B, exc))
                    .await
                    .unwrap();
            }
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected exception finding");
        server.await.unwrap();

        assert_eq!(finding.raw["unitId"], json!(0x00));
        assert_eq!(finding.raw["functionCode"], json!("0xAB"));
        assert_eq!(finding.raw["exceptionCode"], json!(0x0A));
        assert_eq!(
            finding.raw["exceptionName"],
            json!("Gateway Path Unavailable")
        );
        assert_eq!(finding.warnings.len(), 3);
    }

    #[tokio::test]
    async fn all_unit_ids_closing_returns_error() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            for _ in UNIT_ID_CANDIDATES {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _ = read_mbap_request(&mut socket).await;
                drop(socket);
            }
        });

        let err = match probe_port(Ipv4Addr::LOCALHOST, port_number).await {
            Err(err) => err,
            Ok(_) => panic!("expected error"),
        };
        server.await.unwrap();
        assert!(err.contains("Modbus TCP"));
    }

    #[tokio::test]
    async fn zero_objects_in_device_id_falls_back_to_fc11_and_handles_fc11_exception() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (tx1, uid1, _) = read_mbap_request(&mut socket).await;
            socket
                .write_all(&build_device_id_response_ex(
                    tx1,
                    uid1,
                    READ_DEVICE_ID_REGULAR,
                    0x02,
                    0x00,
                    0x00,
                    &[],
                ))
                .await
                .unwrap();

            let (tx2, uid2, pdu2) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu2, [0x11]);
            socket
                .write_all(&build_exception_response(tx2, uid2, 0x11, 0x01))
                .await
                .unwrap();
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding");
        server.await.unwrap();

        assert_eq!(finding.raw["functionCode"], json!("0x2B"));
        assert_eq!(finding.raw["meiType"], json!("0x0E"));
        assert_eq!(finding.raw["reportServerId"]["functionCode"], json!("0x91"));
        assert_eq!(finding.raw["reportServerId"]["exceptionCode"], json!(1));
        assert!(
            finding
                .warnings
                .iter()
                .any(|w| w.contains("Report Server ID (FC 0x11) returned exception 0x01"))
        );
    }

    #[tokio::test]
    async fn extended_pagination_and_exception_paths_preserve_collected_objects() {
        // 1. Extended pagination (more_follows == 0xFF -> 0x00)
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port_number = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (tx1, uid1, pdu1) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu1, [0x2B, 0x0E, 0x02, 0x00]);
            socket
                .write_all(&build_device_id_response_ex(
                    tx1,
                    uid1,
                    READ_DEVICE_ID_REGULAR,
                    0x83,
                    0x00,
                    0x00,
                    &[(0x00, b"VendorA")],
                ))
                .await
                .unwrap();

            let (tx2, uid2, pdu2) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu2, [0x2B, 0x0E, 0x03, 0x80]);
            socket
                .write_all(&build_device_id_response_ex(
                    tx2,
                    uid2,
                    READ_DEVICE_ID_EXTENDED,
                    0x83,
                    0xFF,
                    0x81,
                    &[(0x80, b"ExtA")],
                ))
                .await
                .unwrap();

            let (tx3, uid3, pdu3) = read_mbap_request(&mut socket).await;
            assert_eq!(pdu3, [0x2B, 0x0E, 0x03, 0x81]);
            socket
                .write_all(&build_device_id_response_ex(
                    tx3,
                    uid3,
                    READ_DEVICE_ID_EXTENDED,
                    0x83,
                    0x00,
                    0x00,
                    &[(0x81, b"ExtB")],
                ))
                .await
                .unwrap();
        });

        let finding = probe_port(Ipv4Addr::LOCALHOST, port_number)
            .await
            .unwrap()
            .expect("expected finding");
        server.await.unwrap();
        assert_eq!(finding.raw["objects"]["0x80"], json!("ExtA"));
        assert_eq!(finding.raw["objects"]["0x81"], json!("ExtB"));

        // 2. Extended returns exception; pagination returns exception / closes mid-page
        let listener2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let server2 = tokio::spawn(async move {
            let (mut socket, _) = listener2.accept().await.unwrap();
            let (tx1, uid1, _) = read_mbap_request(&mut socket).await;
            socket
                .write_all(&build_device_id_response_ex(
                    tx1,
                    uid1,
                    READ_DEVICE_ID_REGULAR,
                    0x03,
                    0xFF,
                    0x01,
                    &[(0x00, b"VendorB")],
                ))
                .await
                .unwrap();
            let (tx2, uid2, _) = read_mbap_request(&mut socket).await;
            socket
                .write_all(&build_exception_response(tx2, uid2, 0x2B, 0x04))
                .await
                .unwrap();
            let (tx3, uid3, _) = read_mbap_request(&mut socket).await;
            socket
                .write_all(&build_exception_response(tx3, uid3, 0x2B, 0x01))
                .await
                .unwrap();
        });

        let finding2 = probe_port(Ipv4Addr::LOCALHOST, port2)
            .await
            .unwrap()
            .expect("expected finding");
        server2.await.unwrap();
        assert_eq!(finding2.fields["vendor"], json!("VendorB"));
        assert!(
            finding2
                .warnings
                .iter()
                .any(|w| w.contains("pagination at object 0x01 returned exception 0x04"))
        );
        assert!(
            finding2.warnings.iter().any(
                |w| w.contains("Extended Read Device Identification (0x03) returned exception")
            )
        );

        // 3. Mid-pagination peer close preserves initial page
        let listener3 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port3 = listener3.local_addr().unwrap().port();
        let server3 = tokio::spawn(async move {
            let (mut socket, _) = listener3.accept().await.unwrap();
            let (tx1, uid1, _) = read_mbap_request(&mut socket).await;
            socket
                .write_all(&build_device_id_response_ex(
                    tx1,
                    uid1,
                    READ_DEVICE_ID_REGULAR,
                    0x02,
                    0xFF,
                    0x01,
                    &[(0x00, b"VendorC")],
                ))
                .await
                .unwrap();
            let _ = read_mbap_request(&mut socket).await;
            drop(socket);
        });
        let finding3 = probe_port(Ipv4Addr::LOCALHOST, port3)
            .await
            .unwrap()
            .expect("expected finding");
        server3.await.unwrap();
        assert_eq!(finding3.fields["vendor"], json!("VendorC"));
        assert!(finding3.warnings.iter().any(|w| w.contains("pagination")));
    }

    #[test]
    fn rejects_malformed_device_id_and_fc11_frames_and_mbap_bounds() {
        // Invalid MBAP length (< 3 and > 254)
        let short_mbap = [0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0xFF, 0x11];
        assert!(validate_frame_pdu(&short_mbap, Some(1), 0xFF).is_err());
        let mut long_mbap = vec![0x00, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF];
        long_mbap.resize(7 + 254, 0x00);
        assert!(validate_frame_pdu(&long_mbap, Some(1), 0xFF).is_err());

        // Malformed 0x2B/0x0E frames
        let bad_exc_len = [0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0xFF, 0xAB, 0x01, 0x02];
        assert!(parse_device_id_frame(&bad_exc_len, 0xFF, READ_DEVICE_ID_REGULAR).is_err());

        let short_2b = [0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0xFF, 0x2B, 0x0E, 0x02];
        assert!(parse_device_id_frame(&short_2b, 0xFF, READ_DEVICE_ID_REGULAR).is_err());

        let wrong_mei = [
            0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0xFF, 0x2B, 0x0D, 0x02, 0x01, 0x00, 0x00, 0x00,
        ];
        assert!(parse_device_id_frame(&wrong_mei, 0xFF, READ_DEVICE_ID_REGULAR).is_err());

        let trunc_obj_hdr = [
            0x00, 0x01, 0x00, 0x00, 0x00, 0x09, 0xFF, 0x2B, 0x0E, 0x02, 0x01, 0x00, 0x00, 0x01,
            0x00,
        ];
        assert!(parse_device_id_frame(&trunc_obj_hdr, 0xFF, READ_DEVICE_ID_REGULAR).is_err());

        let trunc_obj_val = [
            0x00, 0x01, 0x00, 0x00, 0x00, 0x0A, 0xFF, 0x2B, 0x0E, 0x02, 0x01, 0x00, 0x00, 0x01,
            0x00, 0x05,
        ];
        assert!(parse_device_id_frame(&trunc_obj_val, 0xFF, READ_DEVICE_ID_REGULAR).is_err());

        let trailing_2b = [
            0x00, 0x01, 0x00, 0x00, 0x00, 0x09, 0xFF, 0x2B, 0x0E, 0x02, 0x01, 0x00, 0x00, 0x00,
            0x99,
        ];
        assert!(parse_device_id_frame(&trailing_2b, 0xFF, READ_DEVICE_ID_REGULAR).is_err());

        // Malformed FC 0x11 frames
        let bad_rsi_exc = [0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0xFF, 0x91, 0x01, 0x02];
        assert!(parse_report_server_id_frame(&bad_rsi_exc, 0xFF).is_err());

        let zero_rsi_bc = [0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0xFF, 0x11, 0x00];
        assert!(parse_report_server_id_frame(&zero_rsi_bc, 0xFF).is_err());

        let mismatch_rsi_bc = [0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0xFF, 0x11, 0x05, 0x01];
        assert!(parse_report_server_id_frame(&mismatch_rsi_bc, 0xFF).is_err());

        let wrong_rsi_fc = [0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0xFF, 0x03, 0x00];
        assert!(parse_report_server_id_frame(&wrong_rsi_fc, 0xFF).is_err());
    }

    #[test]
    fn device_id_mapping_text_helpers_and_exception_names_cover_all_branches() {
        // (Some(mn), None) + productName
        let mut fields = BTreeMap::new();
        let mut raw = Map::new();
        let mut sources = Map::new();
        let objs1 = BTreeMap::from([
            (OBJECT_MODEL_NAME, "M100".to_string()),
            (OBJECT_PRODUCT_NAME, "FamilyA".to_string()),
        ]);
        apply_device_id_mapping(&objs1, &mut fields, &mut raw, &mut sources);
        assert_eq!(fields["model"], json!("M100"));
        assert_eq!(fields["productFamily"], json!("FamilyA"));

        // (None, Some(pc)) + productName
        fields.clear();
        raw.clear();
        sources.clear();
        let objs2 = BTreeMap::from([
            (OBJECT_PRODUCT_CODE, "PC200".to_string()),
            (OBJECT_PRODUCT_NAME, "FamilyB".to_string()),
        ]);
        apply_device_id_mapping(&objs2, &mut fields, &mut raw, &mut sources);
        assert_eq!(fields["model"], json!("PC200"));
        assert_eq!(fields["productFamily"], json!("FamilyB"));

        // sanitize_text & clean_ascii_extract edge cases
        assert_eq!(sanitize_text(b"\x00\x07\x7F"), None);
        assert_eq!(sanitize_text(b"  ABC\0DEF\t "), Some("ABC".into()));
        assert_eq!(clean_ascii_extract(b"\x01\x02ab\x03"), None);
        assert_eq!(
            clean_ascii_extract(b"\x01\xFFModicon\0"),
            Some("Modicon".into())
        );

        // exception_name arms
        for code in [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08, 0x0A, 0x0B, 0x99] {
            assert!(!exception_name(code).is_empty());
        }
    }
}
