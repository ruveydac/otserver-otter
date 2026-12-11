#!/usr/bin/env python3
"""Run OTserver Otter against the lab and assert its public JSON contract."""

import json
import os
import subprocess
import socket
import threading
import uuid
from pathlib import Path

SCANNER = "/usr/local/bin/otserver-otter"
SCANNER_CONFIG = Path("/usr/local/bin/otter.json")
ARTIFACTS = Path("/artifacts")
SCANNER_MAC = "02:00:00:00:00:02"
DEVICES = {
    "siemens": "02:00:00:00:00:10",
    "ethernet_ip": "02:00:00:00:00:11",
    "bacnet": "02:00:00:00:00:12",
    "fins": "02:00:00:00:00:13",
    "fox": "02:00:00:00:00:14",
    "opcua": "02:00:00:00:00:15",
    "dnp3": "02:00:00:00:00:16",
    "iec61850": "02:00:00:00:00:17",
    "netbios": "02:00:00:00:00:18",
    "smb1": "02:00:00:00:00:19",
    "beckhoff_ads": "02:00:00:00:00:21",
    "modbus": "02:00:00:00:00:22",
    "lldp": "02:00:00:00:00:FE",
}
TARGETS = [f"172.30.0.{number}" for number in range(10, 20)] + ["172.30.0.21", "172.30.0.22"]


def run(*arguments: str, expected_status: int = 0) -> None:
    command = [SCANNER, *arguments]
    print("+", " ".join(command), flush=True)
    result = subprocess.run(command)
    if result.returncode != expected_status:
        raise subprocess.CalledProcessError(result.returncode, command)


def set_snmp(settings: dict) -> None:
    SCANNER_CONFIG.write_text(json.dumps({"snmp": settings}), encoding="utf-8")


def scan(output: Path, targets: list[str], *flags: str, expect_partial: bool = False) -> dict:
    arguments = ["scan"]
    for target in targets:
        arguments.extend(("--target", target))
    arguments.extend(
        (
            "--interface",
            "eth0",
            "--source-mac",
            SCANNER_MAC,
            "--output",
            str(output),
            "--ack-authorized",
            *flags,
        )
    )
    run(*arguments, expected_status=2 if expect_partial else 0)
    run("validate", str(output))
    with output.open(encoding="utf-8") as source:
        result = json.load(source)
    assert result["scan"]["interface"]["addresses"] == ["172.30.0.2"]
    return result


def by_mac(result: dict, mac: str) -> dict:
    return next(device for device in result["devices"] if device["macAddress"] == mac)


def observation(device: dict, source: str) -> dict:
    return next(value for value in device["observations"] if value["source"] == source)


def assert_full(result: dict) -> None:
    assert result["format"] == "otserver-scan" and result["schemaVersion"] == 2
    assert result["scan"].get("partial", False) is False
    assert result["errors"] == []
    assert {device["macAddress"] for device in result["devices"]} == set(DEVICES.values())
    ads_device = by_mac(result, DEVICES["beckhoff_ads"])
    ads = observation(ads_device, "beckhoff-ads")
    assert ads["fields"]["protocols"] == ["beckhoff-ads"]
    assert ads["fields"]["runtimeName"] == "OT-LAB TwinCAT3"
    assert ads["fields"]["runtimeVersion"] == "3.1.4021"
    assert ads["raw"]["runtimePrimaryAmsPort"] == 851
    assert ads["raw"]["amsNetId"] == "172.30.0.21.1.1"
    assert ads["raw"]["discovery"]["outcome"] == "success"
    assert ads["raw"]["collectionComplete"] is True
    modbus_device = by_mac(result, DEVICES["modbus"])
    modbus = observation(modbus_device, "modbus-tcp")
    assert modbus["fields"]["protocols"] == ["modbus-tcp"]
    assert modbus["fields"]["vendor"] == "OTserver Lab"
    assert modbus["fields"]["model"] == "MB-100-TCP"
    assert modbus["fields"]["firmwareVersion"] == "1.2.3"
    assert modbus["fields"]["name"] == "Pump Station 1"
    assert ("tcp:502", "modbus-tcp") in {
        (port["key"], port["source"]) for port in modbus_device["ports"]
    }
    assert ads["raw"]["fieldSources"]["runtimeVersion"]["amsPort"] == 851
    endpoints = {endpoint["amsPort"]: endpoint for endpoint in ads["raw"]["endpoints"]}
    assert set(endpoints) == {10000, 851, 801}
    assert all(endpoint["deviceInfo"]["outcome"] == "success" for endpoint in endpoints.values())
    assert all(endpoint["readState"]["adsState"] == 5 for endpoint in endpoints.values())
    ads_ports = {port["key"] for port in ads_device["ports"] if port["source"] == "beckhoff-ads"}
    assert {"tcp:48898", "udp:48899"} <= ads_ports
    web = [item for item in by_mac(result, DEVICES["fox"])["observations"]
           if (item.get("raw") or {}).get("protocol") in ("http", "https")]
    assert_web(web)

    smb = next(item for item in by_mac(result, DEVICES["netbios"])["observations"]
               if (item.get("raw") or {}).get("protocol") == "smb")
    assert smb["source"] == "os-fingerprint"
    assert smb["fields"]["protocols"] == ["smb"]
    assert smb["raw"]["authenticationCompleted"] is False
    assert smb["raw"]["ntlm"]["names"]["netbiosComputerName"] == "OTTER-NB"
    assert any(port["key"] == "tcp:445" for port in by_mac(result, DEVICES["netbios"])["ports"])
    rpc = next(item for item in by_mac(result, DEVICES["netbios"])["observations"]
               if (item.get("raw") or {}).get("protocol") == "rpc")
    assert rpc["source"] == "os-fingerprint"
    assert rpc["fields"]["protocols"] == ["rpc"]
    assert rpc["raw"]["authenticationCompleted"] is False
    assert rpc["raw"]["ntlm"]["names"]["netbiosComputerName"] == "OTTER-NB"

    legacy = next(item for item in by_mac(result, DEVICES["smb1"])["observations"]
                  if (item.get("raw") or {}).get("protocol") == "smb")
    assert legacy["source"] == "os-fingerprint"
    assert legacy["fields"]["protocols"] == ["smb"]
    assert legacy["raw"]["smbVersion"] == 1
    assert legacy["raw"]["dialect"] == "NT LM 0.12"
    assert legacy["raw"]["extendedSecurity"] is True
    assert legacy["raw"]["ntlm"]["names"]["netbiosComputerName"] == "OTTER-SMB1"
    assert legacy["raw"]["authenticationCompleted"] is False
    assert legacy["warnings"] == []
    assert legacy["raw"]["serverStrings"]["nativeLanMan"].startswith("Samba ")

    siemens = by_mac(result, DEVICES["siemens"])
    sources = {item["source"] for item in siemens["observations"]}
    assert {"arp", "profinet-dcp", "s7", "snmp"} <= sources

    dcp = observation(siemens, "profinet-dcp")
    assert dcp["fields"] | {
        "name": "siemens-plc-1",
        "model": "ET 200SP Lab",
        "ipAddress": "172.30.0.10",
        "networkMask": "255.255.255.0",
        "gatewayAddress": "172.30.0.1",
    } == dcp["fields"]
    assert dcp["raw"] | {
        "vendorId": 42,
        "deviceId": 0x1234,
        "aliasName": "port-001.siemens-plc-1",
        "deviceInstance": 0x0102,
        "oemVendorId": 42,
        "oemDeviceId": 0x5678,
        "rsiProperties": 0x003F,
        "protocolProperties": 0x001F,
        "deviceInitiative": 1,
        "configurationDomainName": "ot-lab-domain",
    } == dcp["raw"]

    s7 = observation(siemens, "s7")
    assert s7["fields"]["vendor"] == "Siemens"
    assert s7["fields"]["model"]
    assert s7["fields"]["firmwareVersion"] == "3.2.6"
    assert s7["raw"]["fieldSources"]["firmwareVersion"]["record"] == 7
    assert s7["raw"]["accessPath"]["destinationTsap"]

    snmp = observation(siemens, "snmp")
    assert snmp["fields"] | {
        "name": "siemens-plc-1",
        "location": "OT Lab / Cell 1",
        "vendor": "Siemens",
        "model": "SIMATIC CPU 315-2 PN/DP",
        "serialNumber": "S7LAB0001",
    } == snmp["fields"]
    interface = next(value for value in siemens["interfaces"] if value["key"] == "ifIndex:1")
    assert interface["macAddress"] == DEVICES["siemens"]
    assert interface["speed"] == 1_000_000_000
    assert interface["adminStatus"] == interface["operStatus"] == "up"
    assert snmp["raw"]["1.0.62439.1.1.1.1.2.1"] == "00112233445566778899AABBCCDDEEFF"
    assert snmp["raw"]["physicalEntities"][0]["serialClaim"]["original"] == "S7LAB0001"
    assert snmp["raw"]["identityComponentRef"] == "entity:1"
    assert snmp["raw"]["serialClaim"]["scope"] == "chassis"
    assert snmp["raw"]["serialClaim"]["componentRef"] == "entity:1"
    assert snmp["raw"]["subject"]["macAddress"] == DEVICES["siemens"]
    uuid.UUID(snmp["raw"]["observationId"])
    module = snmp["raw"]["physicalEntities"][1]
    assert module["ref"] == "entity:2" and module["parentRef"] == "entity:1"
    assert module["parentPosition"] == 2
    assert module["serialClaim"]["scope"] == "module"
    assert module["serialClaim"]["original"] == "MODULELAB0002"
    lldp_port = next(value for value in siemens["ports"] if value["key"] == "lldpPort:1")
    assert lldp_port["vlans"] == [1]
    assert lldp_port["raw"]["lldpDot3"]["maxFrameSize"] == 1500
    assert lldp_port["raw"]["lldpPno"]["portNoS"] == "port-001.siemens-plc-1"
    assert lldp_port["raw"]["lldpPno"]["lpdValue"] == 550
    assert any(
        link["source"] == "lldp"
        and link["local"]["macAddress"] == DEVICES["siemens"]
        and link["remote"]["macAddress"] == DEVICES["ethernet_ip"]
        and link["raw"]["remotePortVlanId"] == 1
        and link["raw"]["remoteDot3"]["maxFrameSize"] == 1500
        and link["raw"]["remotePno"]["portNoS"] == "eth0"
        for link in result["links"]
    )
    pnio = next(
        item
        for item in siemens["observations"]
        if "pnioRecords" in (item.get("raw") or {})
    )
    pnio_records = pnio["raw"]["pnioRecords"]
    assert len(pnio_records) >= 25
    assert {
        "0xF821",
        "0xF840",
        "0xF000",
        "0xAFF0",
        "0xAFF1",
        "0xAFF2",
        "0xAFF3",
        "0xAFF4",
        "0xAFF5",
        "0xF80C",
        "0x802A",
        "0x802B",
        "0x8072",
    } <= {record["index"] for record in pnio_records}
    assert pnio["fields"]["protocols"] == ["profinet", "profinet-pnio"]
    assert (
        pnio["fields"]["manufacturer"]
        == "Chengdu Zongheng Intelligence Control Technology Co., Ltd."
    )
    assert_pnio_components(pnio)

    ethernet_ip = observation(by_mac(result, DEVICES["ethernet_ip"]), "ethernet-ip")
    assert ethernet_ip["fields"] | {
        "name": "OT Lab EtherNet-IP Adapter",
        "model": "OT Lab EtherNet-IP Adapter",
        "vendor": "Rockwell Automation/Allen-Bradley",
        "firmwareVersion": "2.3",
        "serialNumber": "075BCD15",
    } == ethernet_ip["fields"]
    assert ethernet_ip["raw"]["serialClaim"]["scope"] == "adapter"
    assert len(ethernet_ip["raw"]["transportResponses"]) == 2
    enip_ports = {
        (value["key"], value["source"])
        for value in by_mac(result, DEVICES["ethernet_ip"])["ports"]
    }
    assert {("tcp:44818", "ethernet-ip"), ("udp:44818", "ethernet-ip")} <= enip_ports

    bacnet = observation(by_mac(result, DEVICES["bacnet"]), "bacnet")
    assert bacnet["fields"] | {
        "name": "BACnet Basic Device",
        "model": "GNU Basic Server Model 42",
        "description": "BACnet Basic Server Device",
        "location": "GNU Basic Building",
        "vendor": "BACnet Stack at SourceForge",
    } == bacnet["fields"]
    assert bacnet["raw"]["instanceNumber"] == 12001
    assert bacnet["fields"]["applicationSoftwareVersion"] == bacnet["raw"]["applicationSoftware"]
    assert bacnet["fields"]["applicationSoftwareVersion"]

    fins = observation(by_mac(result, DEVICES["fins"]), "omron-fins")
    assert fins["fields"] | {
        "name": "CJ2M-CPU32",
        "model": "CJ2M-CPU32",
        "vendor": "Omron",
        "firmwareVersion": "02.01",
    } == fins["fields"]
    fins_ports = {value["key"] for value in by_mac(result, DEVICES["fins"])["ports"]}
    assert {"tcp:9600", "udp:9600"} <= fins_ports

    fox = observation(by_mac(result, DEVICES["fox"]), "niagara-fox")
    assert fox["fields"] | {
        "name": "niagara-station-1",
        "operatingSystem": "QNX",
        "vendor": "Tridium",
        "applicationName": "Station",
        "applicationSoftwareVersion": "4.13.1",
        "runtimeName": "Java HotSpot",
        "runtimeVersion": "17",
    } == fox["fields"]
    fox_ports = {value["key"]: value["raw"] for value in by_mac(result, DEVICES["fox"])["ports"]}
    assert fox_ports["tcp:1911"]["tls"] is False
    assert fox_ports["tcp:4911"]["tls"] is True
    assert {(reply["port"], reply["tls"]) for reply in fox["raw"]["transportResponses"]} == {(1911, False), (4911, True)}
    assert "firmwareVersion" not in fox["fields"]

    dnp3 = observation(by_mac(result, DEVICES["dnp3"]), "dnp3")
    assert dnp3["fields"] | {
        "name": "dnp3-outstation-1",
        "model": "OT Lab RTU 3000",
        "vendor": "OT Lab Automation",
        "firmwareVersion": "4.2.1",
        "hardwareVersion": "rev C",
        "serialNumber": "DNPLAB0001",
        "location": "OT Lab / Cell 2",
    } == dnp3["fields"]
    assert dnp3["raw"]["outstationAddress"] == 1
    assert dnp3["raw"]["masterAddress"] == 1
    assert dnp3["raw"]["hardwareVersion"] == "rev C"
    assert dnp3["raw"]["idCode"] == "OTLAB-DNP3-1"
    assert dnp3["raw"]["conformance"] == 3
    assert dnp3["raw"]["iin1"] == "02" and dnp3["raw"]["iin2"] == "00"
    assert dnp3["raw"]["attributes"]["247"] == "dnp3-outstation-1"
    assert dnp3["warnings"] == []
    dnp3_ports = {value["key"] for value in by_mac(result, DEVICES["dnp3"])["ports"]}
    assert "tcp:20000" in dnp3_ports

    iec61850_device = by_mac(result, DEVICES["iec61850"])
    iec61850 = observation(iec61850_device, "iec61850")
    assert iec61850["fields"] | {
        "name": "IEC 61850 Breaker IED",
        "vendor": "OT Lab Automation",
        "model": "IEC 61850 Breaker IED",
        "serialNumber": "IEDLAB0001",
        "hardwareVersion": "HW-2",
        "firmwareVersion": "1.6.2",
        "location": "OT Lab / Substation 1",
        "health": "ok",
        "physicalHealth": True,
        "position": "off",
        "blockedOpen": False,
        "blockedClose": False,
        "operationCount": 42,
    } == iec61850["fields"]
    assert iec61850["raw"]["logicalDevices"] == ["OTTERIEDLD0"]
    logical_nodes = iec61850["raw"]["logicalNodes"]["OTTERIEDLD0"]
    assert set(logical_nodes) == {"LLN0", "LPHD1", "XCBR1"}
    assert "DC$PhyNam$vendor" in logical_nodes["LPHD1"]
    assert "ST$Pos$stVal" in logical_nodes["XCBR1"]
    assert iec61850["raw"]["values"]["OTTERIEDLD0/LPHD1.PhyNam.vendor[DC]"] == "OT Lab Automation"
    assert iec61850["raw"]["values"]["OTTERIEDLD0/LLN0.Health.stVal[ST]"] == 1
    assert iec61850["raw"]["values"]["OTTERIEDLD0/XCBR1.OpCnt.stVal[ST]"] == 42
    assert iec61850["raw"]["normalizedLogicalDevice"] == "OTTERIEDLD0"
    assert iec61850["raw"]["serialClaim"]["scope"] == "physical-device"
    assert iec61850["raw"]["fieldSources"]["serialNumber"] == "mms:OTTERIEDLD0/LPHD1"
    nodes = {node["ref"]: node for node in iec61850["raw"]["nodeObservations"]}
    assert nodes["mms:OTTERIEDLD0/XCBR1"]["fields"]["operationCount"] == 42
    assert nodes["mms:OTTERIEDLD0/LPHD1"]["serialClaim"]["original"] == "IEDLAB0001"
    assert iec61850["warnings"] == []
    assert iec61850["raw"]["values"]["OTTERIEDLD0/XCBR1.Pos.stVal[ST]"] == {
        "padding": 6,
        "data": "40",
    }
    assert not any("IEC 61850" in warning for warning in result["warnings"])
    iec61850_ports = {value["key"] for value in iec61850_device["ports"]}
    assert "tcp:102" in iec61850_ports

    opcua = observation(by_mac(result, DEVICES["opcua"]), "opc-ua")
    assert opcua["fields"] | {
        "name": "LAB-ASSET-1",
        "vendor": "OT Lab Manufacturing",
        "model": "OPC UA Lab Device",
        "serialNumber": "OPCLAB0001",
        "softwareRevision": "2.1.0",
        "hardwareVersion": "A1",
        "patchIdentifiers": ["LAB-PATCH-1"],
        "location": "Plant1/Line3/Cell2",
        "description": "Test Device",
        "status": "online",
    } == opcua["fields"]
    assert "opc-ua" in opcua["fields"].get("protocols", [])
    assert "firmwareVersion" not in opcua["fields"]
    assert opcua["raw"]["endpoints"][0]["securityPolicyUri"]
    assert opcua["raw"]["serverBuildInfo"]["fields"]["SoftwareVersion"]
    assert opcua["raw"]["serverBuildInfo"]["subject"] == "server-application"
    assets = opcua["raw"]["assets"]
    assert len(assets) == 2
    assert opcua["raw"]["normalizedAssetRef"] == assets[0]["ref"]
    assert opcua["raw"]["serialClaim"]["scope"] == "asset"
    assert assets[1]["fields"]["model"] == "Secondary Device"
    assert assets[1]["fields"]["hardwareVersion"] == "B2"
    assert assets[1]["serialClaim"]["original"] == "OPCLAB0002"
    assert assets[1]["serialClaim"]["componentRef"] == assets[1]["ref"]
    opcua_ports = {value["key"] for value in by_mac(result, DEVICES["opcua"])["ports"]}
    assert "tcp:4840" in opcua_ports

    netbios_device = by_mac(result, DEVICES["netbios"])
    netbios = observation(netbios_device, "netbios")
    assert netbios["fields"]["name"] == "OTTER-NB"
    assert netbios["fields"]["protocols"] == ["netbios"]
    assert netbios["fields"]["macAddress"] == DEVICES["netbios"]
    assert netbios["raw"]["workgroup"] == "OTLAB"
    assert any(
        name["name"] == "OTTER-NB" and name["suffix"] == 0 and not name["group"]
        for name in netbios["raw"]["names"]
    )
    assert len(netbios["raw"]["unitId"]) == 17
    assert netbios["raw"]["response"]
    assert ("udp:137", "netbios") in {
        (port["key"], port["source"]) for port in netbios_device["ports"]
    }


def assert_web(observations: list[dict]) -> None:
    assert len(observations) == 2
    for item in observations:
        raw = item["raw"]
        tls = raw["protocol"] == "https"
        assert item["source"] == raw["protocol"] and item["warnings"] == []
        assert raw["statusCode"] == (503 if tls else 200)
        assert raw["title"] == "Niagara & Web Panel"
        assert raw["server"] == "OT-Lab-Web/1.0"
        assert raw["listeners"][0]["port"] == (443 if tls else 80)
        assert not {"name", "operatingSystem", "firmwareVersion"} & item["fields"].keys()
        if tls:
            assert raw["certificateValidation"] is False


def verify_http(run_id: str) -> None:
    web_flags = tuple(f"--no-{protocol}" for protocol in (
        "profinet", "s7", "enip", "bacnet", "fins", "fox", "dnp3", "iec61850",
        "opcua", "snmp", "lldp", "netbios", "smb", "rpc", "ads",
    ))
    for mode in ("enabled", "disabled", "unresolved"):
        path = ARTIFACTS / f"http-{mode}-{run_id}.otserver.json"
        flags = {"enabled": (), "disabled": ("--no-http",), "unresolved": ("--no-arp",)}[mode]
        result = scan(path, ["172.30.0.14"], *web_flags, *flags)
        if mode == "unresolved":
            assert result["devices"] == []
            assert_web(result["unresolved"])
            assert all("macAddress" not in item for item in result["unresolved"])
        else:
            device = by_mac(result, DEVICES["fox"])
            web = [item for item in device["observations"]
                   if (item.get("raw") or {}).get("protocol") in ("http", "https")]
            if mode == "disabled":
                assert web == []
                assert not {"tcp:80", "tcp:443"} & {port["key"] for port in device["ports"]}
            else:
                assert_web(web)
            os.chmod(path, 0o666)
    print("HTTP/HTTPS virtual lab passed (headers, title, invalid certificate, disablement, endpoint scope).", flush=True)


def verify_ads(run_id: str) -> None:
    other_protocols = (
        "--no-profinet", "--no-s7", "--no-enip", "--no-bacnet", "--no-fins",
        "--no-fox", "--no-dnp3", "--no-iec61850", "--no-netbios", "--no-smb",
        "--no-rpc", "--no-http", "--no-opcua", "--no-snmp", "--no-lldp",
    )
    path = ARTIFACTS / f"beckhoff-ads-explicit-netid-{run_id}.otserver.json"
    result = scan(
        path,
        ["172.30.0.21"],
        *other_protocols,
        "--no-arp",
        "--ads-target-netid",
        "172.30.0.21=172.30.0.21.1.1",
        "--ads-port",
        "851",
    )
    assert result["devices"] == [] and len(result["unresolved"]) == 1
    evidence = observation({"observations": result["unresolved"]}, "beckhoff-ads")
    assert evidence["raw"]["discovery"]["outcome"] == "configured"
    assert evidence["fields"]["runtimeName"] == "OT-LAB TwinCAT3"
    assert evidence["raw"]["runtimePrimaryAmsPort"] == 851
    assert len(evidence["raw"]["endpoints"]) == 1
    assert evidence["raw"]["endpoints"][0]["amsPort"] == 851
    assert all(listener["port"] != 48899 for listener in evidence["raw"].get("listeners", []))
    assert "macAddress" not in evidence and "macAddress" not in evidence["fields"]
    os.chmod(path, 0o666)

    disabled_path = ARTIFACTS / f"beckhoff-ads-disabled-{run_id}.otserver.json"
    disabled = scan(disabled_path, ["172.30.0.21"], *other_protocols, "--no-ads")
    disabled_device = by_mac(disabled, DEVICES["beckhoff_ads"])
    assert not any(item["source"] == "beckhoff-ads" for item in disabled_device["observations"])
    assert not any(port["source"] == "beckhoff-ads" for port in disabled_device["ports"])
    os.chmod(disabled_path, 0o666)
    print("Beckhoff ADS virtual lab passed (ServerInfo, AMS reads, explicit NetID, disablement).", flush=True)


def assert_v3(result: dict) -> None:
    assert result["errors"] == [] and result["scan"].get("partial", False) is False
    assert len(result["devices"]) == 1
    device = by_mac(result, DEVICES["siemens"])
    snmp = observation(device, "snmp")
    assert snmp["fields"]["name"] == "siemens-plc-1"
    assert snmp["fields"]["serialNumber"] == "S7LAB0001"


def assert_pnio(result: dict) -> None:
    assert result["format"] == "otserver-scan" and result["schemaVersion"] == 2
    assert result["scan"].get("partial", False) is False
    assert result["errors"] == []
    assert len(result["devices"]) == 1
    device = by_mac(result, DEVICES["siemens"])
    pnio = next(
        item
        for item in device["observations"]
        if "pnioRecords" in (item.get("raw") or {})
    )
    records = pnio["raw"]["pnioRecords"]
    assert len(records) >= 25
    assert {
        "0xF821",
        "0xF840",
        "0xF000",
        "0xAFF0",
        "0xAFF1",
        "0xAFF2",
        "0xAFF3",
        "0xAFF4",
        "0xAFF5",
        "0xF80C",
        "0x802A",
        "0x802B",
        "0x8072",
    } <= {record["index"] for record in records}
    assert pnio["fields"]["protocols"] == ["profinet", "profinet-pnio"]
    assert (
        pnio["fields"]["manufacturer"]
        == "Chengdu Zongheng Intelligence Control Technology Co., Ltd."
    )
    by_index = {record["index"]: record["parsed"] for record in records}
    assert by_index["0xF821"]["apis"][0]["api"] == 0
    assert [module["slot"] for module in by_index["0xF000"]["apis"][0]["modules"]] == [0, 1]
    assert by_index["0xAFF0"]["softwareRevision"] == "V1.2.3"
    assert by_index["0xAFF0"]["imSupported"] == 0x003E
    assert (
        by_index["0xAFF0"]["manufacturerName"]
        == "Chengdu Zongheng Intelligence Control Technology Co., Ltd."
    )
    assert (
        by_index["0xAFF0"]["profileName"]
        == "PROFIBUS: reserved for Device IDs; PROFINET: reserved for Profile IDs"
    )
    assert by_index["0xAFF1"]["function"] == "FUNCTION"
    assert by_index["0xAFF5"]["im5Data"][0]["imSoftwareRevision"] == "V1.2.3"
    assert (
        by_index["0xAFF5"]["im5Data"][0]["vendorName"]
        == "Chengdu Zongheng Intelligence Control Technology Co., Ltd."
    )
    assert len(by_index["0xAFF5"]["assetManagementBlocks"]) == 3
    assert by_index["0xF80C"]["entries"][0]["severity"] == "maintenance-required"
    assert by_index["0x802A"]["ports"][0]["portId"] == "port-001"
    assert by_index["0x802A"]["ports"][0]["linkState"]["link"] == "up"
    assert by_index["0x802B"]["checks"][0]["slot"] == 0
    assert by_index["0x8072"]["statistics"][0]["counters"]["ifInOctets"] == 1
    assert "pnio:0:0:32769" in {
        entity["ref"] for entity in pnio["raw"]["physicalEntities"]
    }
    assert_pnio_components(pnio)


def assert_pnio_components(pnio: dict) -> None:
    uuid.UUID(pnio["raw"]["observationId"])
    assert pnio["raw"]["subject"]["macAddress"] == DEVICES["siemens"]
    entities = {entity["ref"]: entity for entity in pnio["raw"]["physicalEntities"]}
    for record in pnio["raw"]["pnioRecords"]:
        if record["index"] != "0xAFF0":
            continue
        api, slot, subslot = record["api"], record["slot"], record["subslot"]
        ref = f"pnio:{api}:{slot}:{subslot}"
        entity = entities[ref]
        assert entity["parentRef"] == f"pnio:{api}:{slot}"
        assert entity["parentRef"] in entities
        assert entity["parentPosition"] == subslot
        assert entity["catalogNumber"] == record["parsed"]["orderId"]
        assert entity["hardwareRevision"] == record["parsed"]["hardwareRevision"]
        assert entity["softwareRevision"] == record["parsed"]["softwareRevision"]
        assert entity["serialClaim"]["scope"] == "submodule"
        assert entity["serialClaim"]["componentRef"] == ref
        assert entity["serialClaim"]["original"] == record["parsed"]["serialNumber"]
    port = entities.get("pnio:0:0:32769")
    if port is not None:
        assert port["class"] == "port"
        assert port["portId"] == "port-001"
        assert port["linkState"]["port"] == "forwarding"
        assert port["linkState"]["link"] == "up"
        assert port["statistics"][0]["counters"]["ifInOctets"] == 1


def assert_pnio_fallback(result: dict) -> None:
    assert result["errors"] == []
    assert len(result["devices"]) == 1
    device = by_mac(result, DEVICES["siemens"])
    assert observation(device, "arp")["fields"]["ipAddress"] == "172.30.0.10"
    pnio = observation(device, "profinet-dcp")
    assert pnio["fields"]["softwareRevision"] == "V1.2.3"
    assert pnio["ipAddress"] == "172.30.0.10"
    assert {record["index"] for record in pnio["raw"]["pnioRecords"]} == {
        "0xAFF0", "0xAFF1", "0xAFF3", "0xAFF4", "0xAFF5", "0xF80C",
    }
    assert len(pnio["warnings"]) == 4
    for index in ("0xF821", "0xF840", "0xF000", "0xAFF2"):
        assert any(index in warning and "DE80B000" in warning for warning in pnio["warnings"])
        assert any(index in warning and "172.30.0.10" in warning for warning in result["warnings"])
    assert_pnio_components(pnio)


def main() -> None:
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex[:8]
    if os.environ.get("OTTER_PNIO_ONLY") == "1":
        fallback = os.environ.get("OTTER_PNIO_FALLBACK_TEST") == "1"
        path = ARTIFACTS / f"pnio-{run_id}.otserver.json"
        result = scan(
            path,
            ["172.30.0.10"],
            *([] if fallback else ["--no-arp"]),
            "--no-protocols",
            "--no-snmp",
            "--no-lldp",
            expect_partial=fallback,
        )
        if fallback:
            assert_pnio_fallback(result)
        else:
            assert_pnio(result)
        os.chmod(path, 0o666)
        print("OTserver Otter PNIO virtual lab passed.", flush=True)
        return
    full_path = ARTIFACTS / f"full-scan-{run_id}.otserver.json"
    v3_path = ARTIFACTS / f"snmp-v3-{run_id}.otserver.json"
    netbios_disabled_path = ARTIFACTS / f"netbios-disabled-{run_id}.otserver.json"
    netbios_unresolved_path = ARTIFACTS / f"netbios-unresolved-{run_id}.otserver.json"
    set_snmp({"version": "2c", "community": "lab-public"})
    verify_http(run_id)
    verify_ads(run_id)
    # Linux bridges suppress reserved LLDP multicast. Emit the independent fixture in the
    # scanner's network namespace to exercise AF_PACKET reception without bridge privileges.
    stopped = threading.Event()
    def emit_lldp() -> None:
        def tlv(kind: int, value: bytes) -> bytes:
            return ((kind << 9) | len(value)).to_bytes(2, "big") + value
        # A distinct source avoids moving a responder's MAC in the bridge forwarding table.
        frame = bytes.fromhex("0180C200000E0200000000FE88CC") + b"".join([
            tlv(1, bytes.fromhex("040200000000FE")), tlv(2, b"\x05eth0"),
            tlv(3, b"\x00\x78"), tlv(5, b"passive-lab"),
            tlv(127, bytes.fromhex("0012BB08") + b"LLDP-SERIAL-1"), tlv(0, b""),
        ])
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
            sender.bind(("eth0", 0))
            while not stopped.wait(0.5):
                sender.send(frame)
    emitter = threading.Thread(target=emit_lldp)
    emitter.start()
    try:
        full = scan(full_path, TARGETS)
    finally:
        stopped.set()
        emitter.join()
    assert_full(full)
    passive = observation(by_mac(full, DEVICES["lldp"]), "lldp")
    assert passive["raw"]["acquisition"]["mechanism"] == "passive-announcement"
    assert passive["fields"]["serialNumber"] == "LLDP-SERIAL-1"
    snmp = observation(by_mac(full, DEVICES["siemens"]), "snmp")
    assert snmp["raw"]["physicalEntities"][0]["uuid"] == "00112233445566778899AABBCCDDEEFF"
    assert snmp["fields"]["serialNumber"] == "S7LAB0001"
    assert any(link["raw"].get("remoteInventory", {}).get("serialNumber", {}).get("value") == "NEIGHBOR-SERIAL" for link in full["links"])
    enip = observation(by_mac(full, DEVICES["ethernet_ip"]), "ethernet-ip")
    assert len(enip["raw"]["cipReads"]) == 3
    assert enip["raw"]["cipReads"][0]["outcome"] == "success"
    assert enip["raw"]["cipReads"][0]["value"]["productCode"] == enip["raw"]["productCode"]
    dnp3 = observation(by_mac(full, DEVICES["dnp3"]), "dnp3")
    assert dnp3["raw"]["configurationId"] == "0A1B2C3D"
    assert dnp3["raw"]["attributeRecords"][0]["dataType"] == 1
    partial_path = ARTIFACTS / f"fins-partial-{run_id}.otserver.json"
    partial_flags = [f"--no-{protocol}" for protocol in ("profinet", "s7", "enip", "bacnet", "fox", "dnp3", "iec61850", "opcua", "snmp", "lldp", "netbios", "smb", "rpc", "ads")]
    partial = scan(partial_path, ["172.30.0.20"], *partial_flags, expect_partial=True)
    assert partial["scan"]["partial"] is True
    fins = observation(by_mac(partial, "02:00:00:00:00:20"), "omron-fins")
    assert fins["fields"]["model"] == "CJ2M-CPU32" and fins["warnings"]
    assert fins["raw"]["transportResponses"][0]["transport"] == "udp"
    os.chmod(partial_path, 0o666)
    set_snmp(
        {
            "version": "3",
            "username": "inventory",
            "contextName": "lab-public",
            "authProtocol": "sha256",
            "authPassword": "lab-auth-password",
            "privacyProtocol": "aes128",
            "privacyPassword": "lab-privacy-password",
        }
    )
    assert_v3(
        scan(
            v3_path,
            ["172.30.0.10"],
            "--no-protocols",
            "--no-profinet",
            "--no-lldp",
        )
    )
    native_flags = (
        "--no-profinet", "--no-s7", "--no-enip", "--no-bacnet", "--no-fins",
        "--no-fox", "--no-dnp3", "--no-iec61850", "--no-opcua", "--no-snmp", "--no-lldp",
        "--no-http",
        "--no-ads",
        "--no-modbus-tcp",
    )
    netbios_flags = (*native_flags, "--no-smb", "--no-rpc")
    disabled = scan(netbios_disabled_path, ["172.30.0.18"], *netbios_flags, "--no-netbios")
    disabled_device = by_mac(disabled, DEVICES["netbios"])
    assert not any(item["source"] == "netbios" for item in disabled_device["observations"])
    assert not any(port["source"] == "netbios" for port in disabled_device["ports"])
    unresolved = scan(netbios_unresolved_path, ["172.30.0.18"], *netbios_flags, "--no-arp")
    assert unresolved["devices"] == [] and len(unresolved["unresolved"]) == 1
    netbios = unresolved["unresolved"][0]
    assert netbios["source"] == "netbios" and netbios["fields"]["name"] == "OTTER-NB"
    assert "macAddress" not in netbios and "macAddress" not in netbios["fields"]
    assert netbios["raw"]["subject"]["kind"] == "endpoint"
    assert netbios["raw"]["listeners"][0]["port"] == 137
    for disabled_protocol, expected_protocol in [("smb", "rpc"), ("rpc", "smb")]:
        path = ARTIFACTS / f"windows-{expected_protocol}-unresolved-{run_id}.otserver.json"
        result = scan(path, ["172.30.0.18"], *native_flags, "--no-netbios", "--no-arp", f"--no-{disabled_protocol}")
        assert result["devices"] == [] and len(result["unresolved"]) == 1
        evidence = result["unresolved"][0]
        assert evidence["source"] == "os-fingerprint"
        assert evidence["raw"]["protocol"] == expected_protocol
        assert evidence["raw"]["subject"]["kind"] == "endpoint"
        assert "macAddress" not in evidence and "macAddress" not in evidence["fields"]
        assert evidence["raw"]["authenticationCompleted"] is False
        os.chmod(path, 0o666)
    for disabled in [False, True]:
        path = ARTIFACTS / f"smb1-{'disabled' if disabled else 'unresolved'}-{run_id}.otserver.json"
        result = scan(path, ["172.30.0.19"], *native_flags, "--no-netbios", "--no-rpc", "--no-arp", *(["--no-smb"] if disabled else []))
        assert result["devices"] == []
        assert len(result["unresolved"]) == (0 if disabled else 1)
        if not disabled:
            legacy = result["unresolved"][0]
            assert legacy["raw"]["smbVersion"] == 1
            assert legacy["raw"]["subject"]["kind"] == "endpoint"
            assert "macAddress" not in legacy and "macAddress" not in legacy["fields"]
        os.chmod(path, 0o666)
    for artifact in (full_path, v3_path, netbios_disabled_path, netbios_unresolved_path):
        os.chmod(artifact, 0o666)
    print("OTserver Otter virtual lab passed.", flush=True)


if __name__ == "__main__":
    subprocess.run(["python3", str(Path(__file__).with_name("controller_verify.py")), SCANNER], check=True)
    main()
