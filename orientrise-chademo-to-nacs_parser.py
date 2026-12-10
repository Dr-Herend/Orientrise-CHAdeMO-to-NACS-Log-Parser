#!/usr/bin/env python3
"""
Parser for Orientrise CHAdeMO Charger to NACS Vehicle EV Adapter Log Dumps.

Copyright (c) 2026 Dr-Herend

Parses raw binary log dumps and decodes:
 - text logs
 - CHAdeMO CAN frame batches (IEEE Std 2030.1.1-2021)
 - ISO 15118 V2GTP/EXI packets.

Usage:
# Print human-readable diagnostic logs from a raw .bin file
python3 orientrise-chademo-to-nacs_parser SECC_xxxx_LOGS.bin

# Export to JSON
python3 orientrise-chademo-to-nacs_parser SECC_xxxx_LOGS.bin --json parsed_dump.json

This software is released under the MIT License.
https://opensource.org/license/mit/
SPDX-License-Identifier: MIT

"""

import argparse
import json
import struct
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Dict, Any, Optional


# Record type identifiers observed in the flash log format
RECORD_TYPES = {
    0x04: "SLEEP_LOG",      # Plain ASCII string payload (no sub-timestamp)
    0x05: "V2G_PACKET_BUF", # Buffered V2GTP / ISO 15118 EXI packet (4B tick + V2GTP)
    0x06: "CAN_BATCH",      # Array of 16-byte CAN frames (4B tick + 4B ID + 8B data)
    0x09: "TEXT_LOG",       # 4B millisecond/sub-tick timestamp + null-terminated ASCII
    0x0A: "V2G_RX",         # Received V2GTP / ISO 15118 EXI packet (4B tick + V2GTP)
    0x0B: "V2G_TX",         # Transmitted V2GTP / ISO 15118 EXI packet (4B tick + V2GTP)
}

# CHAdeMO CAN IDs per IEEE Std 2030.1.1-2021 (Tables A.14, A.20, A.25)
CHADEMO_CAN_NAMES = {
    0x100: "H100 (EV Battery Limits)",
    0x101: "H101 (EV Charge Time & Capacity)",
    0x102: "H102 (EV Charging Status & Target)",
    0x108: "H108 (EVSE Capabilities)",
    0x109: "H109 (EVSE Present Output & Status)",
    0x110: "H110 (EV Extended Dynamic Control)",
    0x118: "H118 (EVSE Extended Dynamic & High-Voltage)",
    0x200: "H200 (EV Discharge Limits & Current)",
    0x201: "H201 (EV Discharge Sequence & Remaining Capacity)",
    0x208: "H208 (EVSE Discharge Present & Minimums)",
    0x209: "H209 (EVSE Discharge Sequence & Remaining Time)",
    0x700: "H700 (EV Manufacturer & Error Codes)",
    0x708: "H708 (EVSE Manufacturer & Error Codes)",
}

# CHAdeMO Control Protocol Number definitions (IEEE Std 2030.1.1-2021)
CHADEMO_PROTOCOL_VERSIONS = {
    0x00: "CHAdeMO 0.9 / Before 0.9.1 (Legacy)",
    0x01: "CHAdeMO 0.9.1 (Basic charging & welding detection)",
    0x02: "CHAdeMO 1.0 / 1.1 / 1.2 (Standard charging, V2H/V2G, Dynamic Control)",
    0x03: "CHAdeMO 2.0 / 2.0.1–2.0.4 (High-power / High-voltage up to 400 kW / 1000 V)",
}

# EV Automaker / EVSE Manufacturer Identification Codes (IEEE Std 2030.1.1-2021 Table A.25)
CHADEMO_MANUFACTURER_CODES = {
    0x01: "Tokyo Electric Power Company (TEPCO)",
    0x02: "Nissan Motor",
    0x03: "Mitsubishi Motors",
    0x04: "Fuji Heavy Industries (Subaru)",
    0x05: "Toyota Motor",
    0x06: "Honda Motor",
    0x07: "Suzuki Motor",
    0x08: "Mazda Motor",
    0x09: "Daihatsu Motor",
    0x0A: "Hino Motors",
    0x0B: "Isuzu Motors",
    0x0C: "UD Trucks",
    0x0D: "Mitsubishi Fuso Truck and Bus",
    0x10: "Takaoka Toko",
    0x11: "Nichicon",
    0x12: "Shindengen Electric",
    0x13: "GS Yuasa",
    0x14: "Kikusui Electronics",
    0x15: "Delta Electronics",
    0x16: "ABB",
    0x17: "Efacec",
    0x18: "Tritium",
    0x19: "Signet Systems",
    0x1A: "Circontrol",
    0x1B: "BTC Power",
    0x1C: "Schneider Electric",
    0x1D: "Siemens",
    0x1E: "ies Synergy",
    0x1F: "DBT-CEV",
    0xFF: "Adapter / Unassigned / Custom",
}

# ISO 15118-2 / DIN 70121 V2GTP Payload Types
V2GTP_PAYLOAD_TYPES = {
    0x8001: "EXI_ENCODED_V2G_MSG (DIN 70121 / ISO 15118-2)",
    0x9000: "SDP_REQUEST_MSG (SECC Discovery Request)",
    0x9001: "SDP_RESPONSE_MSG (SECC Discovery Response)",
}


@dataclass
class CanFrame:
    tick: int
    raw_id: int
    can_id: int
    name: str
    data_hex: str
    decoded: Optional[Dict[str, Any]] = None


@dataclass
class V2gPacket:
    tick: int
    v2gtp_version: int
    v2gtp_inv_version: int
    payload_type: int
    payload_type_name: str
    payload_length: int
    exi_hex: str


@dataclass
class LogRecord:
    offset: int
    timestamp_s: int
    record_type: int
    record_name: str
    length: int
    checksum: int
    checksum_valid: bool
    tick: Optional[int] = None
    message: Optional[str] = None
    can_frames: Optional[List[CanFrame]] = None
    v2g_packet: Optional[V2gPacket] = None
    raw_hex: Optional[str] = None


def _active_flags(byte_val: int, bit_map: Dict[int, str]) -> List[str]:
    """Extracts human-readable active bit flags from a status/fault byte."""
    return [label for bit, label in bit_map.items() if byte_val & (1 << bit)]


def _format_protocol_version(proto: int) -> str:
    """Formats CHAdeMO control protocol number with its specification meaning."""
    desc = CHADEMO_PROTOCOL_VERSIONS.get(proto, "Reserved / Unknown CHAdeMO version")
    return f"0x{proto:02X} ({desc})"


def decode_chademo_can(can_id: int, payload: bytes) -> Optional[Dict[str, Any]]:
    """Decodes IEEE Std 2030.1.1-2021 CHAdeMO 8-byte CAN payloads."""
    if len(payload) < 8:
        return None
    base_id = can_id & 0x7FF

    # H'100: EV -> EVSE Battery Limits (Table A.14)
    if base_id == 0x100:
        min_charge_i = payload[0]
        min_bat_v = struct.unpack_from("<H", payload, 2)[0]
        max_bat_v = struct.unpack_from("<H", payload, 4)[0]
        charged_rate = payload[6]
        return {
            "min_charge_current_A": min_charge_i,
            "min_battery_voltage_V": min_bat_v,
            "max_battery_voltage_V": max_bat_v,
            "charged_rate_const_pct": f"{charged_rate}% (fixed 100% in CHAdeMO >= 1.0)",
        }

    # H'101: EV -> EVSE Charge Time & Total Battery Capacity (Table A.14)
    if base_id == 0x101:
        max_time_10s = payload[1]
        max_time_min = payload[2]
        est_time_min = payload[3]
        total_cap_01kwh = struct.unpack_from("<H", payload, 5)[0]
        return {
            "max_charge_time_10s": None if max_time_10s == 0xFF else max_time_10s * 10,
            "max_charge_time_min": None if max_time_min == 0xFF else max_time_min,
            "estimated_charge_time_min": None if est_time_min == 0xFF else est_time_min,
            "total_battery_capacity_kWh": None if total_cap_01kwh == 0xFFFF else round(total_cap_01kwh * 0.1, 1),
        }

    # H'102: EV -> EVSE Charging Status & Target (Table A.14)
    if base_id == 0x102:
        proto = payload[0]
        target_v = struct.unpack_from("<H", payload, 1)[0]
        target_i = payload[3]
        faults = payload[4]
        status = payload[5]
        soc = payload[6]
        return {
            "protocol_num": _format_protocol_version(proto),
            "target_voltage_V": target_v,
            "target_current_A": target_i,
            "fault_flags": f"0x{faults:02X}",
            "active_faults": _active_flags(faults, {
                0: "battery_overvoltage",
                1: "battery_undervoltage",
                2: "battery_current_deviation",
                3: "high_battery_temperature",
                4: "battery_voltage_deviation",
            }),
            "status_flags": f"0x{status:02X}",
            "active_status": _active_flags(status, {
                0: "vehicle_charging_enabled",
                1: "vehicle_shift_not_park",
                2: "charging_system_error",
                3: "vehicle_status_normal",
                4: "normal_stop_request",
            }),
            "state_of_charge_pct": f"{soc}% (relative to 100% charged_rate_const)",
        }

    # H'108: EVSE -> EV Capabilities (Table A.14)
    if base_id == 0x108:
        welding_detect = payload[0]
        avail_v = struct.unpack_from("<H", payload, 1)[0]
        avail_i = payload[3]
        thresh_v = struct.unpack_from("<H", payload, 4)[0]
        return {
            "welding_detection_supported": bool(welding_detect & 0x01),
            "available_voltage_V": avail_v,
            "available_current_A": avail_i,
            "threshold_voltage_V": thresh_v,
        }

    # H'109: EVSE -> EV Present Output & Status (Table A.14)
    if base_id == 0x109:
        proto = payload[0]
        present_v = struct.unpack_from("<H", payload, 1)[0]
        present_i = payload[3]
        discharge_compat = payload[4]
        status_faults = payload[5]
        rem_time_10s = payload[6]
        rem_time_min = payload[7]
        return {
            "protocol_num": _format_protocol_version(proto),
            "present_voltage_V": present_v,
            "present_current_A": present_i,
            "evse_discharge_compatible": bool(discharge_compat & 0x01),
            "status_fault_flags": f"0x{status_faults:02X}",
            "active_status_faults": _active_flags(status_faults, {
                0: "charger_status_active",
                1: "charger_malfunction",
                2: "vehicle_connector_locked",
                3: "battery_incompatibility",
                4: "charging_system_malfunction",
                5: "charger_stop_control",
            }),
            "remaining_time_s": (
                rem_time_10s * 10 if rem_time_10s != 0xFF
                else (rem_time_min * 60 if rem_time_min != 0xFF else None)
            ),
        }

    # H'110: EV -> EVSE Extended Dynamic Control & High-Voltage (Table A.20)
    if base_id == 0x110:
        ext_flags = payload[0]
        ext_target_i = struct.unpack_from("<H", payload, 1)[0]
        ext_target_v = struct.unpack_from("<H", payload, 3)[0]
        return {
            "extended_flags": f"0x{ext_flags:02X}",
            "active_extended_flags": _active_flags(ext_flags, {
                0: "dynamic_control_supported",
                1: "high_current_control_supported",
                2: "high_voltage_control_supported",
            }),
            "extended_target_current_A": ext_target_i,
            "extended_target_voltage_V": ext_target_v,
        }

    # H'118: EVSE -> EV Extended Dynamic & High-Voltage Capabilities (Table A.20)
    if base_id == 0x118:
        ext_flags = payload[0]
        ext_avail_i = struct.unpack_from("<H", payload, 1)[0]
        ext_present_i = struct.unpack_from("<H", payload, 3)[0]
        ext_avail_v = struct.unpack_from("<H", payload, 5)[0]
        return {
            "extended_flags": f"0x{ext_flags:02X}",
            "active_extended_flags": _active_flags(ext_flags, {
                0: "dynamic_control_supported",
                1: "high_current_control_supported",
                2: "high_voltage_control_supported",
                6: "evse_cooling_function_active",
                7: "evse_current_limiting_active",
            }),
            "extended_available_current_A": ext_avail_i,
            "extended_present_current_A": ext_present_i,
            "extended_available_voltage_V": ext_avail_v,
        }

    # H'200: EV -> EVSE Discharge Limits & Present Current (Table A.14)
    if base_id == 0x200:
        max_discharge_i = payload[0]
        min_discharge_v = struct.unpack_from("<H", payload, 4)[0]
        min_bat_discharge_rate = payload[6]
        max_bat_discharge_rate = payload[7]
        return {
            "max_discharge_current_A": max_discharge_i,
            "min_discharge_voltage_V": min_discharge_v,
            "min_battery_discharge_rate_pct": min_bat_discharge_rate,
            "max_battery_discharge_rate_pct": max_bat_discharge_rate,
        }

    # H'201: EV -> EVSE Discharge Sequence & Remaining Capacity (Table A.14)
    if base_id == 0x201:
        seq_num = payload[0]
        approx_discharge_time_min = struct.unpack_from("<H", payload, 1)[0]
        avail_discharge_cap_01kwh = struct.unpack_from("<H", payload, 3)[0]
        rem_bat_cap_01kwh = struct.unpack_from("<H", payload, 5)[0]
        return {
            "discharge_sequence_num": seq_num,
            "approx_discharge_time_min": None if approx_discharge_time_min == 0xFFFF else approx_discharge_time_min,
            "available_discharge_capacity_kWh": round(avail_discharge_cap_01kwh * 0.1, 1),
            "remaining_battery_capacity_kWh": round(rem_bat_cap_01kwh * 0.1, 1),
        }

    # H'208: EVSE -> EV Discharge Present Current & Minimums (Table A.14)
    if base_id == 0x208:
        present_discharge_i = payload[0]
        avail_input_v = struct.unpack_from("<H", payload, 1)[0]
        avail_input_i = payload[3]
        lower_thresh_v = struct.unpack_from("<H", payload, 6)[0]
        return {
            "present_discharge_current_A": present_discharge_i,
            "available_input_voltage_V": avail_input_v,
            "available_input_current_A": avail_input_i,
            "lower_threshold_voltage_V": lower_thresh_v,
        }

    # H'209: EVSE -> EV Discharge Sequence & Remaining Time (Table A.14)
    if base_id == 0x209:
        seq_num = payload[0]
        rem_discharge_time_min = struct.unpack_from("<H", payload, 1)[0]
        return {
            "discharge_sequence_num": seq_num,
            "remaining_discharge_time_min": None if rem_discharge_time_min == 0xFFFF else rem_discharge_time_min,
        }

    # H'700 / H'708: Manufacturer & Error Codes (Table A.25)
    if base_id in (0x700, 0x708):
        maker_code = payload[0]
        maker_name = CHADEMO_MANUFACTURER_CODES.get(maker_code, "Unknown / Proprietary Manufacturer")
        opt_info_1 = struct.unpack_from("<H", payload, 1)[0]
        opt_info_2 = struct.unpack_from("<I", payload, 3)[0]
        return {
            "manufacturer": f"0x{maker_code:02X} ({maker_name})",
            "optional_info_1": f"0x{opt_info_1:04X}",
            "optional_info_2": f"0x{opt_info_2:08X}",
        }

    return None


def parse_can_batch(payload: bytes) -> List[CanFrame]:
    """Parses 16-byte CAN entries: <uint32 tick><uint32 can_id><8B data>."""
    frames: List[CanFrame] = []
    for off in range(0, len(payload) - 15, 16):
        tick, raw_id = struct.unpack_from("<II", payload, off)
        cdata = bytes(payload[off + 8 : off + 16])
        base_id = raw_id & 0x7FF
        name = CHADEMO_CAN_NAMES.get(base_id, f"CAN_0x{base_id:03X}")
        frames.append(
            CanFrame(
                tick=tick,
                raw_id=raw_id,
                can_id=base_id,
                name=name,
                data_hex=cdata.hex(" "),
                decoded=decode_chademo_can(base_id, cdata),
            )
        )
    return frames


def parse_v2g_record(payload: bytes) -> Optional[V2gPacket]:
    """Parses <uint32 tick><8B V2GTP header><EXI payload>."""
    if len(payload) < 12:
        return None
    tick = struct.unpack_from("<I", payload, 0)[0]
    ver, inv_ver, ptype, plen = struct.unpack_from(">BBHI", payload, 4)
    ptype_name = V2GTP_PAYLOAD_TYPES.get(ptype, f"UNKNOWN_0x{ptype:04X}")
    exi_bytes = bytes(payload[12:])
    return V2gPacket(
        tick=tick,
        v2gtp_version=ver,
        v2gtp_inv_version=inv_ver,
        payload_type=ptype,
        payload_type_name=ptype_name,
        payload_length=plen,
        exi_hex=exi_bytes.hex(" "),
    )


def parse_flash_dump(buf: bytes | bytearray) -> List[LogRecord]:
    """Walks the binary flash buffer, skipping 0xFF sector padding and decoding records."""
    pos = 0
    size = len(buf)
    records: List[LogRecord] = []

    while pos < size:
        # Skip erased flash padding (0xFF)
        if buf[pos] == 0xFF:
            while pos < size and buf[pos] == 0xFF:
                pos += 1
            continue

        if pos + 8 > size:
            break

        # 8-byte record header:
        #   uint32 timestamp_s (little-endian)
        #   uint16 payload_len (little-endian)
        #   uint8  record_type
        #   uint8  checksum = (sum(header[0:7]) + 0x55) & 0xFF
        ts_s, plen, rtype, csum = struct.unpack_from("<IHBB", buf, pos)
        expected_csum = (sum(buf[pos : pos + 7]) + 0x55) & 0xFF
        csum_ok = csum == expected_csum

        if not csum_ok or pos + 8 + plen > size:
            raise ValueError(
                f"Corrupt record or checksum mismatch at 0x{pos:04X}: "
                f"got 0x{csum:02X}, expected 0x{expected_csum:02X}"
            )

        payload = bytes(buf[pos + 8 : pos + 8 + plen])
        rname = RECORD_TYPES.get(rtype, f"UNKNOWN_0x{rtype:02X}")
        rec = LogRecord(
            offset=pos,
            timestamp_s=ts_s,
            record_type=rtype,
            record_name=rname,
            length=plen,
            checksum=csum,
            checksum_valid=csum_ok,
        )

        if rtype == 0x04:
            rec.message = payload.rstrip(b"\x00").decode("ascii", errors="replace").strip()
        elif rtype == 0x09 and plen >= 4:
            rec.tick = struct.unpack_from("<I", payload, 0)[0]
            rec.message = payload[4:].rstrip(b"\x00").decode("ascii", errors="replace").strip()
        elif rtype == 0x06:
            rec.can_frames = parse_can_batch(payload)
        elif rtype in (0x05, 0x0A, 0x0B):
            v2g = parse_v2g_record(payload)
            rec.v2g_packet = v2g
            rec.tick = v2g.tick if v2g else None
        else:
            rec.raw_hex = payload.hex(" ")

        records.append(rec)
        pos += 8 + plen

    return records


def main() -> None:
    ap = argparse.ArgumentParser(description="Parse CHAdeMO2C / SECC binary flash log dumps.")
    ap.add_argument("input", type=Path, help="Path to raw binary dump (.bin)")
    ap.add_argument("--json", type=Path, help="Optional path to export full decoded JSON")
    args = ap.parse_args()

    buf = args.input.read_bytes()
    records = parse_flash_dump(buf)

    for r in records:
        if r.record_type == 0x04:
            print(f"[0x{r.offset:04X}] T={r.timestamp_s:6d}s | {r.message}")
        elif r.record_type == 0x09:
            print(f"[0x{r.offset:04X}] T={r.timestamp_s:6d}s (tick=0x{r.tick:08X}) | {r.message}")
        elif r.record_type == 0x06 and r.can_frames:
            print(f"[0x{r.offset:04X}] T={r.timestamp_s:6d}s | CAN_BATCH ({len(r.can_frames)} frames)")
            for f in r.can_frames:
                extra = f" -> {f.decoded}" if f.decoded else ""
                print(f"    tick=0x{f.tick:08X} {f.name}: [{f.data_hex}]{extra}")
        elif r.record_type in (0x05, 0x0A, 0x0B) and r.v2g_packet:
            v = r.v2g_packet
            print(
                f"[0x{r.offset:04X}] T={r.timestamp_s:6d}s (tick=0x{v.tick:08X}) | "
                f"{r.record_name} V2GTP type=0x{v.payload_type:04X} ({v.payload_type_name}) "
                f"len={v.payload_length} EXI={v.exi_hex[:48]}..."
            )

    if args.json:
        args.json.write_text(json.dumps([asdict(r) for r in records], indent=2), encoding="utf-8")
        print(f"\nExported {len(records)} records to {args.json}")


if __name__ == "__main__":
    main()