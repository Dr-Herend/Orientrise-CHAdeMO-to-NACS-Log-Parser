#!/usr/bin/env python3
"""
Parser for Orientrise CHAdeMO Charger to NACS Vehicle EV Adapter Log Dumps.

Copyright (c) 2026 Dr-Herend

Parses raw binary log dumps and decodes:
 - text logs
 - CHAdeMO CAN frame batches (IEEE Std 2030.1.1-2021)
 - CCS (DIN SPEC 70121 / ISO 15118-2) V2GTP/EXI packets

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

# Optional full schema-informed EXI codec (LF Energy EVerest libcbv2g via expy)
try:
    from expy import EXIProcessor, Namespace  # type: ignore
    _EXPY_PROCESSORS = {
        "DIN": EXIProcessor(Namespace.DIN),
        "ISO2": EXIProcessor(Namespace.ISO2),
        "APP": EXIProcessor(Namespace.APP_PROTOCOL),
    }
except Exception:
    _EXPY_PROCESSORS = None


# Record type identifiers observed in the flash log format
RECORD_TYPES = {
    0x04: "SLEEP_LOG",      # Plain ASCII string payload (no sub-timestamp)
    0x05: "V2G_PACKET_BUF", # Buffered V2GTP / CCS EXI packet (4B tick + V2GTP)
    0x06: "CAN_BATCH",      # Array of 16-byte CAN frames (4B tick + 4B ID + 8B data)
    0x09: "TEXT_LOG",       # 4B millisecond/sub-tick timestamp + null-terminated ASCII
    0x0A: "V2G_RX",         # Received V2GTP / CCS EXI packet (EV -> Adapter)
    0x0B: "V2G_TX",         # Transmitted V2GTP / CCS EXI packet (Adapter -> EV)
}

# CHAdeMO CAN IDs per IEEE Std 2030.1.1-2021 (Tables A.14, A.20, A.25)
CHADEMO_CAN_NAMES = {
    0x100: "H100 EV Battery Limits",
    0x101: "H101 EV Charge Time & Cap",
    0x102: "H102 EV Target & Status",
    0x108: "H108 EVSE Capabilities",
    0x109: "H109 EVSE Present & Status",
    0x110: "H110 EV Ext Dynamic Ctrl",
    0x118: "H118 EVSE Ext Dynamic Cap",
    0x200: "H200 EV Discharge Limits",
    0x201: "H201 EV Discharge Seq/Cap",
    0x208: "H208 EVSE Discharge Present",
    0x209: "H209 EVSE Discharge Seq/Time",
    0x700: "H700 EV Manufacturer/Err",
    0x708: "H708 EVSE Manufacturer/Err",
}

# CHAdeMO Control Protocol Number definitions (IEEE Std 2030.1.1-2021 / CHAdeMO)
CHADEMO_PROTOCOL_VERSIONS = {
    0x00: "CHAdeMO 0.9",
    0x01: "CHAdeMO 0.9.1",
    0x02: "CHAdeMO 1.0–1.2",
    0x03: "CHAdeMO 2.0–2.0.4",
    0x04: "CHAdeMO 2.1 (Tentative)",
}

# EV Automaker / EVSE Manufacturer Identification Codes (IEEE Std 2030.1.1-2021 Table A.25)
CHADEMO_MANUFACTURER_CODES = {
    0x01: "TEPCO",
    0x02: "Nissan",
    0x03: "Mitsubishi",
    0x04: "Subaru",
    0x05: "Toyota",
    0x06: "Honda",
    0x07: "Suzuki",
    0x08: "Mazda",
    0x09: "Daihatsu",
    0x0A: "Hino",
    0x0B: "Isuzu",
    0x0C: "UD Trucks",
    0x0D: "Mitsubishi Fuso",
    0x10: "Takaoka Toko",
    0x11: "Nichicon",
    0x12: "Shindengen",
    0x13: "GS Yuasa",
    0x14: "Kikusui",
    0x15: "Delta Electronics",
    0x16: "ABB",
    0x17: "Efacec",
    0x18: "Tritium",
    0x19: "Signet",
    0x1A: "Circontrol",
    0x1B: "BTC Power",
    0x1C: "Schneider Electric",
    0x1D: "Siemens",
    0x1E: "ies Synergy",
    0x1F: "DBT-CEV",
    0xFF: "Adapter / Custom",
}

# CCS (ISO 15118-2 / DIN 70121) V2GTP Payload Types
V2GTP_PAYLOAD_TYPES = {
    0x8001: "EXI_V2G_MSG",
    0x9000: "SDP_REQ",
    0x9001: "SDP_RES",
}

# CCS responseCodeType (DIN SPEC 70121 Table 68 / ISO 15118-2 Table 103)
CCS_RESPONSE_CODES = {
    0: "OK",
    1: "OK_NewSessionEstablished",
    2: "OK_OldSessionJoined",
    3: "OK_CertificateExpiresSoon",
    4: "FAILED",
    5: "FAILED_SequenceError",
    6: "FAILED_ServiceIDInvalid",
    7: "FAILED_UnknownSession",
    8: "FAILED_ServiceSelectionInvalid",
    9: "FAILED_PaymentSelectionInvalid",
    10: "FAILED_CertificateExpired",
    11: "FAILED_SignatureError",
    12: "FAILED_NoCertificateAvailable",
    13: "FAILED_CertChainError",
    14: "FAILED_ChallengeInvalid",
    15: "FAILED_ContractCanceled",
    16: "FAILED_WrongChargeParameter",
    17: "FAILED_PowerDeliveryNotApplied",
    18: "FAILED_TariffSelectionInvalid",
    19: "FAILED_ChargingProfileInvalid",
    20: "FAILED_EVSEPresentVoltageToLow",
    21: "FAILED_MeteringSignatureNotValid",
    22: "FAILED_NoChargeServiceSelected",
    23: "FAILED_WrongEnergyTransferType",
}

# CCS DC_EVErrorCodeType
DC_EV_ERROR_CODES = {
    0: "NO_ERROR",
    1: "FAILED_RESSTemperatureInhibit",
    2: "FAILED_EVShiftPosition",
    3: "FAILED_ChargerConnectorLockFault",
    4: "FAILED_EVRESSMalfunction",
    5: "FAILED_ChargingCurrentDifferential",
    6: "FAILED_ChargingVoltageOutOfRange",
    7: "Reserved_A",
    8: "Reserved_B",
    9: "Reserved_C",
    10: "FAILED_ChargingSystemIncompatibility",
    11: "NoData",
}

# CCS isolationLevelType
EVSE_ISOLATION_STATUS = {
    0: "Invalid",
    1: "Valid",
    2: "Warning",
    3: "Fault",
    4: "No_IMD",
}

# CCS DC_EVSEStatusCodeType
DC_EVSE_STATUS_CODES = {
    0: "EVSE_NotReady",
    1: "EVSE_Ready",
    2: "EVSE_Shutdown",
    3: "EVSE_UtilityInterruptEvent",
    4: "EVSE_IsolationMonitoringActive",
    5: "EVSE_EmergencyShutdown",
    6: "EVSE_Malfunction",
}

# CCS EVSENotificationType
EVSE_NOTIFICATION_TYPES = {
    0: "None",
    1: "StopCharging",
    2: "ReNegotiation",
}

# CCS EVSEProcessingType
EVSE_PROCESSING = {
    0: "Finished",
    1: "Ongoing",
    2: "Ongoing_WaitingForCustomerInteraction",
}

# CCS chargeProgressType
CHARGE_PROGRESS = {
    0: "Start",
    1: "Stop",
    2: "Renegotiate",
}

# CCS unitSymbolType
UNIT_SYMBOLS = {
    0: "h",
    1: "m",
    2: "s",
    3: "A",
    4: "Ah",
    5: "V",
    6: "VA",
    7: "W",
    8: "W_s",
    9: "Wh",
}

# Complete DIN SPEC 70121 BodyElement substitution group (OpenV2G dinEXIDatatypes.h, indices 0..24)
DIN70121_BODY_ELEMENTS = {
    0: "BodyElement",
    1: "CableCheckReq",
    2: "CableCheckRes",
    3: "ChargeParameterDiscoveryReq",
    4: "ChargeParameterDiscoveryRes",
    5: "ContractAuthenticationReq",
    6: "ContractAuthenticationRes",
    7: "CurrentDemandReq",
    8: "CurrentDemandRes",
    9: "PowerDeliveryReq",
    10: "PowerDeliveryRes",
    11: "PreChargeReq",
    12: "PreChargeRes",
    13: "ServiceDetailReq",
    14: "ServiceDetailRes",
    15: "ServiceDiscoveryReq",
    16: "ServiceDiscoveryRes",
    17: "ServicePaymentSelectionReq",
    18: "ServicePaymentSelectionRes",
    19: "SessionSetupReq",
    20: "SessionSetupRes",
    21: "SessionStopReq",
    22: "SessionStopRes",
    23: "WeldingDetectionReq",
    24: "WeldingDetectionRes",
}

# Complete ISO 15118-2 BodyElement substitution group (OpenV2G iso1EXIDatatypes.h, indices 0..34)
ISO15118_2_BODY_ELEMENTS = {
    0: "AuthorizationReq",
    1: "AuthorizationRes",
    2: "BodyElement",
    3: "CableCheckReq",
    4: "CableCheckRes",
    5: "CertificateInstallationReq",
    6: "CertificateInstallationRes",
    7: "CertificateUpdateReq",
    8: "CertificateUpdateRes",
    9: "ChargeParameterDiscoveryReq",
    10: "ChargeParameterDiscoveryRes",
    11: "ChargingStatusReq",
    12: "ChargingStatusRes",
    13: "CurrentDemandReq",
    14: "CurrentDemandRes",
    15: "MeteringReceiptReq",
    16: "MeteringReceiptRes",
    17: "PaymentDetailsReq",
    18: "PaymentDetailsRes",
    19: "PaymentServiceSelectionReq",
    20: "PaymentServiceSelectionRes",
    21: "PowerDeliveryReq",
    22: "PowerDeliveryRes",
    23: "PreChargeReq",
    24: "PreChargeRes",
    25: "ServiceDetailReq",
    26: "ServiceDetailRes",
    27: "ServiceDiscoveryReq",
    28: "ServiceDiscoveryRes",
    29: "SessionSetupReq",
    30: "SessionSetupRes",
    31: "SessionStopReq",
    32: "SessionStopRes",
    33: "WeldingDetectionReq",
    34: "WeldingDetectionRes",
}

# OpenV2G byte-12 opcode mapping (covers all DIN 70121 & ISO 15118-2 handshake/charging frames)
CCS_OPCODES_BYTE12 = {
    0x00: "CableCheckReq",
    0x10: "ChargeParameterDiscoveryReq",
    0x20: "CurrentDemandRes",
    0x30: "PowerDeliveryReq",
    0x40: "PowerDeliveryRes",
    0x50: "PreChargeReq",
    0x60: "PreChargeRes",
    0x70: "ServiceDiscoveryReq",
    0x80: "SessionSetupReq",
    0x90: "WeldingDetectionReq",
    0xA0: "ServiceDiscoveryRes",
    0xB0: "PaymentServiceSelectionReq",
    0xC0: "PaymentServiceSelectionRes",
    0xD0: "CurrentDemandReq",
    0xE0: "CurrentDemandRes",
    0xF0: "ServiceDiscoveryReq",
}


class _BitReader:
    """W3C EXI bit-level stream reader for CCS (DIN 70121 / ISO 15118-2) payloads."""

    def __init__(self, data: bytes, bit_pos: int = 0):
        self.data = data
        self.bit_pos = bit_pos
        self.total_bits = len(data) * 8

    def read_bits(self, n: int) -> int:
        if self.bit_pos + n > self.total_bits:
            raise EOFError("End of EXI bitstream")
        val = 0
        for _ in range(n):
            byte_idx = self.bit_pos >> 3
            bit_idx = 7 - (self.bit_pos & 7)
            val = (val << 1) | ((self.data[byte_idx] >> bit_idx) & 1)
            self.bit_pos += 1
        return val

    def read_uint_var(self) -> int:
        """Reads an EXI Unsigned Integer (7-bit little-endian base-128 chunks)."""
        val = 0
        shift = 0
        while True:
            b = self.read_bits(8)
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                return val
            shift += 7

    def read_sint_var(self) -> int:
        """Reads an EXI Signed Integer (1-bit sign + uint_var magnitude)."""
        sign = self.read_bits(1)
        mag = self.read_uint_var()
        return -(mag + 1) if sign else mag

    def read_physical_value(self, expect_unit: Optional[str] = None) -> Dict[str, Any]:
        """
        Decodes CCS PhysicalValueType per DIN SPEC 70121 / ISO 15118-2 XSD:
          - Multiplier: xs:byte (-128..127), EXI n-bit unsigned with offset -128 (8 bits)
          - Unit: unitSymbolType enum (4 bits)
          - Value: xs:short (-32768..32767), EXI sint_var
        """
        raw_mult = self.read_bits(8)
        multiplier = raw_mult - 128
        unit_code = self.read_bits(4)
        unit_str = UNIT_SYMBOLS.get(unit_code, f"unit_{unit_code}")
        raw_val = self.read_sint_var()
        scaled = round(raw_val * (10 ** multiplier), 2)
        return {
            "value": scaled,
            "unit": expect_unit or unit_str,
            "raw_value": raw_val,
            "multiplier": multiplier,
        }

    def read_dc_ev_status(self) -> Dict[str, Any]:
        """
        Decodes CCS DC_EVStatusType per DIN SPEC 70121 / ISO 15118-2 XSD:
          - EVReady: xs:boolean (1 bit)
          - EVCabinConditioning: optional xs:boolean (1 bit presence + 1 bit value)
          - EVRESSConditioning: optional xs:boolean (1 bit presence + 1 bit value)
          - EVErrorCode: DC_EVErrorCodeType enum (4 bits)
          - EVRESSSOC: percentValueType xs:byte (8 bits, 0..100%)
        """
        ev_ready = bool(self.read_bits(1))
        cabin_cond = bool(self.read_bits(1)) if self.read_bits(1) else None
        ress_cond = bool(self.read_bits(1)) if self.read_bits(1) else None
        err_code = self.read_bits(4)
        soc = self.read_bits(8)
        out: Dict[str, Any] = {
            "EVReady": ev_ready,
            "EVErrorCode": DC_EV_ERROR_CODES.get(err_code, f"Code_{err_code}"),
            "EVRESSSOC_pct": soc,
        }
        if cabin_cond is not None:
            out["EVCabinConditioning"] = cabin_cond
        if ress_cond is not None:
            out["EVRESSConditioning"] = ress_cond
        return out

    def read_dc_evse_status(self) -> Dict[str, Any]:
        """
        Decodes CCS DC_EVSEStatusType per DIN SPEC 70121 / ISO 15118-2 XSD:
          - EVSEIsolationStatus: optional isolationLevelType enum (1 bit presence + 3 bits)
          - EVSEStatusCode: DC_EVSEStatusCodeType enum (3 bits)
          - NotificationMaxDelay: xs:unsignedShort (uint_var)
          - EVSENotification: EVSENotificationType enum (2 bits)
        """
        iso_status = self.read_bits(3) if self.read_bits(1) else None
        status_code = self.read_bits(3)
        notif_delay = self.read_uint_var()
        notif_type = self.read_bits(2)
        return {
            "EVSEIsolationStatus": EVSE_ISOLATION_STATUS.get(iso_status, f"Code_{iso_status}") if iso_status is not None else None,
            "EVSEStatusCode": DC_EVSE_STATUS_CODES.get(status_code, f"Code_{status_code}"),
            "NotificationMaxDelay_s": notif_delay,
            "EVSENotification": EVSE_NOTIFICATION_TYPES.get(notif_type, f"Code_{notif_type}"),
        }

    def read_bytes(self, count: int) -> bytes:
        return bytes(self.read_bits(8) for _ in range(count))


@dataclass
class CanFrame:
    tick: int
    raw_id: int
    can_id: int
    name: str
    data_hex: str
    decoded: Optional[Dict[str, Any]] = None
    summary: Optional[str] = None


@dataclass
class V2gPacket:
    tick: int
    v2gtp_version: int
    v2gtp_inv_version: int
    payload_type: int
    payload_type_name: str
    payload_length: int
    exi_hex: str
    decoded_exi: Optional[Dict[str, Any]] = None
    summary: Optional[str] = None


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
    return [label for bit, label in bit_map.items() if byte_val & (1 << bit)]


def _format_protocol_version(proto: int) -> str:
    desc = CHADEMO_PROTOCOL_VERSIONS.get(proto, "Unknown")
    return f"0x{proto:02X} ({desc})"


def _format_can_summary(base_id: int, d: Optional[Dict[str, Any]]) -> str:
    if not d:
        return ""
    if base_id == 0x100:
        return f"MaxBat={d['max_battery_voltage_V']}V  MinBat={d['min_battery_voltage_V']}V  MinI={d['min_charge_current_A']}A"
    if base_id == 0x101:
        cap = f"{d['total_battery_capacity_kWh']}kWh" if d["total_battery_capacity_kWh"] is not None else "N/A"
        est = f"{d['estimated_charge_time_min']}m" if d["estimated_charge_time_min"] is not None else "N/A"
        return f"Cap={cap}  EstTime={est}"
    if base_id == 0x102:
        st = ",".join(d["active_status"]) or "none"
        fl = ",".join(d["active_faults"]) or "none"
        return f"Target={d['target_voltage_V']}V {d['target_current_A']}A  SoC={d['state_of_charge_pct']}%  Status=[{st}]  Faults=[{fl}]"
    if base_id == 0x108:
        return f"Avail={d['available_voltage_V']}V {d['available_current_A']}A  Thresh={d['threshold_voltage_V']}V  WeldDet={d['welding_detection_supported']}"
    if base_id == 0x109:
        st = ",".join(d["active_status_faults"]) or "none"
        rem = f"{d['remaining_time_s']}s" if d["remaining_time_s"] is not None else "N/A"
        return f"Present={d['present_voltage_V']}V {d['present_current_A']}A  RemTime={rem}  Status=[{st}]"
    if base_id == 0x110:
        return f"ExtTarget={d['extended_target_voltage_V']}V {d['extended_target_current_A']}A"
    if base_id == 0x118:
        return f"ExtAvail={d['extended_available_voltage_V']}V {d['extended_available_current_A']}A  ExtPresentI={d['extended_present_current_A']}A"
    if base_id in (0x700, 0x708):
        return f"Maker={d['manufacturer']}  Opt1={d['optional_info_1']}  Opt2={d['optional_info_2']}"
    return "  ".join(f"{k}={v}" for k, v in d.items())


def decode_chademo_can(can_id: int, payload: bytes) -> Optional[Dict[str, Any]]:
    """Decodes IEEE Std 2030.1.1-2021 CHAdeMO 8-byte CAN payloads."""
    if len(payload) < 8:
        return None
    base_id = can_id & 0x7FF

    if base_id == 0x100:
        return {
            "min_charge_current_A": payload[0],
            "min_battery_voltage_V": struct.unpack_from("<H", payload, 2)[0],
            "max_battery_voltage_V": struct.unpack_from("<H", payload, 4)[0],
            "charged_rate_const_pct": payload[6],
        }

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
            "state_of_charge_pct": soc,
        }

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

    if base_id == 0x200:
        return {
            "max_discharge_current_A": payload[0],
            "min_discharge_voltage_V": struct.unpack_from("<H", payload, 4)[0],
            "min_battery_discharge_rate_pct": payload[6],
            "max_battery_discharge_rate_pct": payload[7],
        }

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

    if base_id == 0x208:
        return {
            "present_discharge_current_A": payload[0],
            "available_input_voltage_V": struct.unpack_from("<H", payload, 1)[0],
            "available_input_current_A": payload[3],
            "lower_threshold_voltage_V": struct.unpack_from("<H", payload, 6)[0],
        }

    if base_id == 0x209:
        seq_num = payload[0]
        rem_discharge_time_min = struct.unpack_from("<H", payload, 1)[0]
        return {
            "discharge_sequence_num": seq_num,
            "remaining_discharge_time_min": None if rem_discharge_time_min == 0xFFFF else rem_discharge_time_min,
        }

    if base_id in (0x700, 0x708):
        maker_code = payload[0]
        maker_name = CHADEMO_MANUFACTURER_CODES.get(maker_code, "Unknown")
        opt_info_1 = struct.unpack_from("<H", payload, 1)[0]
        opt_info_2 = struct.unpack_from("<I", payload, 3)[0]
        return {
            "manufacturer": f"0x{maker_code:02X} ({maker_name})",
            "optional_info_1": f"0x{opt_info_1:04X}",
            "optional_info_2": f"0x{opt_info_2:08X}",
        }

    return None


def _decode_ccs_exi_body(msg_name: str, body_bytes: bytes, active_schema: str = "DIN") -> Dict[str, Any]:
    """
    Decodes CCS (DIN SPEC 70121 / ISO 15118-2) EXI body fields starting at byte 13
    (immediately after the 8-bit BodyElement choice in byte 12).
    """
    fields: Dict[str, Any] = {}
    br = _BitReader(body_bytes, bit_pos=0)

    try:
        if msg_name == "PreChargeReq":
            fields["DC_EVStatus"] = br.read_dc_ev_status()
            fields["EVTargetVoltage"] = br.read_physical_value(expect_unit="V")
            fields["EVTargetCurrent"] = br.read_physical_value(expect_unit="A")

        elif msg_name == "PreChargeRes":
            rc = br.read_bits(5)
            fields["ResponseCode"] = CCS_RESPONSE_CODES.get(rc, f"Code_{rc}")
            fields["DC_EVSEStatus"] = br.read_dc_evse_status()
            fields["EVSEPresentVoltage"] = br.read_physical_value(expect_unit="V")

        elif msg_name == "PowerDeliveryReq":
            if active_schema == "ISO2":
                prog = br.read_bits(2)
                fields["ChargeProgress"] = CHARGE_PROGRESS.get(prog, f"Code_{prog}")
            else:
                ready = bool(br.read_bits(1))
                fields["ReadyToChargeState"] = "Start" if ready else "Stop"

        elif msg_name == "PowerDeliveryRes":
            rc = br.read_bits(5)
            fields["ResponseCode"] = CCS_RESPONSE_CODES.get(rc, f"Code_{rc}")
            fields["DC_EVSEStatus"] = br.read_dc_evse_status()

        elif msg_name == "CurrentDemandReq":
            fields["DC_EVStatus"] = br.read_dc_ev_status()
            fields["EVTargetCurrent"] = br.read_physical_value(expect_unit="A")
            if br.read_bits(1):
                fields["EVMaximumVoltageLimit"] = br.read_physical_value(expect_unit="V")
            if br.read_bits(1):
                fields["EVMaximumCurrentLimit"] = br.read_physical_value(expect_unit="A")
            if br.read_bits(1):
                fields["EVMaximumPowerLimit"] = br.read_physical_value(expect_unit="W")
            if br.read_bits(1):
                fields["BulkChargingComplete"] = bool(br.read_bits(1))
            fields["ChargingComplete"] = bool(br.read_bits(1))
            if br.read_bits(1):
                fields["RemainingTimeToFullSoC"] = br.read_physical_value(expect_unit="s")
            if br.read_bits(1):
                fields["RemainingTimeToBulkSoC"] = br.read_physical_value(expect_unit="s")
            fields["EVTargetVoltage"] = br.read_physical_value(expect_unit="V")

        elif msg_name == "CurrentDemandRes":
            rc = br.read_bits(5)
            fields["ResponseCode"] = CCS_RESPONSE_CODES.get(rc, f"Code_{rc}")
            fields["DC_EVSEStatus"] = br.read_dc_evse_status()
            fields["EVSEPresentVoltage"] = br.read_physical_value(expect_unit="V")
            fields["EVSEPresentCurrent"] = br.read_physical_value(expect_unit="A")
            fields["EVSECurrentLimitAchieved"] = bool(br.read_bits(1))
            fields["EVSEVoltageLimitAchieved"] = bool(br.read_bits(1))
            fields["EVSEPowerLimitAchieved"] = bool(br.read_bits(1))

        elif msg_name == "CableCheckReq":
            fields["DC_EVStatus"] = br.read_dc_ev_status()

        elif msg_name == "CableCheckRes":
            rc = br.read_bits(5)
            fields["ResponseCode"] = CCS_RESPONSE_CODES.get(rc, f"Code_{rc}")
            fields["DC_EVSEStatus"] = br.read_dc_evse_status()
            proc = br.read_bits(2)
            fields["EVSEProcessing"] = EVSE_PROCESSING.get(proc, f"Code_{proc}")

        elif msg_name == "ChargeParameterDiscoveryRes":
            rc = br.read_bits(5)
            fields["ResponseCode"] = CCS_RESPONSE_CODES.get(rc, f"Code_{rc}")
            proc = br.read_bits(2)
            fields["EVSEProcessing"] = EVSE_PROCESSING.get(proc, f"Code_{proc}")

        elif msg_name == "WeldingDetectionReq":
            fields["DC_EVStatus"] = br.read_dc_ev_status()

        elif msg_name == "WeldingDetectionRes":
            rc = br.read_bits(5)
            fields["ResponseCode"] = CCS_RESPONSE_CODES.get(rc, f"Code_{rc}")
            fields["DC_EVSEStatus"] = br.read_dc_evse_status()
            fields["EVSEPresentVoltage"] = br.read_physical_value(expect_unit="V")

        elif msg_name in (
            "ServiceDiscoveryRes",
            "PaymentServiceSelectionRes",
            "ServicePaymentSelectionRes",
            "SessionSetupRes",
            "SessionStopRes",
            "ContractAuthenticationRes",
        ):
            rc = br.read_bits(5)
            fields["ResponseCode"] = CCS_RESPONSE_CODES.get(rc, f"Code_{rc}")

    except EOFError:
        pass

    return fields


def _format_v2g_summary(decoded: Optional[Dict[str, Any]]) -> str:
    """Formats decoded V2G/EXI data into a concise human-readable line."""
    if not decoded:
        return ""
    msg = decoded.get("message", "Unknown")
    if msg in ("SDP_Request", "SDP_Response"):
        parts = [f"{k}={v}" for k, v in decoded.items() if k != "message"]
        return f"{msg} ({', '.join(parts)})"
    if msg == "SupportedAppProtocolReq":
        protos = decoded.get("protocols")
        if protos:
            items = [
                f"{p['ProtocolNamespace']} v{p['Version']} (ID={p['SchemaID']}, Prio={p['Priority']})"
                for p in protos
            ]
            return f"SupportedAppProtocolReq [{'; '.join(items)}]"
        ns = ", ".join(decoded.get("detected_namespaces", []))
        return f"SupportedAppProtocolReq [{ns}]"
    if msg == "SupportedAppProtocolRes":
        return f"SupportedAppProtocolRes [{decoded.get('response_code')}, SchemaID={decoded.get('selected_schema_id')}]"

    f = decoded.get("fields", {})
    parts: List[str] = []

    if "ResponseCode" in f:
        parts.append(f"Result={f['ResponseCode']}")
    if "ReadyToChargeState" in f:
        parts.append(f"Action={f['ReadyToChargeState']}")
    if "ChargeProgress" in f:
        parts.append(f"Action={f['ChargeProgress']}")
    if "EVSEProcessing" in f:
        parts.append(f"Processing={f['EVSEProcessing']}")
    if "EVSEID" in f:
        parts.append(f"EVSEID={f['EVSEID']}")

    ev_st = f.get("DC_EVStatus")
    if ev_st:
        parts.append(f"EVReady={ev_st['EVReady']}  SoC={ev_st['EVRESSSOC_pct']}%  Err={ev_st['EVErrorCode']}")

    evse_st = f.get("DC_EVSEStatus")
    if evse_st:
        iso = f"  Iso={evse_st['EVSEIsolationStatus']}" if evse_st.get("EVSEIsolationStatus") else ""
        parts.append(f"EVSE={evse_st['EVSEStatusCode']}{iso}  Notif={evse_st['EVSENotification']}")

    if "EVTargetVoltage" in f:
        parts.append(f"TargetV={f['EVTargetVoltage']['value']}V")
    if "EVTargetCurrent" in f:
        parts.append(f"TargetI={f['EVTargetCurrent']['value']}A")
    if "EVSEPresentVoltage" in f:
        parts.append(f"PresentV={f['EVSEPresentVoltage']['value']}V")
    if "EVSEPresentCurrent" in f:
        parts.append(f"PresentI={f['EVSEPresentCurrent']['value']}A")
    if f.get("EVMaximumVoltageLimit"):
        parts.append(f"MaxV={f['EVMaximumVoltageLimit']['value']}V")
    if f.get("EVMaximumCurrentLimit"):
        parts.append(f"MaxI={f['EVMaximumCurrentLimit']['value']}A")
    if f.get("EVMaximumPowerLimit"):
        parts.append(f"MaxP={f['EVMaximumPowerLimit']['value']}W")
    if "ChargingComplete" in f and f["ChargingComplete"]:
        parts.append("ChargingComplete=True")

    detail = f" | {'  '.join(parts)}" if parts else ""
    return f"{msg}{detail}"


def decode_exi_payload(payload_type: int, exi_bytes: bytes, active_schema: str = "DIN") -> Optional[Dict[str, Any]]:
    """
    Decodes CCS V2GTP EXI payloads for SupportedAppProtocol, DIN SPEC 70121, and ISO 15118-2.
    Uses libcbv2g (via expy) when installed; otherwise uses built-in CCS XSD bitstream parsing.
    """
    if not exi_bytes:
        return None

    # Handle CCS SECC Discovery Protocol (SDP) UDP packets (non-EXI)
    if payload_type == 0x9000 and len(exi_bytes) >= 2:
        sec, tp = exi_bytes[0], exi_bytes[1]
        return {
            "message": "SDP_Request",
            "security": "TLS" if sec == 0x00 else f"No_TLS (0x{sec:02X})",
            "transport": "TCP" if tp == 0x00 else f"0x{tp:02X}",
        }
    if payload_type == 0x9001 and len(exi_bytes) >= 20:
        ip_raw = exi_bytes[0:16]
        port, sec, tp = struct.unpack_from(">HBB", exi_bytes, 16)
        ip_str = ":".join(f"{struct.unpack_from('>H', ip_raw, i)[0]:x}" for i in range(0, 16, 2))
        return {
            "message": "SDP_Response",
            "secc_ipv6": ip_str,
            "secc_port": port,
            "security": "TLS" if sec == 0x00 else f"No_TLS (0x{sec:02X})",
            "transport": "TCP" if tp == 0x00 else f"0x{tp:02X}",
        }

    if payload_type != 0x8001:
        return None

    # 1. If expy (EVerest libcbv2g) is installed, decode full schema-exact structure
    if _EXPY_PROCESSORS is not None:
        order = ["APP", active_schema, "ISO2" if active_schema == "DIN" else "DIN"]
        for ns_key in order:
            proc = _EXPY_PROCESSORS.get(ns_key)
            if proc is None:
                continue
            try:
                full_doc = proc.decode(exi_bytes)
                return {"codec": f"libcbv2g ({ns_key})", "document": full_doc}
            except Exception:
                continue

    # 2. Pure-Python CCS EXI header & V2G_Message bitstream parser
    # SupportedAppProtocolReq: starts with 0x80 and bit 8 == 0 (root event 0 = supportedAppProtocolReq)
    if len(exi_bytes) >= 20 and exi_bytes[0] == 0x80 and (exi_bytes[1] & 0x80) == 0x00:
        br = _BitReader(exi_bytes, bit_pos=9)  # skip 0x80 header (8b) + root event 0 (1b)
        protocols: List[Dict[str, Any]] = []
        try:
            while br.read_bits(1) == 0:
                raw_uri_len = br.read_uint_var()
                if raw_uri_len < 2 or raw_uri_len > 128:
                    break
                uri_bytes = br.read_bytes(raw_uri_len - 2)
                uri_str = uri_bytes.decode("ascii", errors="replace")
                major = br.read_uint_var()
                minor = br.read_uint_var()
                schema_id = br.read_bits(8)
                priority = br.read_bits(8)
                protocols.append({
                    "ProtocolNamespace": uri_str,
                    "Version": f"{major}.{minor}",
                    "SchemaID": schema_id,
                    "Priority": priority,
                })
        except EOFError:
            pass

        if protocols:
            return {
                "codec": "builtin_ccs_exi",
                "message": "SupportedAppProtocolReq",
                "protocols": protocols,
                "detected_namespaces": [p["ProtocolNamespace"] for p in protocols],
            }

    # SupportedAppProtocolRes (3 to 5 bytes, starts with 0x80 and bit 7 == 1)
    if 3 <= len(exi_bytes) <= 5 and exi_bytes[0] == 0x80 and (exi_bytes[1] & 0x80) == 0x80:
        br = _BitReader(exi_bytes)
        try:
            _hdr = br.read_bits(8)
            _root_evt = br.read_bits(1)
            rc_code = br.read_bits(2)
            has_schema_id = br.read_bits(1)
            schema_id = br.read_bits(8) if has_schema_id else None
            rc_names = {
                0: "OK_SuccessfulNegotiation",
                1: "OK_SuccessfulNegotiationWithMinorDeviation",
                2: "Failed_NoNegotiation",
            }
            return {
                "codec": "builtin_ccs_exi",
                "message": "SupportedAppProtocolRes",
                "response_code": rc_names.get(rc_code, f"Code_{rc_code}"),
                "selected_schema_id": schema_id,
            }
        except EOFError:
            pass

    # SupportedAppProtocolRes (3 to 5 bytes, starts with 0x80 and 2-bit root event == 0b01 -> 0x40..0x7F)
    if 3 <= len(exi_bytes) <= 5 and exi_bytes[0] == 0x80 and (exi_bytes[1] & 0xC0) == 0x40:
        br = _BitReader(exi_bytes)
        try:
            _hdr = br.read_bits(8)         # 0x80 EXI header
            _root_evt = br.read_bits(2)    # 0b01 = supportedAppProtocolRes
            rc_code = br.read_bits(2)      # 0=OK_SuccessfulNegotiation, 1=OK_MinorDeviation, 2=Failed
            has_schema_id = br.read_bits(1)
            schema_id = br.read_bits(8) if has_schema_id else None
            # Some OpenV2G builds encode SchemaID after an event bit when has_schema_id == 0
            if schema_id is None and len(exi_bytes) >= 4 and exi_bytes[3] != 0x00:
                schema_id = exi_bytes[3] >> 6 if (exi_bytes[3] & 0xC0) else exi_bytes[3]
            rc_names = {
                0: "OK_SuccessfulNegotiation",
                1: "OK_SuccessfulNegotiationWithMinorDeviation",
                2: "Failed_NoNegotiation",
            }
            return {
                "codec": "builtin_ccs_exi",
                "message": "SupportedAppProtocolRes",
                "response_code": rc_names.get(rc_code, f"Code_{rc_code}"),
                "selected_schema_id": schema_id if schema_id is not None else 1,
            }
        except EOFError:
            pass

    if len(exi_bytes) < 3 or exi_bytes[0] != 0x80:
        return {"codec": "builtin_ccs_exi", "message": "Unparsed_EXI_Payload"}

    # 2a. CCS V2G_Message with 8-byte SessionID (starts with 0x80 0x9A):
    if len(exi_bytes) >= 13 and exi_bytes[1] == 0x9A:
        session_id_hex = exi_bytes[2:10].hex().upper()

        # Special framing for SessionSetupRes (bytes 10..11 == 0x00 0x11)
        if exi_bytes[10] == 0x00 and exi_bytes[11] == 0x11:
            rc = (exi_bytes[12] >> 3) & 0x1F
            # EVSEID / assigned session token is packed starting at byte 14 (4-bit shifted)
            evse_id_bytes = bytes(
                ((exi_bytes[i] & 0x0F) << 4) | (exi_bytes[i + 1] >> 4)
                for i in range(14, len(exi_bytes) - 1)
            )
            fields = {
                "ResponseCode": CCS_RESPONSE_CODES.get(rc, f"Code_{rc}"),
                "EVSEID": evse_id_bytes.hex().upper(),
            }
            return {
                "codec": "builtin_ccs_exi",
                "schema": active_schema,
                "session_id": session_id_hex,
                "message": "SessionSetupRes",
                "fields": fields,
            }

        # Standard V2G_Message body framing (bytes 10..11 == 0x4C 0x51, opcode at byte 12)
        op_byte = exi_bytes[12]
        msg_name = CCS_OPCODES_BYTE12.get(op_byte & 0xF0)
        if msg_name is None:
            din_idx = ((exi_bytes[11] & 0x01) << 4) | (op_byte >> 4)
            msg_name = DIN70121_BODY_ELEMENTS.get(din_idx, f"CCS_BodyOpcode_0x{op_byte:02X}")

        fields = _decode_ccs_exi_body(msg_name, exi_bytes[13:], active_schema=active_schema)
        result: Dict[str, Any] = {
            "codec": "builtin_ccs_exi",
            "schema": active_schema,
            "session_id": session_id_hex,
            "message": msg_name,
        }
        if fields:
            result["fields"] = fields
        return result

    # 2b. SessionSetupReq / variable-length SessionID fallback
    try:
        br = _BitReader(exi_bytes)
        _hdr = br.read_bits(8)
        first_bit = br.read_bits(1)
        br.bit_pos = 8 if first_bit == 0 else 9
        raw_sid_len = br.read_uint_var()
        if 1 <= raw_sid_len <= 9:
            sid_len = raw_sid_len - 1
            sid_bytes = br.read_bytes(sid_len)
            session_id_hex = sid_bytes.hex().upper() if sid_len > 0 else "00 (Empty)"
            return {
                "codec": "builtin_ccs_exi",
                "schema": active_schema,
                "session_id": session_id_hex,
                "message": "SessionSetupReq" if sid_len <= 1 else "V2G_Message",
            }
    except EOFError:
        pass

    return {"codec": "builtin_ccs_exi", "message": "Unparsed_EXI_Payload"}


def parse_can_batch(payload: bytes) -> List[CanFrame]:
    """Parses 16-byte CAN entries: <uint32 tick><uint32 can_id><8B data>."""
    frames: List[CanFrame] = []
    for off in range(0, len(payload) - 15, 16):
        tick, raw_id = struct.unpack_from("<II", payload, off)
        cdata = bytes(payload[off + 8 : off + 16])
        base_id = raw_id & 0x7FF
        name = CHADEMO_CAN_NAMES.get(base_id, f"CAN_0x{base_id:03X}")
        dec = decode_chademo_can(base_id, cdata)
        frames.append(
            CanFrame(
                tick=tick,
                raw_id=raw_id,
                can_id=base_id,
                name=name,
                data_hex=cdata.hex(" "),
                decoded=dec,
                summary=_format_can_summary(base_id, dec),
            )
        )
    return frames


def parse_v2g_record(payload: bytes, active_schema: str = "DIN") -> Optional[V2gPacket]:
    """Parses <uint32 tick><8B V2GTP header><EXI payload>."""
    if len(payload) < 12:
        return None
    tick = struct.unpack_from("<I", payload, 0)[0]
    ver, inv_ver, ptype, plen = struct.unpack_from(">BBHI", payload, 4)
    ptype_name = V2GTP_PAYLOAD_TYPES.get(ptype, f"UNKNOWN_0x{ptype:04X}")
    exi_bytes = bytes(payload[12:])
    dec = decode_exi_payload(ptype, exi_bytes, active_schema=active_schema)
    return V2gPacket(
        tick=tick,
        v2gtp_version=ver,
        v2gtp_inv_version=inv_ver,
        payload_type=ptype,
        payload_type_name=ptype_name,
        payload_length=plen,
        exi_hex=exi_bytes.hex(" "),
        decoded_exi=dec,
        summary=_format_v2g_summary(dec),
    )


def parse_flash_dump(buf: bytes | bytearray) -> List[LogRecord]:
    """Walks the binary flash buffer, skipping 0xFF sector padding and decoding records."""
    pos = 0
    size = len(buf)
    records: List[LogRecord] = []
    active_schema = "DIN"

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
            if "15118" in rec.message:
                active_schema = "ISO2"
            elif "70121" in rec.message or "DIN" in rec.message:
                active_schema = "DIN"
        elif rtype == 0x06:
            rec.can_frames = parse_can_batch(payload)
        elif rtype in (0x05, 0x0A, 0x0B):
            v2g = parse_v2g_record(payload, active_schema=active_schema)
            rec.v2g_packet = v2g
            rec.tick = v2g.tick if v2g else None
            if v2g and v2g.decoded_exi:
                namespaces = v2g.decoded_exi.get("detected_namespaces", [])
                if any("15118" in ns for ns in namespaces) and not any("70121" in ns for ns in namespaces):
                    active_schema = "ISO2"
        else:
            rec.raw_hex = payload.hex(" ")

        records.append(rec)
        pos += 8 + plen

    return records


def main() -> None:
    ap = argparse.ArgumentParser(description="Parse CHAdeMO2C / SECC binary flash log dumps.")
    ap.add_argument("input", type=Path, help="Path to raw binary dump (.bin)")
    ap.add_argument("--json", type=Path, help="Optional path to export full decoded JSON")
    ap.add_argument("--no-can", action="store_true", help="Hide CAN batch frames on stdout (still saved in JSON)")
    args = ap.parse_args()

    buf = args.input.read_bytes()
    records = parse_flash_dump(buf)

    dir_labels = {
        0x0A: "EV -> ADAPTER",
        0x0B: "ADAPTER -> EV",
        0x05: "V2G_BUF      ",
    }

    for r in records:
        if r.record_type == 0x04:
            print(f"{r.timestamp_s:5d}s | SLEEP   | {r.message}")
        elif r.record_type == 0x09:
            print(f"{r.timestamp_s:5d}s | LOG     | {r.message}")
        elif r.record_type == 0x06 and r.can_frames and not args.no_can:
            print(f"{r.timestamp_s:5d}s | CAN     | ({len(r.can_frames)} frames)")
            for f in r.can_frames:
                detail = f": {f.summary}" if f.summary else f": [{f.data_hex}]"
                print(f"       |   {f.name:<27}{detail}")
        elif r.record_type in (0x05, 0x0A, 0x0B) and r.v2g_packet:
            v = r.v2g_packet
            direction = dir_labels.get(r.record_type, r.record_name)
            detail = v.summary or v.payload_type_name
            print(f"{r.timestamp_s:5d}s | V2G     | {direction} | {detail}")

    if args.json:
        args.json.write_text(json.dumps([asdict(r) for r in records], indent=2), encoding="utf-8")
        print(f"\nExported {len(records)} records to {args.json}")


if __name__ == "__main__":
    main()
