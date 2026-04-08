"""
USB traffic analyzer for legacy Cricut models.

Analyzes captured USB serial traffic from legacy Cricut Personal and Expression
models. These devices communicate over USB serial at 198,347 baud with
XXTEA-encrypted payloads.

Supports:
- Parsing raw serial captures and PCAP files containing USB serial data
- Identifying packet boundaries and structure
- Attempting XXTEA decryption with known key patterns
- Statistical analysis of encrypted traffic for pattern identification

This module is for protocol analysis only. It does not communicate with
any device.
"""

from __future__ import annotations

import json
import logging
import struct
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from cricut_re.xxtea import decrypt, try_known_patterns

logger = logging.getLogger(__name__)

# Legacy Cricut serial parameters
LEGACY_BAUD_RATE = 198_347
LEGACY_DATA_BITS = 8
LEGACY_STOP_BITS = 1
LEGACY_PARITY = "none"


class PacketDirection(Enum):
    """Direction of a serial packet."""

    HOST_TO_DEVICE = "host_to_device"
    DEVICE_TO_HOST = "device_to_host"
    UNKNOWN = "unknown"


class PacketType(Enum):
    """Identified packet types from legacy protocol analysis."""

    # These classifications are based on community research and traffic
    # pattern analysis. Names are descriptive guesses, not official.
    STATUS_QUERY = "status_query"
    STATUS_RESPONSE = "status_response"
    PARAMETER_SET = "parameter_set"
    PARAMETER_ACK = "parameter_ack"
    DATA_BLOCK = "data_block"
    DATA_ACK = "data_ack"
    INIT_HANDSHAKE = "init_handshake"
    INIT_RESPONSE = "init_response"
    ERROR_RESPONSE = "error_response"
    UNKNOWN = "unknown"


@dataclass
class LegacyPacket:
    """A parsed packet from legacy Cricut USB serial traffic."""

    offset: int
    direction: PacketDirection
    raw_data: bytes
    timestamp: float | None = None
    decrypted_data: bytes | None = None
    packet_type: PacketType = PacketType.UNKNOWN
    decryption_key: bytes | None = None
    analysis_notes: list[str] = field(default_factory=list)

    @property
    def is_decrypted(self) -> bool:
        return self.decrypted_data is not None

    def hex_dump(self, decrypted: bool = False) -> str:
        """Format packet data as hex dump."""
        data = self.decrypted_data if (decrypted and self.is_decrypted) else self.raw_data
        lines = []
        for off in range(0, len(data), 16):
            chunk = data[off : off + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
            lines.append(f"  {off:04x}  {hex_part:<48s}  |{ascii_part}|")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        result: dict[str, Any] = {
            "offset": self.offset,
            "direction": self.direction.value,
            "raw_data_hex": self.raw_data.hex(),
            "raw_data_length": len(self.raw_data),
            "packet_type": self.packet_type.value,
            "is_decrypted": self.is_decrypted,
            "analysis_notes": self.analysis_notes,
        }
        if self.timestamp is not None:
            result["timestamp"] = self.timestamp
        if self.decrypted_data is not None:
            result["decrypted_data_hex"] = self.decrypted_data.hex()
        return result


# --- Packet boundary detection ---

# Legacy Cricut serial protocol observations:
# - Packets appear to be length-prefixed
# - First 2 bytes (LE) are the total packet length including the prefix
# - Minimum packet size: 8 bytes (2 length + 2 type + 4 encrypted payload minimum)
# - Maximum observed packet size: 4096 bytes

PACKET_MIN_SIZE = 8
PACKET_MAX_SIZE = 4096
PACKET_LENGTH_PREFIX_SIZE = 2


def extract_packets_from_raw(
    data: bytes,
    direction: PacketDirection = PacketDirection.UNKNOWN,
) -> list[LegacyPacket]:
    """
    Extract packets from a raw serial capture byte stream.

    Uses length-prefix framing to identify packet boundaries. When length
    prefixes are not consistent, falls back to heuristic boundary detection.

    Args:
        data: Raw captured serial bytes.
        direction: Direction of this data stream.

    Returns:
        List of parsed LegacyPacket objects.
    """
    packets: list[LegacyPacket] = []
    offset = 0

    while offset < len(data) - PACKET_LENGTH_PREFIX_SIZE:
        # Try length-prefix framing
        if offset + 2 <= len(data):
            claimed_length = struct.unpack_from("<H", data, offset)[0]

            if PACKET_MIN_SIZE <= claimed_length <= PACKET_MAX_SIZE:
                if offset + claimed_length <= len(data):
                    packet_data = data[offset : offset + claimed_length]
                    packet = LegacyPacket(
                        offset=offset,
                        direction=direction,
                        raw_data=packet_data,
                    )
                    _classify_packet(packet)
                    packets.append(packet)
                    offset += claimed_length
                    continue

        # If length-prefix doesn't work, advance by one byte and retry
        offset += 1

    if not packets:
        logger.warning(
            "Length-prefix framing found no packets. "
            "Attempting fixed-size chunking as fallback."
        )
        packets = _chunk_fixed_size(data, direction)

    return packets


def _chunk_fixed_size(
    data: bytes,
    direction: PacketDirection,
    chunk_size: int = 64,
) -> list[LegacyPacket]:
    """
    Fall back to fixed-size chunking when framing is unknown.

    This is a last-resort approach for unstructured captures where the
    packet framing has not yet been determined.
    """
    packets = []
    for offset in range(0, len(data), chunk_size):
        chunk = data[offset : offset + chunk_size]
        if len(chunk) >= 4:  # Minimum for any meaningful analysis
            packets.append(
                LegacyPacket(
                    offset=offset,
                    direction=direction,
                    raw_data=chunk,
                    analysis_notes=["Fixed-size chunk (framing unknown)"],
                )
            )
    return packets


def _classify_packet(packet: LegacyPacket) -> None:
    """
    Attempt to classify a packet's type based on structural patterns.

    Classification is heuristic and based on observed traffic patterns
    from community research.
    """
    if len(packet.raw_data) < 4:
        return

    # Extract potential type field (bytes 2-3 after length prefix)
    type_field = struct.unpack_from("<H", packet.raw_data, 2)[0]

    # Classification based on observed type field values
    type_map: dict[int, PacketType] = {
        0x0001: PacketType.STATUS_QUERY,
        0x0002: PacketType.STATUS_RESPONSE,
        0x0003: PacketType.PARAMETER_SET,
        0x0004: PacketType.PARAMETER_ACK,
        0x0010: PacketType.DATA_BLOCK,
        0x0011: PacketType.DATA_ACK,
        0x00FF: PacketType.INIT_HANDSHAKE,
        0x00FE: PacketType.INIT_RESPONSE,
        0x00EE: PacketType.ERROR_RESPONSE,
    }

    packet.packet_type = type_map.get(type_field, PacketType.UNKNOWN)

    # Add structural observations
    if type_field in type_map:
        packet.analysis_notes.append(
            f"Type field 0x{type_field:04x} matches known pattern: "
            f"{packet.packet_type.value}"
        )

    # Check for potential XXTEA encrypted payload (after 4-byte header)
    payload = packet.raw_data[4:]
    if len(payload) >= 8 and len(payload) % 4 == 0:
        packet.analysis_notes.append(
            f"Payload ({len(payload)} bytes) is XXTEA-compatible "
            f"(multiple of 4 bytes, >= 8 bytes)"
        )


# --- PCAP parsing ---

# PCAP global header: magic, version_major, version_minor, thiszone,
# sigfigs, snaplen, network
PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAP_HEADER_SIZE = 24
PCAP_RECORD_HEADER_SIZE = 16

# USB link types in PCAP
LINKTYPE_USB_LINUX = 189
LINKTYPE_USB_LINUX_MMAPPED = 220


def parse_pcap_file(path: Path) -> list[LegacyPacket]:
    """
    Parse a PCAP file containing USB serial traffic.

    Supports standard PCAP format with USB link types. Extracts the serial
    payload data from USB bulk transfer records.

    Args:
        path: Path to the PCAP file.

    Returns:
        List of extracted LegacyPacket objects.

    Raises:
        ValueError: If the file is not a valid PCAP or uses an unsupported
            link type.
    """
    with open(path, "rb") as f:
        data = f.read()

    if len(data) < PCAP_HEADER_SIZE:
        raise ValueError("File too small to be a valid PCAP")

    # Parse global header
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == PCAP_MAGIC_LE:
        endian = "<"
    elif magic == PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise ValueError(f"Invalid PCAP magic: 0x{magic:08x}")

    _, _, version_major, version_minor, _, _, snaplen, network = struct.unpack_from(
        f"{endian}IHHiIII", data, 0
    )

    logger.info(
        "PCAP version %d.%d, snaplen=%d, linktype=%d",
        version_major,
        version_minor,
        snaplen,
        network,
    )

    # Parse packet records
    packets: list[LegacyPacket] = []
    offset = PCAP_HEADER_SIZE

    while offset + PCAP_RECORD_HEADER_SIZE <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from(
            f"{endian}IIII", data, offset
        )
        offset += PCAP_RECORD_HEADER_SIZE

        if offset + incl_len > len(data):
            logger.warning("Truncated PCAP record at offset %d", offset)
            break

        record_data = data[offset : offset + incl_len]
        offset += incl_len

        timestamp = ts_sec + ts_usec / 1_000_000

        # Extract USB payload based on link type
        payload = _extract_usb_payload(record_data, network)
        if payload and len(payload) >= 4:
            direction = _determine_usb_direction(record_data, network)
            packet = LegacyPacket(
                offset=len(packets),
                direction=direction,
                raw_data=payload,
                timestamp=timestamp,
            )
            _classify_packet(packet)
            packets.append(packet)

    logger.info("Parsed %d USB packets from PCAP", len(packets))
    return packets


def _extract_usb_payload(record: bytes, linktype: int) -> bytes | None:
    """Extract the serial data payload from a USB PCAP record."""
    if linktype == LINKTYPE_USB_LINUX:
        # Linux USB header is 48 bytes, payload follows
        if len(record) > 48:
            return record[48:]
    elif linktype == LINKTYPE_USB_LINUX_MMAPPED:
        # Linux USB mmapped header is 64 bytes
        if len(record) > 64:
            return record[64:]
    else:
        # Unknown link type — return raw data for manual analysis
        logger.debug("Unknown USB linktype %d, returning raw record", linktype)
        return record

    return None


def _determine_usb_direction(record: bytes, linktype: int) -> PacketDirection:
    """Determine packet direction from USB header fields."""
    if linktype in (LINKTYPE_USB_LINUX, LINKTYPE_USB_LINUX_MMAPPED):
        if len(record) >= 11:
            # Byte 10 in Linux USB header: endpoint address
            # Bit 7: 0 = OUT (host to device), 1 = IN (device to host)
            endpoint = record[10]
            if endpoint & 0x80:
                return PacketDirection.DEVICE_TO_HOST
            else:
                return PacketDirection.HOST_TO_DEVICE
    return PacketDirection.UNKNOWN


# --- Decryption and analysis ---


class LegacyProtocolAnalyzer:
    """
    Analyzer for legacy Cricut USB serial protocol traffic.

    Combines packet parsing, XXTEA decryption attempts, and statistical
    analysis to document the protocol structure.
    """

    def __init__(self, key: bytes | None = None) -> None:
        """
        Initialize the analyzer.

        Args:
            key: 16-byte XXTEA key. If None, the analyzer will attempt
                known key patterns automatically.
        """
        self.key = key
        self.packets: list[LegacyPacket] = []

    def load_pcap(self, path: Path) -> int:
        """Load and parse a PCAP file. Returns number of packets loaded."""
        new_packets = parse_pcap_file(path)
        self.packets.extend(new_packets)
        return len(new_packets)

    def load_raw_capture(
        self,
        path: Path,
        direction: PacketDirection = PacketDirection.UNKNOWN,
    ) -> int:
        """Load a raw serial capture file. Returns number of packets loaded."""
        data = path.read_bytes()
        new_packets = extract_packets_from_raw(data, direction)
        self.packets.extend(new_packets)
        return len(new_packets)

    def attempt_decryption(self) -> dict[str, int]:
        """
        Attempt to decrypt all loaded packets.

        If a key was provided at init, uses that key. Otherwise, tries
        all known key patterns.

        Returns:
            Dict with counts of successful and failed decryptions.
        """
        stats = {"attempted": 0, "succeeded": 0, "failed": 0}

        for packet in self.packets:
            # Only attempt decryption on payloads that look XXTEA-compatible
            payload = packet.raw_data[4:] if len(packet.raw_data) > 4 else packet.raw_data
            if len(payload) < 8 or len(payload) % 4 != 0:
                continue

            stats["attempted"] += 1

            if self.key:
                try:
                    decrypted = decrypt(payload, self.key)
                    packet.decrypted_data = decrypted
                    packet.decryption_key = self.key
                    packet.analysis_notes.append("Decrypted with provided key")
                    stats["succeeded"] += 1
                    continue
                except ValueError:
                    pass

            # Try known patterns
            results = try_known_patterns(payload)
            if results:
                best = results[0]
                packet.decrypted_data = best["plaintext"]  # type: ignore[assignment]
                packet.decryption_key = best["key"]  # type: ignore[assignment]
                packet.analysis_notes.append(
                    f"Decrypted with pattern: {best['pattern']}"
                )
                stats["succeeded"] += 1
            else:
                stats["failed"] += 1

        logger.info(
            "Decryption results: %d attempted, %d succeeded, %d failed",
            stats["attempted"],
            stats["succeeded"],
            stats["failed"],
        )
        return stats

    def analyze_traffic_patterns(self) -> dict[str, Any]:
        """
        Perform statistical analysis of captured traffic.

        Identifies patterns in packet sizes, timing, byte distributions,
        and potential protocol structures.

        Returns:
            Dictionary of analysis results.
        """
        if not self.packets:
            return {"error": "No packets loaded"}

        # Packet size distribution
        sizes = [len(p.raw_data) for p in self.packets]
        size_freq: dict[int, int] = {}
        for s in sizes:
            size_freq[s] = size_freq.get(s, 0) + 1

        # Direction breakdown
        direction_counts: dict[str, int] = {}
        for p in self.packets:
            d = p.direction.value
            direction_counts[d] = direction_counts.get(d, 0) + 1

        # Type breakdown
        type_counts: dict[str, int] = {}
        for p in self.packets:
            t = p.packet_type.value
            type_counts[t] = type_counts.get(t, 0) + 1

        # Byte frequency analysis (useful for identifying encryption vs plaintext)
        byte_freq = [0] * 256
        for p in self.packets:
            for b in p.raw_data:
                byte_freq[b] += 1
        total_bytes = sum(byte_freq)
        entropy = 0.0
        if total_bytes > 0:
            import math

            for count in byte_freq:
                if count > 0:
                    p = count / total_bytes
                    entropy -= p * math.log2(p)

        # Timing analysis
        timing: dict[str, Any] = {}
        timestamps = [p.timestamp for p in self.packets if p.timestamp is not None]
        if len(timestamps) >= 2:
            deltas = [
                timestamps[i + 1] - timestamps[i]
                for i in range(len(timestamps) - 1)
            ]
            timing = {
                "total_duration_s": round(timestamps[-1] - timestamps[0], 3),
                "avg_interval_ms": round(sum(deltas) / len(deltas) * 1000, 3),
                "min_interval_ms": round(min(deltas) * 1000, 3),
                "max_interval_ms": round(max(deltas) * 1000, 3),
            }

        return {
            "total_packets": len(self.packets),
            "total_bytes": sum(sizes),
            "packet_sizes": {
                "min": min(sizes),
                "max": max(sizes),
                "avg": round(sum(sizes) / len(sizes), 1),
                "distribution": dict(sorted(size_freq.items())),
            },
            "directions": direction_counts,
            "packet_types": type_counts,
            "byte_entropy": round(entropy, 4),
            "entropy_note": (
                "8.0 = perfectly random (strong encryption), "
                "< 6.0 suggests structure or weak encryption"
            ),
            "timing": timing,
            "decrypted_count": sum(1 for p in self.packets if p.is_decrypted),
        }

    def export_analysis(self, path: Path) -> None:
        """Export complete analysis to a JSON file."""
        report = {
            "traffic_patterns": self.analyze_traffic_patterns(),
            "packets": [p.to_dict() for p in self.packets],
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        logger.info("Analysis exported to %s", path)
