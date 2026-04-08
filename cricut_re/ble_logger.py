"""
BLE traffic logger for Cricut protocol analysis.

Captures all GATT reads, writes, and notifications on a connected Cricut
device with precise timestamps and hex dumps. Saves captured traffic in a
structured log format suitable for offline protocol analysis.

This module performs passive observation only. It subscribes to notifications
and logs characteristic reads but does not write any data to the device.
"""

from __future__ import annotations

import asyncio
import json
import logging
import struct
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, BinaryIO

from bleak import BleakClient
from bleak.backends.characteristic import BleakGATTCharacteristic

logger = logging.getLogger(__name__)


class GattOperation(Enum):
    """Type of GATT operation observed."""

    READ = "read"
    WRITE = "write"
    WRITE_NO_RESPONSE = "write_no_response"
    NOTIFICATION = "notification"
    INDICATION = "indication"


@dataclass
class GattEvent:
    """A single captured GATT event."""

    timestamp: float
    operation: GattOperation
    service_uuid: str
    characteristic_uuid: str
    handle: int
    data: bytes
    metadata: dict[str, Any] = field(default_factory=dict)

    def hex_dump(self, bytes_per_line: int = 16) -> str:
        """Format the event data as a hex dump with ASCII sidebar."""
        lines = []
        for offset in range(0, len(self.data), bytes_per_line):
            chunk = self.data[offset : offset + bytes_per_line]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(
                chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk
            )
            lines.append(f"  {offset:04x}  {hex_part:<{bytes_per_line * 3}}  |{ascii_part}|")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "timestamp": self.timestamp,
            "timestamp_iso": time.strftime(
                "%Y-%m-%dT%H:%M:%S", time.gmtime(self.timestamp)
            )
            + f".{int(self.timestamp * 1000) % 1000:03d}Z",
            "operation": self.operation.value,
            "service_uuid": self.service_uuid,
            "characteristic_uuid": self.characteristic_uuid,
            "handle": self.handle,
            "data_hex": self.data.hex(),
            "data_length": len(self.data),
            "metadata": self.metadata,
        }

    def format_log_line(self) -> str:
        """Format as a single-line log entry."""
        ts = time.strftime("%H:%M:%S", time.localtime(self.timestamp))
        ms = int(self.timestamp * 1000) % 1000
        op = self.operation.value.upper()
        data_hex = self.data.hex()
        return (
            f"[{ts}.{ms:03d}] {op:20s} "
            f"char={self.characteristic_uuid} "
            f"handle=0x{self.handle:04x} "
            f"len={len(self.data):3d} "
            f"data={data_hex}"
        )


# PCAP-NG-like binary format for captured BLE traffic.
# This uses a simplified custom format since standard PCAP does not have
# a native BLE GATT link type that captures at the application layer.
# Format: Custom header + sequence of TLV records.

CAPTURE_MAGIC = b"CRICUT_BLE_CAP\x00\x01"  # 16 bytes magic + version
RECORD_HEADER_FORMAT = "<dBHHI"  # timestamp(f64), operation(u8), service_hash(u16), handle(u16), data_len(u32)
RECORD_HEADER_SIZE = struct.calcsize(RECORD_HEADER_FORMAT)


class CaptureWriter:
    """
    Writes captured BLE events to a binary capture file.

    File format:
        - 16-byte magic header
        - Sequence of records, each:
            - 8 bytes: timestamp (float64 LE, Unix epoch)
            - 1 byte: operation type enum
            - 2 bytes: service UUID hash (uint16 LE)
            - 2 bytes: characteristic handle (uint16 LE)
            - 4 bytes: data length (uint32 LE)
            - N bytes: raw data
            - Variable: null-terminated characteristic UUID string
    """

    def __init__(self, file: BinaryIO) -> None:
        self._file = file
        self._count = 0
        self._file.write(CAPTURE_MAGIC)

    def write_event(self, event: GattEvent) -> None:
        """Write a single GATT event to the capture file."""
        op_byte = {
            GattOperation.READ: 0,
            GattOperation.WRITE: 1,
            GattOperation.WRITE_NO_RESPONSE: 2,
            GattOperation.NOTIFICATION: 3,
            GattOperation.INDICATION: 4,
        }[event.operation]

        # Hash service UUID to 16 bits for compact storage
        svc_hash = _uuid_hash16(event.service_uuid)

        uuid_bytes = event.characteristic_uuid.encode("ascii") + b"\x00"

        header = struct.pack(
            RECORD_HEADER_FORMAT,
            event.timestamp,
            op_byte,
            svc_hash,
            event.handle,
            len(event.data),
        )
        self._file.write(header)
        self._file.write(event.data)
        self._file.write(uuid_bytes)
        self._count += 1

    @property
    def event_count(self) -> int:
        return self._count


class CaptureReader:
    """Reads captured BLE events from a binary capture file."""

    def __init__(self, file: BinaryIO) -> None:
        self._file = file
        magic = file.read(len(CAPTURE_MAGIC))
        if magic != CAPTURE_MAGIC:
            raise ValueError(
                f"Invalid capture file magic: {magic!r} (expected {CAPTURE_MAGIC!r})"
            )

    def read_events(self) -> list[GattEvent]:
        """Read all events from the capture file."""
        op_map = {
            0: GattOperation.READ,
            1: GattOperation.WRITE,
            2: GattOperation.WRITE_NO_RESPONSE,
            3: GattOperation.NOTIFICATION,
            4: GattOperation.INDICATION,
        }

        events = []
        while True:
            header_bytes = self._file.read(RECORD_HEADER_SIZE)
            if len(header_bytes) < RECORD_HEADER_SIZE:
                break

            timestamp, op_byte, svc_hash, handle, data_len = struct.unpack(
                RECORD_HEADER_FORMAT, header_bytes
            )

            data = self._file.read(data_len)
            if len(data) < data_len:
                logger.warning("Truncated record at event %d", len(events))
                break

            # Read null-terminated UUID string
            uuid_chars = []
            while True:
                ch = self._file.read(1)
                if not ch or ch == b"\x00":
                    break
                uuid_chars.append(ch)
            char_uuid = b"".join(uuid_chars).decode("ascii", errors="replace")

            events.append(
                GattEvent(
                    timestamp=timestamp,
                    operation=op_map.get(op_byte, GattOperation.READ),
                    service_uuid=f"hash:0x{svc_hash:04x}",
                    characteristic_uuid=char_uuid,
                    handle=handle,
                    data=data,
                )
            )

        return events


def _uuid_hash16(uuid: str) -> int:
    """Compute a 16-bit hash of a UUID string for compact storage."""
    h = 0
    for c in uuid.encode("ascii"):
        h = ((h << 5) + h + c) & 0xFFFF
    return h


class CricutBleLogger:
    """
    BLE traffic logger that captures GATT notifications from a Cricut device.

    Connects to the specified device, subscribes to all notifiable
    characteristics, and logs all received data with timestamps.
    """

    def __init__(
        self,
        address: str,
        output_path: Path | None = None,
        json_output: bool = False,
    ) -> None:
        """
        Initialize the logger.

        Args:
            address: BLE address of the Cricut device.
            output_path: Path to save capture file. If None, logs to stdout only.
            json_output: If True and output_path is set, write JSON lines
                instead of binary capture format.
        """
        self.address = address
        self.output_path = output_path
        self.json_output = json_output
        self.events: list[GattEvent] = []
        self._capture_writer: CaptureWriter | None = None
        self._output_file: BinaryIO | None = None
        self._json_file: Any = None

    async def start(self, duration: float | None = None) -> list[GattEvent]:
        """
        Connect to device and log all GATT notifications.

        Args:
            duration: How long to log in seconds. None means log until
                interrupted (Ctrl+C).

        Returns:
            List of all captured GattEvent objects.
        """
        logger.info("Connecting to %s for traffic logging...", self.address)

        try:
            if self.output_path:
                if self.json_output:
                    self._json_file = open(self.output_path, "w", encoding="utf-8")
                else:
                    self._output_file = open(self.output_path, "wb")
                    self._capture_writer = CaptureWriter(self._output_file)

            async with BleakClient(self.address) as client:
                logger.info("Connected. Subscribing to notifications...")

                # Build a map of characteristic handle -> service UUID
                char_to_service: dict[int, str] = {}
                for service in client.services:
                    for char in service.characteristics:
                        char_to_service[char.handle] = str(service.uuid)

                # Subscribe to all notifiable characteristics
                subscribed_count = 0
                for service in client.services:
                    for char in service.characteristics:
                        if "notify" in char.properties or "indicate" in char.properties:
                            try:
                                await client.start_notify(
                                    char,
                                    lambda sender, data, _char=char, _svc=service: (
                                        self._handle_notification(
                                            str(_svc.uuid),
                                            str(_char.uuid),
                                            _char.handle,
                                            data,
                                        )
                                    ),
                                )
                                subscribed_count += 1
                                logger.info(
                                    "  Subscribed: %s (handle=0x%04x)",
                                    char.uuid,
                                    char.handle,
                                )
                            except Exception as e:
                                logger.warning(
                                    "  Failed to subscribe to %s: %s",
                                    char.uuid,
                                    e,
                                )

                logger.info(
                    "Subscribed to %d characteristics. Logging traffic...",
                    subscribed_count,
                )

                # Also perform initial reads of all readable characteristics
                for service in client.services:
                    for char in service.characteristics:
                        if "read" in char.properties:
                            try:
                                data = await client.read_gatt_char(char)
                                event = GattEvent(
                                    timestamp=time.time(),
                                    operation=GattOperation.READ,
                                    service_uuid=str(service.uuid),
                                    characteristic_uuid=str(char.uuid),
                                    handle=char.handle,
                                    data=data,
                                    metadata={"source": "initial_enumeration"},
                                )
                                self._record_event(event)
                            except Exception as e:
                                logger.debug(
                                    "Could not read %s: %s", char.uuid, e
                                )

                # Wait for the specified duration or until interrupted
                if duration:
                    await asyncio.sleep(duration)
                else:
                    logger.info("Press Ctrl+C to stop logging.")
                    try:
                        while True:
                            await asyncio.sleep(1)
                    except asyncio.CancelledError:
                        pass

                logger.info(
                    "Logging complete. Captured %d events.", len(self.events)
                )

        finally:
            if self._output_file:
                self._output_file.close()
            if self._json_file:
                self._json_file.close()

        return self.events

    def _handle_notification(
        self,
        service_uuid: str,
        char_uuid: str,
        handle: int,
        data: bytearray,
    ) -> None:
        """Callback for GATT notifications."""
        event = GattEvent(
            timestamp=time.time(),
            operation=GattOperation.NOTIFICATION,
            service_uuid=service_uuid,
            characteristic_uuid=char_uuid,
            handle=handle,
            data=bytes(data),
        )
        self._record_event(event)

    def _record_event(self, event: GattEvent) -> None:
        """Record an event to memory and optional output file."""
        self.events.append(event)
        logger.info(event.format_log_line())

        if self._capture_writer:
            self._capture_writer.write_event(event)

        if self._json_file:
            self._json_file.write(json.dumps(event.to_dict()) + "\n")
            self._json_file.flush()


def read_capture_file(path: Path) -> list[GattEvent]:
    """
    Read events from a binary capture file.

    Args:
        path: Path to the capture file.

    Returns:
        List of GattEvent objects.
    """
    with open(path, "rb") as f:
        reader = CaptureReader(f)
        return reader.read_events()


def read_json_log(path: Path) -> list[GattEvent]:
    """
    Read events from a JSON lines log file.

    Args:
        path: Path to the JSON log file.

    Returns:
        List of GattEvent objects.
    """
    events = []
    op_map = {v.value: v for v in GattOperation}

    with open(path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                events.append(
                    GattEvent(
                        timestamp=record["timestamp"],
                        operation=op_map.get(
                            record["operation"], GattOperation.READ
                        ),
                        service_uuid=record["service_uuid"],
                        characteristic_uuid=record["characteristic_uuid"],
                        handle=record["handle"],
                        data=bytes.fromhex(record["data_hex"]),
                        metadata=record.get("metadata", {}),
                    )
                )
            except (json.JSONDecodeError, KeyError) as e:
                logger.warning("Skipping malformed record at line %d: %s", line_num, e)

    return events


def summarize_capture(events: list[GattEvent]) -> dict[str, Any]:
    """
    Generate a summary of captured events for quick analysis.

    Args:
        events: List of captured GATT events.

    Returns:
        Dictionary with capture statistics and per-characteristic summaries.
    """
    if not events:
        return {"event_count": 0}

    by_char: dict[str, list[GattEvent]] = {}
    by_operation: dict[str, int] = {}

    for event in events:
        by_char.setdefault(event.characteristic_uuid, []).append(event)
        op_name = event.operation.value
        by_operation[op_name] = by_operation.get(op_name, 0) + 1

    time_start = min(e.timestamp for e in events)
    time_end = max(e.timestamp for e in events)

    char_summaries = {}
    for uuid, char_events in sorted(by_char.items()):
        data_sizes = [len(e.data) for e in char_events]
        char_summaries[uuid] = {
            "event_count": len(char_events),
            "operations": list({e.operation.value for e in char_events}),
            "min_data_size": min(data_sizes),
            "max_data_size": max(data_sizes),
            "avg_data_size": sum(data_sizes) / len(data_sizes),
            "first_data_hex": char_events[0].data.hex(),
            "last_data_hex": char_events[-1].data.hex(),
        }

    return {
        "event_count": len(events),
        "duration_seconds": round(time_end - time_start, 3),
        "operations": by_operation,
        "unique_characteristics": len(by_char),
        "characteristics": char_summaries,
    }
