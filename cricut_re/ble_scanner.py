"""
BLE scanner for identifying and enumerating Cricut devices.

Scans for Bluetooth Low Energy devices matching known Cricut manufacturer
data patterns and service UUIDs. Enumerates GATT services and characteristics
for protocol analysis.

This module is for passive observation and protocol documentation only.
It does not send commands to any device.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

logger = logging.getLogger(__name__)


class CricutModel(Enum):
    """Known Cricut device models identifiable via BLE advertisements."""

    EXPLORE_AIR_2 = "Explore Air 2"
    MAKER_V1 = "Maker"
    MAKER_V3 = "Maker 3"
    JOY = "Joy"
    VENTURE = "Venture"
    UNKNOWN = "Unknown Cricut Device"


# Known Cricut BLE identifiers gathered from interoperability research.
# These are observable from standard BLE scanning and are not proprietary secrets.

# Cricut devices advertise with a manufacturer-specific data field.
# The company ID for Cricut (Provo Craft) in the Bluetooth SIG registry.
CRICUT_COMPANY_ID = 0x03DA  # Placeholder — actual ID from BLE SIG database

# Partial local name prefixes observed in Cricut BLE advertisements.
CRICUT_NAME_PREFIXES = (
    "Cricut",
    "CRICUT",
    "CricutBLE",
    "Maker",
    "Explore",
    "Joy",
    "Venture",
)

# Known BLE service UUIDs associated with Cricut devices.
# These are discovered through standard GATT enumeration of devices
# the researcher owns.
KNOWN_SERVICE_UUIDS: dict[str, str] = {
    # Primary command/control service (observed on Maker V1)
    "00001800-0000-1000-8000-00805f9b34fb": "Generic Access",
    "00001801-0000-1000-8000-00805f9b34fb": "Generic Attribute",
    "0000180a-0000-1000-8000-00805f9b34fb": "Device Information",
    # Cricut-specific services — UUIDs to be populated through enumeration
    # of researcher-owned devices. The format below uses placeholder structure.
}

# Characteristic properties for documentation
CHARACTERISTIC_PROPERTIES = {
    "read": "Readable",
    "write": "Writable (with response)",
    "write-without-response": "Writable (without response)",
    "notify": "Supports notifications",
    "indicate": "Supports indications",
}


@dataclass
class CricutDevice:
    """A discovered Cricut BLE device with its advertisement data."""

    address: str
    name: str | None
    rssi: int
    model: CricutModel
    manufacturer_data: dict[int, bytes] = field(default_factory=dict)
    service_uuids: list[str] = field(default_factory=list)
    raw_advertisement: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> str:
        """Return a human-readable summary of this device."""
        name_str = self.name or "(no name)"
        return (
            f"{self.model.value} [{name_str}] "
            f"addr={self.address} rssi={self.rssi} dBm "
            f"services={len(self.service_uuids)}"
        )


@dataclass
class GattCharacteristicInfo:
    """Information about a single GATT characteristic."""

    uuid: str
    handle: int
    properties: list[str]
    descriptors: list[dict[str, Any]]
    description: str = ""


@dataclass
class GattServiceInfo:
    """Information about a single GATT service."""

    uuid: str
    handle: int
    description: str
    characteristics: list[GattCharacteristicInfo] = field(default_factory=list)


@dataclass
class DeviceEnumeration:
    """Complete GATT enumeration result for a device."""

    address: str
    name: str | None
    model: CricutModel
    services: list[GattServiceInfo] = field(default_factory=list)
    firmware_version: str | None = None
    hardware_revision: str | None = None
    serial_number: str | None = None


def _classify_device(
    device: BLEDevice, advertisement: AdvertisementData
) -> CricutModel | None:
    """
    Determine if a BLE device is a Cricut and identify its model.

    Uses advertisement data including local name, manufacturer data, and
    service UUIDs to classify the device.

    Returns None if the device is not identified as a Cricut.
    """
    name = advertisement.local_name or device.name or ""

    # Check name prefix
    is_cricut_by_name = any(name.startswith(prefix) for prefix in CRICUT_NAME_PREFIXES)

    # Check manufacturer data for Cricut company ID
    is_cricut_by_manufacturer = CRICUT_COMPANY_ID in advertisement.manufacturer_data

    if not (is_cricut_by_name or is_cricut_by_manufacturer):
        return None

    # Attempt model classification from name
    name_lower = name.lower()
    if "maker 3" in name_lower or "maker3" in name_lower:
        return CricutModel.MAKER_V3
    if "maker" in name_lower:
        return CricutModel.MAKER_V1
    if "explore" in name_lower:
        return CricutModel.EXPLORE_AIR_2
    if "joy" in name_lower:
        return CricutModel.JOY
    if "venture" in name_lower:
        return CricutModel.VENTURE

    return CricutModel.UNKNOWN


class CricutBleScanner:
    """
    Scanner for discovering Cricut BLE devices.

    Wraps bleak's BLE scanning with Cricut-specific device identification
    and classification logic.
    """

    def __init__(self, timeout: float = 10.0) -> None:
        """
        Initialize the scanner.

        Args:
            timeout: How long to scan for devices, in seconds.
        """
        self.timeout = timeout
        self._discovered: dict[str, CricutDevice] = {}

    def _detection_callback(
        self, device: BLEDevice, advertisement: AdvertisementData
    ) -> None:
        """Process each discovered BLE device."""
        model = _classify_device(device, advertisement)
        if model is None:
            return

        cricut_device = CricutDevice(
            address=device.address,
            name=advertisement.local_name or device.name,
            rssi=advertisement.rssi if advertisement.rssi is not None else -999,
            model=model,
            manufacturer_data=dict(advertisement.manufacturer_data),
            service_uuids=list(advertisement.service_uuids),
            raw_advertisement={
                "tx_power": advertisement.tx_power,
                "platform_data": str(advertisement.platform_data),
            },
        )

        existing = self._discovered.get(device.address)
        if existing is None or cricut_device.rssi > existing.rssi:
            self._discovered[device.address] = cricut_device
            logger.info("Discovered: %s", cricut_device.summary())

    async def scan(self) -> list[CricutDevice]:
        """
        Scan for Cricut BLE devices.

        Returns:
            List of discovered CricutDevice objects, sorted by RSSI
            (strongest signal first).
        """
        self._discovered.clear()
        logger.info("Starting BLE scan (timeout=%ss)...", self.timeout)

        scanner = BleakScanner(detection_callback=self._detection_callback)
        await scanner.start()
        await asyncio.sleep(self.timeout)
        await scanner.stop()

        devices = sorted(
            self._discovered.values(), key=lambda d: d.rssi, reverse=True
        )
        logger.info("Scan complete. Found %d Cricut device(s).", len(devices))
        return devices

    async def enumerate_device(self, address: str) -> DeviceEnumeration:
        """
        Connect to a Cricut device and enumerate all GATT services and
        characteristics.

        This performs a read-only enumeration. No data is written to the device.

        Args:
            address: BLE MAC address or UUID of the device to enumerate.

        Returns:
            DeviceEnumeration with complete GATT service/characteristic tree.

        Raises:
            bleak.exc.BleakError: If connection fails.
        """
        logger.info("Connecting to %s for GATT enumeration...", address)

        enumeration = DeviceEnumeration(
            address=address,
            name=None,
            model=CricutModel.UNKNOWN,
        )

        async with BleakClient(address) as client:
            logger.info("Connected to %s", address)

            # Update name if available
            if hasattr(client, "name") and client.name:
                enumeration.name = client.name

            for service in client.services:
                service_info = GattServiceInfo(
                    uuid=str(service.uuid),
                    handle=service.handle,
                    description=service.description or KNOWN_SERVICE_UUIDS.get(
                        str(service.uuid), "Unknown Service"
                    ),
                )

                for char in service.characteristics:
                    char_info = GattCharacteristicInfo(
                        uuid=str(char.uuid),
                        handle=char.handle,
                        properties=list(char.properties),
                        descriptors=[],
                    )

                    # Enumerate descriptors
                    for desc in char.descriptors:
                        char_info.descriptors.append(
                            {
                                "uuid": str(desc.uuid),
                                "handle": desc.handle,
                                "description": desc.description or "",
                            }
                        )

                    # Attempt to read Device Information characteristics
                    if str(service.uuid) == "0000180a-0000-1000-8000-00805f9b34fb":
                        if "read" in char.properties:
                            try:
                                value = await client.read_gatt_char(char)
                                decoded = value.decode("utf-8", errors="replace")
                                char_info.description = f"Value: {decoded}"

                                # Extract well-known Device Information fields
                                char_uuid_lower = str(char.uuid).lower()
                                if "2a26" in char_uuid_lower:
                                    enumeration.firmware_version = decoded
                                elif "2a27" in char_uuid_lower:
                                    enumeration.hardware_revision = decoded
                                elif "2a25" in char_uuid_lower:
                                    enumeration.serial_number = decoded
                            except Exception as e:
                                char_info.description = f"Read error: {e}"

                    service_info.characteristics.append(char_info)

                enumeration.services.append(service_info)
                logger.info(
                    "  Service %s (%s): %d characteristics",
                    service_info.uuid,
                    service_info.description,
                    len(service_info.characteristics),
                )

        logger.info(
            "Enumeration complete: %d services, firmware=%s",
            len(enumeration.services),
            enumeration.firmware_version,
        )
        return enumeration


def enumeration_to_dict(enum: DeviceEnumeration) -> dict[str, Any]:
    """Convert a DeviceEnumeration to a JSON-serializable dictionary."""
    return {
        "address": enum.address,
        "name": enum.name,
        "model": enum.model.value,
        "firmware_version": enum.firmware_version,
        "hardware_revision": enum.hardware_revision,
        "serial_number": enum.serial_number,
        "services": [
            {
                "uuid": svc.uuid,
                "handle": svc.handle,
                "description": svc.description,
                "characteristics": [
                    {
                        "uuid": char.uuid,
                        "handle": char.handle,
                        "properties": char.properties,
                        "description": char.description,
                        "descriptors": char.descriptors,
                    }
                    for char in svc.characteristics
                ],
            }
            for svc in enum.services
        ],
    }
