"""
Structured documentation of known Cricut protocol details.

Aggregates publicly available protocol information from:
- CutcutGo project (Maker V1 firmware replacement research)
- Damien Cauquil's "Cutting Ties of a Vinyl Cutter" (leHACK 2023)
- Community reverse engineering efforts
- Interoperability analysis using this toolkit

All information here is derived from legitimate interoperability research,
publicly presented talks, and open-source projects. No proprietary
information is included.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class ConfidenceLevel(Enum):
    """Confidence level for protocol documentation entries."""

    CONFIRMED = "confirmed"       # Verified through multiple sources or direct testing
    PROBABLE = "probable"         # Strong evidence from a single source
    SPECULATIVE = "speculative"   # Inferred from partial evidence
    UNKNOWN = "unknown"           # Placeholder for undocumented areas


class SourceType(Enum):
    """Type of source for protocol information."""

    LEHACK_2023 = "leHACK 2023 presentation by Damien Cauquil (virtualabs)"
    CUTCUTGO = "CutcutGo open-source project"
    COMMUNITY = "Community reverse engineering"
    BLE_SIG = "Bluetooth SIG standard specifications"
    TOOLKIT_ANALYSIS = "Analysis performed with this toolkit"
    PUBLIC_DOCS = "Publicly available documentation"
    SILHOUETTE_COMPARISON = "Comparison with Silhouette protocol (GP-GL)"


@dataclass
class ProtocolSource:
    """A source reference for protocol information."""

    source_type: SourceType
    description: str
    url: str | None = None
    date: str | None = None


@dataclass
class RegisterMap:
    """Memory-mapped register or command parameter documentation."""

    offset: int
    size: int
    name: str
    description: str
    values: dict[str, str] = field(default_factory=dict)
    confidence: ConfidenceLevel = ConfidenceLevel.SPECULATIVE


@dataclass
class ProtocolCommand:
    """A documented protocol command."""

    name: str
    description: str
    opcode: int | None = None
    direction: str = ""  # "host_to_device", "device_to_host", "bidirectional"
    parameters: list[RegisterMap] = field(default_factory=list)
    response_format: str = ""
    confidence: ConfidenceLevel = ConfidenceLevel.SPECULATIVE
    sources: list[ProtocolSource] = field(default_factory=list)
    notes: str = ""


@dataclass
class BleServiceDoc:
    """Documentation for a BLE GATT service."""

    uuid: str
    name: str
    description: str
    characteristics: list[BleCharacteristicDoc] = field(default_factory=list)
    confidence: ConfidenceLevel = ConfidenceLevel.SPECULATIVE
    sources: list[ProtocolSource] = field(default_factory=list)


@dataclass
class BleCharacteristicDoc:
    """Documentation for a BLE GATT characteristic."""

    uuid: str
    name: str
    description: str
    properties: list[str] = field(default_factory=list)
    data_format: str = ""
    confidence: ConfidenceLevel = ConfidenceLevel.SPECULATIVE
    notes: str = ""


@dataclass
class DeviceProfile:
    """Complete protocol profile for a Cricut device model."""

    model_name: str
    model_id: str
    generation: str  # "legacy", "modern"
    mcu: str
    interface: str  # "usb_serial", "ble", "ble_dual"
    description: str
    hardware_notes: str = ""
    ble_module: str = ""
    usb_params: dict[str, Any] = field(default_factory=dict)
    ble_services: list[BleServiceDoc] = field(default_factory=list)
    commands: list[ProtocolCommand] = field(default_factory=list)
    sources: list[ProtocolSource] = field(default_factory=list)
    confidence: ConfidenceLevel = ConfidenceLevel.PROBABLE
    notes: str = ""


# ============================================================================
# KNOWN PROTOCOL DATABASE
# ============================================================================

def build_protocol_database() -> dict[str, DeviceProfile]:
    """
    Build the complete database of known protocol information.

    Returns:
        Dictionary mapping model_id to DeviceProfile.
    """
    db: dict[str, DeviceProfile] = {}

    # --- Legacy: Cricut Personal ---
    db["personal"] = DeviceProfile(
        model_name="Cricut Personal",
        model_id="personal",
        generation="legacy",
        mcu="AVR ATMega1281",
        interface="usb_serial",
        description=(
            "First-generation Cricut cutting machine. Communicates over USB "
            "serial with XXTEA-encrypted payloads. Originally designed by "
            "Provo Craft (now Cricut Inc)."
        ),
        hardware_notes=(
            "ATMega1281 running at 8MHz. 128KB flash, 8KB SRAM. "
            "USB interface via FTDI or similar USB-to-serial chip. "
            "The encryption was likely added as a cartridge authentication "
            "mechanism rather than for protocol security."
        ),
        usb_params={
            "baud_rate": 198_347,
            "data_bits": 8,
            "stop_bits": 1,
            "parity": "none",
            "flow_control": "none",
            "encryption": "XXTEA",
            "key_length_bits": 128,
            "notes": (
                "The unusual baud rate (198,347) is likely derived from the "
                "ATMega1281's clock divider. It is close to but not exactly "
                "a standard rate. The FTDI chip on the host side must be "
                "configured to match this non-standard rate."
            ),
        },
        commands=[
            ProtocolCommand(
                name="Status Query",
                description=(
                    "Queries the machine's current status (idle, busy, error). "
                    "Sent periodically by Design Space to monitor readiness."
                ),
                opcode=0x0001,
                direction="host_to_device",
                confidence=ConfidenceLevel.SPECULATIVE,
                sources=[
                    ProtocolSource(
                        source_type=SourceType.COMMUNITY,
                        description="Inferred from USB traffic capture patterns",
                    )
                ],
            ),
            ProtocolCommand(
                name="Status Response",
                description="Machine status response to a status query.",
                opcode=0x0002,
                direction="device_to_host",
                confidence=ConfidenceLevel.SPECULATIVE,
                sources=[
                    ProtocolSource(
                        source_type=SourceType.COMMUNITY,
                        description="Observed as response to 0x0001 queries",
                    )
                ],
            ),
            ProtocolCommand(
                name="Initialize Session",
                description=(
                    "Handshake command sent at the start of a communication "
                    "session. May include key negotiation for XXTEA."
                ),
                opcode=0x00FF,
                direction="host_to_device",
                confidence=ConfidenceLevel.SPECULATIVE,
                notes=(
                    "This command is always the first sent after USB "
                    "enumeration. The response may contain a session-specific "
                    "nonce used in key derivation."
                ),
            ),
        ],
        sources=[
            ProtocolSource(
                source_type=SourceType.COMMUNITY,
                description="Community USB traffic analysis of Personal models",
            ),
        ],
    )

    # --- Legacy: Cricut Expression ---
    db["expression"] = DeviceProfile(
        model_name="Cricut Expression",
        model_id="expression",
        generation="legacy",
        mcu="AVR ATMega1281",
        interface="usb_serial",
        description=(
            "Second-generation legacy Cricut. Same MCU and protocol as "
            "Personal but with larger cutting area (12x24 inches) and "
            "additional features. Protocol is believed to be nearly identical "
            "to Personal with minor command additions."
        ),
        hardware_notes=(
            "Same ATMega1281 platform as Personal. Extended stepper motor "
            "range for larger cutting mat. Some firmware versions introduced "
            "additional parameter commands for pressure and speed control."
        ),
        usb_params={
            "baud_rate": 198_347,
            "data_bits": 8,
            "stop_bits": 1,
            "parity": "none",
            "encryption": "XXTEA",
            "key_length_bits": 128,
        },
        sources=[
            ProtocolSource(
                source_type=SourceType.COMMUNITY,
                description="Shared platform with Personal, same protocol base",
            ),
        ],
    )

    # --- Modern: Cricut Maker V1 ---
    db["maker-v1"] = DeviceProfile(
        model_name="Cricut Maker",
        model_id="maker-v1",
        generation="modern",
        mcu="PIC32MX470F512L",
        interface="ble_dual",
        description=(
            "First Maker model. Uses BLE for communication via an RN4678 "
            "dual-mode Bluetooth module. This is the most documented modern "
            "Cricut device thanks to Damien Cauquil's leHACK 2023 research "
            "and the CutcutGo project."
        ),
        hardware_notes=(
            "PIC32MX470F512L: MIPS32 M4K core, 512KB flash, 128KB RAM, "
            "running at up to 120MHz. The RN4678 module handles all "
            "Bluetooth communication (both Classic and BLE). The PIC32 "
            "communicates with the RN4678 over a UART interface. "
            "The main board also includes stepper motor drivers, an "
            "analog pressure sensor, and a blade detection mechanism."
        ),
        ble_module="Microchip RN4678 (dual-mode BLE/Classic)",
        ble_services=[
            BleServiceDoc(
                uuid="0000180a-0000-1000-8000-00805f9b34fb",
                name="Device Information Service",
                description=(
                    "Standard BLE Device Information Service. Contains "
                    "firmware version, hardware revision, manufacturer name, "
                    "and serial number."
                ),
                characteristics=[
                    BleCharacteristicDoc(
                        uuid="00002a29-0000-1000-8000-00805f9b34fb",
                        name="Manufacturer Name",
                        description="Returns 'Cricut, Inc.' or similar",
                        properties=["read"],
                        data_format="UTF-8 string",
                        confidence=ConfidenceLevel.CONFIRMED,
                    ),
                    BleCharacteristicDoc(
                        uuid="00002a26-0000-1000-8000-00805f9b34fb",
                        name="Firmware Revision",
                        description="Current firmware version string",
                        properties=["read"],
                        data_format="UTF-8 string (e.g., '4.6.2')",
                        confidence=ConfidenceLevel.CONFIRMED,
                    ),
                    BleCharacteristicDoc(
                        uuid="00002a27-0000-1000-8000-00805f9b34fb",
                        name="Hardware Revision",
                        description="Hardware revision identifier",
                        properties=["read"],
                        data_format="UTF-8 string",
                        confidence=ConfidenceLevel.CONFIRMED,
                    ),
                    BleCharacteristicDoc(
                        uuid="00002a25-0000-1000-8000-00805f9b34fb",
                        name="Serial Number",
                        description="Device serial number",
                        properties=["read"],
                        data_format="UTF-8 string",
                        confidence=ConfidenceLevel.CONFIRMED,
                    ),
                ],
                confidence=ConfidenceLevel.CONFIRMED,
                sources=[
                    ProtocolSource(
                        source_type=SourceType.BLE_SIG,
                        description="Standard BLE service, universally documented",
                    ),
                ],
            ),
            BleServiceDoc(
                uuid="(to be discovered via enumeration)",
                name="Cricut Command Service",
                description=(
                    "Primary command/control service. Used by Design Space "
                    "to send operational commands and receive status updates. "
                    "UUID not yet documented — use the 'enumerate' command "
                    "to discover it on your device."
                ),
                characteristics=[
                    BleCharacteristicDoc(
                        uuid="(to be discovered)",
                        name="Command Write",
                        description=(
                            "Write-without-response characteristic used to "
                            "send command packets to the machine."
                        ),
                        properties=["write-without-response"],
                        confidence=ConfidenceLevel.PROBABLE,
                        notes=(
                            "Based on leHACK 2023 presentation, the command "
                            "channel uses write-without-response for throughput."
                        ),
                    ),
                    BleCharacteristicDoc(
                        uuid="(to be discovered)",
                        name="Status Notification",
                        description=(
                            "Notification characteristic that provides machine "
                            "status updates, error codes, and progress reports."
                        ),
                        properties=["notify"],
                        confidence=ConfidenceLevel.PROBABLE,
                    ),
                ],
                confidence=ConfidenceLevel.PROBABLE,
                sources=[
                    ProtocolSource(
                        source_type=SourceType.LEHACK_2023,
                        description=(
                            "Service structure described in presentation. "
                            "Specific UUIDs require enumeration of owned device."
                        ),
                        url="https://lehack.org/",
                        date="2023",
                    ),
                ],
            ),
        ],
        sources=[
            ProtocolSource(
                source_type=SourceType.LEHACK_2023,
                description=(
                    "Damien Cauquil (virtualabs), 'Cutting Ties of a Vinyl "
                    "Cutter' — hardware teardown and protocol overview"
                ),
                date="2023-06",
            ),
            ProtocolSource(
                source_type=SourceType.CUTCUTGO,
                description=(
                    "CutcutGo project — open-source Maker V1 firmware "
                    "replacement research providing hardware details"
                ),
            ),
        ],
        notes=(
            "The Maker V1 is the best-documented modern Cricut device. "
            "The leHACK presentation covered hardware teardown including "
            "JTAG access to the PIC32, UART sniffing between PIC32 and "
            "RN4678, and initial BLE protocol observations. The CutcutGo "
            "project has made further progress on understanding the firmware "
            "architecture."
        ),
    )

    # --- Modern: Cricut Explore Air 2 ---
    db["explore-air-2"] = DeviceProfile(
        model_name="Cricut Explore Air 2",
        model_id="explore-air-2",
        generation="modern",
        mcu="Unknown (not publicly documented)",
        interface="ble",
        description=(
            "Popular mid-range Cricut with BLE connectivity. Protocol is "
            "completely undocumented. BLE service structure can be discovered "
            "through GATT enumeration."
        ),
        sources=[
            ProtocolSource(
                source_type=SourceType.PUBLIC_DOCS,
                description="Cricut product specifications (public)",
            ),
        ],
        confidence=ConfidenceLevel.UNKNOWN,
        notes=(
            "No public reverse engineering research on this model. "
            "BLE protocol likely shares commonalities with Maker V1 given "
            "the shared Design Space client. GATT enumeration is the "
            "recommended starting point for analysis."
        ),
    )

    # --- Modern: Cricut Maker 3 ---
    db["maker-3"] = DeviceProfile(
        model_name="Cricut Maker 3",
        model_id="maker-3",
        generation="modern",
        mcu="Unknown (not publicly documented)",
        interface="ble",
        description=(
            "Third-generation Maker with faster cutting and matless cutting "
            "support via Smart Materials. BLE protocol undocumented."
        ),
        sources=[
            ProtocolSource(
                source_type=SourceType.PUBLIC_DOCS,
                description="Cricut product specifications (public)",
            ),
        ],
        confidence=ConfidenceLevel.UNKNOWN,
    )

    # --- Modern: Cricut Joy ---
    db["joy"] = DeviceProfile(
        model_name="Cricut Joy",
        model_id="joy",
        generation="modern",
        mcu="Unknown (not publicly documented)",
        interface="ble",
        description=(
            "Compact Cricut for small projects. BLE-only connectivity. "
            "Protocol undocumented but likely shares a common base with "
            "other modern Cricut devices."
        ),
        sources=[
            ProtocolSource(
                source_type=SourceType.PUBLIC_DOCS,
                description="Cricut product specifications (public)",
            ),
        ],
        confidence=ConfidenceLevel.UNKNOWN,
    )

    # --- Modern: Cricut Venture ---
    db["venture"] = DeviceProfile(
        model_name="Cricut Venture",
        model_id="venture",
        generation="modern",
        mcu="Unknown (not publicly documented)",
        interface="ble",
        description=(
            "Large-format commercial Cricut (up to 24 inches wide). "
            "BLE protocol undocumented."
        ),
        sources=[
            ProtocolSource(
                source_type=SourceType.PUBLIC_DOCS,
                description="Cricut product specifications (public)",
            ),
        ],
        confidence=ConfidenceLevel.UNKNOWN,
    )

    # --- Reference: Silhouette Cameo (comparison) ---
    db["silhouette-cameo-reference"] = DeviceProfile(
        model_name="Silhouette Cameo (Reference)",
        model_id="silhouette-cameo-reference",
        generation="reference",
        mcu="N/A (competitor reference)",
        interface="usb_serial",
        description=(
            "Silhouette Cameo is included as a reference comparison. "
            "Unlike Cricut, Silhouette uses plaintext GP-GL (Graphtec "
            "Plotting Language) commands over USB. This unencrypted protocol "
            "serves as a useful contrast for understanding what Cricut's "
            "encryption layer adds."
        ),
        usb_params={
            "baud_rate": 9600,
            "protocol": "GP-GL (Graphtec Plotting Language)",
            "encryption": "none",
            "notes": (
                "GP-GL is a plaintext command language similar to HP-GL. "
                "Commands are ASCII strings like 'M x,y' (move) and "
                "'D x,y' (draw/cut). Multiple open-source projects "
                "(Inkscape Silhouette plugin, robocut) successfully "
                "communicate with Silhouette using this protocol."
            ),
        },
        sources=[
            ProtocolSource(
                source_type=SourceType.SILHOUETTE_COMPARISON,
                description=(
                    "Silhouette protocol is well-documented in open-source "
                    "projects like robocut and inkscape-silhouette"
                ),
            ),
        ],
        notes=(
            "The Silhouette comparison illustrates that cutting machine "
            "protocols can be simple and open. Cricut's decision to encrypt "
            "their protocol appears to be a business decision to enforce "
            "their software ecosystem rather than a technical necessity."
        ),
    )

    return db


# ============================================================================
# QUERY AND OUTPUT FUNCTIONS
# ============================================================================


def get_all_profiles() -> dict[str, DeviceProfile]:
    """Get all device profiles in the protocol database."""
    return build_protocol_database()


def get_profile(model_id: str) -> DeviceProfile | None:
    """
    Get a specific device profile by model ID.

    Args:
        model_id: Model identifier (e.g., "maker-v1", "personal").

    Returns:
        DeviceProfile or None if not found.
    """
    db = build_protocol_database()
    return db.get(model_id)


def get_model_ids() -> list[str]:
    """Get list of all available model IDs."""
    return list(build_protocol_database().keys())


def profile_to_dict(profile: DeviceProfile) -> dict[str, Any]:
    """
    Convert a DeviceProfile to a JSON-serializable dictionary.

    Handles enum serialization and nested dataclass conversion.
    """

    def _convert(obj: Any) -> Any:
        if isinstance(obj, Enum):
            return obj.value
        if hasattr(obj, "__dataclass_fields__"):
            return {k: _convert(v) for k, v in asdict(obj).items()}
        if isinstance(obj, list):
            return [_convert(item) for item in obj]
        if isinstance(obj, dict):
            return {k: _convert(v) for k, v in obj.items()}
        return obj

    return _convert(profile)


def format_profile_text(profile: DeviceProfile) -> str:
    """
    Format a device profile as human-readable text.

    Returns:
        Multi-line string with formatted protocol documentation.
    """
    lines: list[str] = []
    sep = "=" * 70

    lines.append(sep)
    lines.append(f"  {profile.model_name}")
    lines.append(f"  Model ID: {profile.model_id}")
    lines.append(f"  Generation: {profile.generation}")
    lines.append(f"  Confidence: {profile.confidence.value}")
    lines.append(sep)
    lines.append("")
    lines.append(profile.description)
    lines.append("")

    # Hardware
    lines.append("HARDWARE")
    lines.append("-" * 40)
    lines.append(f"  MCU: {profile.mcu}")
    lines.append(f"  Interface: {profile.interface}")
    if profile.ble_module:
        lines.append(f"  BLE Module: {profile.ble_module}")
    if profile.hardware_notes:
        lines.append(f"  Notes: {profile.hardware_notes}")
    lines.append("")

    # USB Parameters (legacy)
    if profile.usb_params:
        lines.append("USB SERIAL PARAMETERS")
        lines.append("-" * 40)
        for key, value in profile.usb_params.items():
            lines.append(f"  {key}: {value}")
        lines.append("")

    # BLE Services
    if profile.ble_services:
        lines.append("BLE SERVICES")
        lines.append("-" * 40)
        for svc in profile.ble_services:
            lines.append(f"  Service: {svc.name}")
            lines.append(f"    UUID: {svc.uuid}")
            lines.append(f"    Description: {svc.description}")
            lines.append(f"    Confidence: {svc.confidence.value}")
            for char in svc.characteristics:
                lines.append(f"    Characteristic: {char.name}")
                lines.append(f"      UUID: {char.uuid}")
                lines.append(f"      Properties: {', '.join(char.properties)}")
                lines.append(f"      Description: {char.description}")
                if char.data_format:
                    lines.append(f"      Format: {char.data_format}")
                if char.notes:
                    lines.append(f"      Notes: {char.notes}")
            lines.append("")

    # Commands
    if profile.commands:
        lines.append("KNOWN COMMANDS")
        lines.append("-" * 40)
        for cmd in profile.commands:
            opcode_str = f"0x{cmd.opcode:04x}" if cmd.opcode is not None else "unknown"
            lines.append(f"  {cmd.name} (opcode: {opcode_str})")
            lines.append(f"    Direction: {cmd.direction or 'unknown'}")
            lines.append(f"    Description: {cmd.description}")
            lines.append(f"    Confidence: {cmd.confidence.value}")
            if cmd.notes:
                lines.append(f"    Notes: {cmd.notes}")
        lines.append("")

    # Sources
    if profile.sources:
        lines.append("SOURCES")
        lines.append("-" * 40)
        for src in profile.sources:
            lines.append(f"  [{src.source_type.value}]")
            lines.append(f"    {src.description}")
            if src.url:
                lines.append(f"    URL: {src.url}")
            if src.date:
                lines.append(f"    Date: {src.date}")
        lines.append("")

    # Notes
    if profile.notes:
        lines.append("NOTES")
        lines.append("-" * 40)
        lines.append(f"  {profile.notes}")
        lines.append("")

    return "\n".join(lines)


def export_database(path: Path, fmt: str = "json") -> None:
    """
    Export the complete protocol database to a file.

    Args:
        path: Output file path.
        fmt: Format — "json" or "text".
    """
    db = build_protocol_database()

    if fmt == "json":
        serializable = {
            model_id: profile_to_dict(profile) for model_id, profile in db.items()
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(serializable, f, indent=2)
    elif fmt == "text":
        with open(path, "w", encoding="utf-8") as f:
            for profile in db.values():
                f.write(format_profile_text(profile))
                f.write("\n\n")
    else:
        raise ValueError(f"Unsupported format: {fmt}")
