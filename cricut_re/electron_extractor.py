"""
Design Space Electron app analyzer.

Locates and extracts the Cricut Design Space Electron application's asar
archive, then searches the extracted JavaScript source for protocol-related
artifacts: BLE service UUIDs, GATT characteristic UUIDs, command definitions,
API endpoints, and communication patterns.

This module analyzes the freely distributed Design Space application for the
purpose of identifying protocol constants necessary for interoperability.
It does not modify, redistribute, or bypass any part of Design Space.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# --- Default installation paths ---

def _default_install_paths() -> list[Path]:
    """Return platform-specific default Design Space installation paths."""
    system = platform.system()
    paths: list[Path] = []

    if system == "Windows":
        # Design Space installs per-user on Windows
        localappdata = os.environ.get("LOCALAPPDATA", "")
        if localappdata:
            paths.append(Path(localappdata) / "Programs" / "Cricut Design Space")
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            paths.append(Path(appdata) / "Cricut Design Space")
        # Common Program Files location
        paths.append(Path("C:/Program Files/Cricut Design Space"))
        paths.append(Path("C:/Program Files (x86)/Cricut Design Space"))

    elif system == "Darwin":
        paths.append(Path("/Applications/Cricut Design Space.app"))
        home = Path.home()
        paths.append(home / "Applications" / "Cricut Design Space.app")

    return paths


def find_design_space(search_path: Path | None = None) -> Path | None:
    """
    Locate the Cricut Design Space installation.

    Args:
        search_path: Explicit path to search. If None, checks default
            platform-specific locations.

    Returns:
        Path to the installation directory, or None if not found.
    """
    if search_path and search_path.exists():
        return search_path

    for path in _default_install_paths():
        if path.exists():
            logger.info("Found Design Space at: %s", path)
            return path

    return None


def find_asar_archive(install_path: Path) -> Path | None:
    """
    Find the app.asar archive within a Design Space installation.

    Electron apps package their source in an asar archive, typically at
    resources/app.asar relative to the installation root.

    Args:
        install_path: Path to the Design Space installation directory.

    Returns:
        Path to app.asar, or None if not found.
    """
    candidates = [
        install_path / "resources" / "app.asar",
        install_path / "Contents" / "Resources" / "app.asar",  # macOS .app bundle
        install_path / "app.asar",
    ]

    # Also search recursively for app.asar (handles non-standard layouts)
    for root, _dirs, files in os.walk(install_path):
        if "app.asar" in files:
            candidates.append(Path(root) / "app.asar")

    for candidate in candidates:
        if candidate.exists():
            logger.info("Found asar archive: %s", candidate)
            return candidate

    return None


def extract_asar(asar_path: Path, output_dir: Path | None = None) -> Path:
    """
    Extract an asar archive using npx or a locally installed asar tool.

    Args:
        asar_path: Path to the .asar file.
        output_dir: Directory to extract into. If None, uses a temp directory.

    Returns:
        Path to the extraction directory.

    Raises:
        RuntimeError: If extraction fails (npx/asar not available).
    """
    if output_dir is None:
        output_dir = Path(tempfile.mkdtemp(prefix="cricut_asar_"))

    logger.info("Extracting %s to %s", asar_path, output_dir)

    # Try npx first (most common in dev environments)
    for cmd in [
        ["npx", "--yes", "asar", "extract", str(asar_path), str(output_dir)],
        ["asar", "extract", str(asar_path), str(output_dir)],
    ]:
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if result.returncode == 0:
                logger.info("Extraction successful using: %s", cmd[0])
                return output_dir
            logger.debug("Command failed: %s — %s", cmd, result.stderr)
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            logger.debug("Command not available: %s — %s", cmd[0], e)

    raise RuntimeError(
        "Could not extract asar archive. Install asar via: npm install -g asar "
        "or ensure npx is available."
    )


# --- Protocol artifact patterns ---

# Regular expressions for identifying protocol-related content in
# Design Space's JavaScript source code.

# BLE UUID pattern: standard 128-bit UUID format
UUID_PATTERN = re.compile(
    r'["\']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["\']',
    re.IGNORECASE,
)

# Short (16-bit) BLE UUID pattern
SHORT_UUID_PATTERN = re.compile(
    r'["\'](?:0x)?([0-9a-f]{4})["\']',
    re.IGNORECASE,
)

# Command byte/opcode definitions
COMMAND_PATTERN = re.compile(
    r'(?:command|cmd|opcode|op_code|message_type|msg_type)\s*[:=]\s*'
    r'(?:0x([0-9a-f]+)|(\d+))',
    re.IGNORECASE,
)

# BLE service/characteristic references
BLE_REF_PATTERN = re.compile(
    r'(?:service|characteristic|char)(?:acteristic)?(?:_?uuid|_?id)\s*[:=]\s*'
    r'["\']([^"\']+)["\']',
    re.IGNORECASE,
)

# WebSocket/API endpoint patterns
ENDPOINT_PATTERN = re.compile(
    r'["\'](?:wss?|https?)://[^"\']*cricut[^"\']*["\']',
    re.IGNORECASE,
)

# Protocol buffer / binary encoding patterns
PROTOBUF_PATTERN = re.compile(
    r'(?:proto(?:buf)?|protocol_buffer|\.proto\b|message\s+\w+\s*\{)',
    re.IGNORECASE,
)

# Known BLE library usage patterns (noble, web-bluetooth, etc.)
BLE_LIBRARY_PATTERN = re.compile(
    r'(?:require|import)\s*\(?["\'](?:noble|@noble|bleno|web-bluetooth|'
    r'bluetooth-serial-port|node-ble|@abandonware/noble)["\']',
    re.IGNORECASE,
)


@dataclass
class ProtocolArtifact:
    """A single protocol-related artifact found in source code."""

    artifact_type: str  # "uuid", "command", "endpoint", "ble_ref", "protobuf"
    value: str
    source_file: str
    line_number: int
    context: str  # Surrounding source code lines
    confidence: str = "medium"  # "high", "medium", "low"


@dataclass
class ExtractionReport:
    """Complete extraction and analysis report."""

    install_path: str
    asar_path: str | None
    extraction_path: str | None
    file_count: int = 0
    js_file_count: int = 0
    artifacts: list[ProtocolArtifact] = field(default_factory=list)
    uuids_found: list[str] = field(default_factory=list)
    commands_found: list[dict[str, Any]] = field(default_factory=list)
    endpoints_found: list[str] = field(default_factory=list)
    ble_references: list[dict[str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        return {
            "install_path": self.install_path,
            "asar_path": self.asar_path,
            "extraction_path": self.extraction_path,
            "file_count": self.file_count,
            "js_file_count": self.js_file_count,
            "artifacts": [
                {
                    "type": a.artifact_type,
                    "value": a.value,
                    "source_file": a.source_file,
                    "line_number": a.line_number,
                    "context": a.context,
                    "confidence": a.confidence,
                }
                for a in self.artifacts
            ],
            "summary": {
                "unique_uuids": sorted(set(self.uuids_found)),
                "unique_commands": self.commands_found,
                "unique_endpoints": sorted(set(self.endpoints_found)),
                "ble_references": self.ble_references,
            },
            "errors": self.errors,
        }


class DesignSpaceAnalyzer:
    """
    Analyzer for the Cricut Design Space Electron application.

    Extracts the asar archive and searches JavaScript source for
    protocol-related artifacts needed for interoperability.
    """

    def __init__(self, install_path: Path | None = None) -> None:
        """
        Initialize the analyzer.

        Args:
            install_path: Path to Design Space installation. If None,
                searches default locations.
        """
        self.install_path = install_path
        self._extraction_dir: Path | None = None

    def analyze(self, output_path: Path | None = None) -> ExtractionReport:
        """
        Perform complete analysis of Design Space.

        Args:
            output_path: Optional path to save the JSON report.

        Returns:
            ExtractionReport with all discovered artifacts.
        """
        report = ExtractionReport(
            install_path=str(self.install_path or "(auto-detect)"),
            asar_path=None,
            extraction_path=None,
        )

        # Step 1: Find installation
        resolved_path = find_design_space(self.install_path)
        if resolved_path is None:
            report.errors.append(
                "Design Space installation not found. "
                "Provide the path explicitly with --path."
            )
            return report
        report.install_path = str(resolved_path)

        # Step 2: Find asar archive
        asar_path = find_asar_archive(resolved_path)
        if asar_path is None:
            report.errors.append(
                f"No app.asar found in {resolved_path}. "
                "The installation may use a non-standard layout."
            )
            # Still try to analyze any JS files directly in the install dir
            self._scan_directory(resolved_path, report)
            return report
        report.asar_path = str(asar_path)

        # Step 3: Extract asar
        try:
            self._extraction_dir = extract_asar(asar_path)
            report.extraction_path = str(self._extraction_dir)
        except RuntimeError as e:
            report.errors.append(str(e))
            return report

        # Step 4: Scan extracted files
        self._scan_directory(self._extraction_dir, report)

        # Step 5: Save report
        if output_path:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report.to_dict(), f, indent=2)
            logger.info("Report saved to %s", output_path)

        return report

    def _scan_directory(self, directory: Path, report: ExtractionReport) -> None:
        """Scan a directory tree for protocol artifacts in JavaScript files."""
        js_extensions = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".json"}
        files_scanned = 0
        js_files = 0

        for root, _dirs, files in os.walk(directory):
            for filename in files:
                filepath = Path(root) / filename
                files_scanned += 1

                if filepath.suffix.lower() not in js_extensions:
                    continue

                js_files += 1
                try:
                    self._scan_file(filepath, directory, report)
                except Exception as e:
                    logger.debug("Error scanning %s: %s", filepath, e)

        report.file_count = files_scanned
        report.js_file_count = js_files
        logger.info(
            "Scanned %d files (%d JS) — found %d artifacts",
            files_scanned,
            js_files,
            len(report.artifacts),
        )

    def _scan_file(
        self,
        filepath: Path,
        base_dir: Path,
        report: ExtractionReport,
    ) -> None:
        """Scan a single file for protocol artifacts."""
        try:
            content = filepath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return

        relative_path = str(filepath.relative_to(base_dir))
        lines = content.split("\n")

        for line_num, line in enumerate(lines, 1):
            # Search for 128-bit UUIDs
            for match in UUID_PATTERN.finditer(line):
                uuid_val = match.group(1).lower()
                # Filter out common non-BLE UUIDs (like npm package IDs)
                if not _is_likely_noise_uuid(uuid_val):
                    context = _get_context(lines, line_num - 1, radius=2)
                    confidence = _uuid_confidence(uuid_val, context)
                    artifact = ProtocolArtifact(
                        artifact_type="uuid",
                        value=uuid_val,
                        source_file=relative_path,
                        line_number=line_num,
                        context=context,
                        confidence=confidence,
                    )
                    report.artifacts.append(artifact)
                    report.uuids_found.append(uuid_val)

            # Search for command/opcode definitions
            for match in COMMAND_PATTERN.finditer(line):
                hex_val = match.group(1)
                dec_val = match.group(2)
                value = f"0x{hex_val}" if hex_val else str(dec_val)
                context = _get_context(lines, line_num - 1, radius=2)
                report.artifacts.append(
                    ProtocolArtifact(
                        artifact_type="command",
                        value=value,
                        source_file=relative_path,
                        line_number=line_num,
                        context=context,
                        confidence="medium",
                    )
                )
                report.commands_found.append(
                    {"value": value, "file": relative_path, "line": line_num}
                )

            # Search for BLE service/characteristic references
            for match in BLE_REF_PATTERN.finditer(line):
                ref_val = match.group(1)
                context = _get_context(lines, line_num - 1, radius=2)
                report.artifacts.append(
                    ProtocolArtifact(
                        artifact_type="ble_ref",
                        value=ref_val,
                        source_file=relative_path,
                        line_number=line_num,
                        context=context,
                        confidence="high",
                    )
                )
                report.ble_references.append(
                    {"value": ref_val, "file": relative_path, "line": str(line_num)}
                )

            # Search for API endpoints
            for match in ENDPOINT_PATTERN.finditer(line):
                endpoint = match.group(0).strip("\"'")
                report.artifacts.append(
                    ProtocolArtifact(
                        artifact_type="endpoint",
                        value=endpoint,
                        source_file=relative_path,
                        line_number=line_num,
                        context=_get_context(lines, line_num - 1, radius=1),
                        confidence="high",
                    )
                )
                report.endpoints_found.append(endpoint)

    def cleanup(self) -> None:
        """Remove temporary extraction directory."""
        if self._extraction_dir and self._extraction_dir.exists():
            try:
                shutil.rmtree(self._extraction_dir)
                logger.info("Cleaned up extraction directory: %s", self._extraction_dir)
            except OSError as e:
                logger.warning("Could not clean up %s: %s", self._extraction_dir, e)


def _get_context(lines: list[str], index: int, radius: int = 2) -> str:
    """Get surrounding lines for context."""
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)
    context_lines = []
    for i in range(start, end):
        marker = ">>>" if i == index else "   "
        context_lines.append(f"{marker} {i + 1:5d} | {lines[i]}")
    return "\n".join(context_lines)


def _is_likely_noise_uuid(uuid: str) -> bool:
    """Filter out UUIDs that are probably not BLE-related."""
    # All-zeros or all-Fs
    stripped = uuid.replace("-", "")
    if stripped == "0" * 32 or stripped == "f" * 32:
        return True
    # Version 4 random UUIDs with no BLE significance (heuristic)
    # BLE standard UUIDs have the pattern 0000xxxx-0000-1000-8000-00805f9b34fb
    # Cricut custom UUIDs likely follow a consistent prefix pattern
    return False


def _uuid_confidence(uuid: str, context: str) -> str:
    """Estimate confidence that a UUID is BLE-protocol-related."""
    context_lower = context.lower()

    # High confidence: BLE-related context keywords
    high_keywords = [
        "service", "characteristic", "gatt", "ble", "bluetooth",
        "notify", "write", "read", "subscribe",
    ]
    if any(kw in context_lower for kw in high_keywords):
        return "high"

    # Standard Bluetooth SIG base UUID
    if uuid.endswith("-0000-1000-8000-00805f9b34fb"):
        return "high"

    # Medium confidence: hardware/device context
    medium_keywords = [
        "device", "connect", "cricut", "maker", "explore",
        "firmware", "hardware",
    ]
    if any(kw in context_lower for kw in medium_keywords):
        return "medium"

    return "low"
