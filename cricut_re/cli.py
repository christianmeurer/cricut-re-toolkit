"""
Command-line interface for the Cricut Protocol Analysis Toolkit.

Provides subcommands for BLE scanning, GATT enumeration, traffic logging,
Design Space analysis, USB traffic analysis, and protocol documentation.

Usage:
    cricut-re scan
    cricut-re enumerate <address>
    cricut-re log <address>
    cricut-re analyze-electron <path>
    cricut-re analyze-usb <pcap>
    cricut-re known-protocols
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table
from rich.tree import Tree

from cricut_re import LEGAL_NOTICE, __version__

console = Console()


def _setup_logging(verbose: bool) -> None:
    """Configure logging with rich handler."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, rich_tracebacks=True)],
    )


def _run_async(coro):  # type: ignore[no-untyped-def]
    """Run an async coroutine, handling event loop creation across platforms."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        # If we're already in an async context, create a new loop in a thread
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor() as pool:
            return pool.submit(asyncio.run, coro).result()
    else:
        return asyncio.run(coro)


@click.group()
@click.version_option(version=__version__, prog_name="cricut-re")
@click.option("-v", "--verbose", is_flag=True, help="Enable verbose/debug output.")
@click.pass_context
def main(ctx: click.Context, verbose: bool) -> None:
    """
    Cricut Protocol Analysis Toolkit.

    Interoperability research tool for analyzing Cricut cutting machine
    communication protocols. Developed under DMCA Section 1201(f).

    This tool is for protocol analysis only. It does not drive any hardware.
    """
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose
    _setup_logging(verbose)


@main.command()
@click.option(
    "--timeout",
    "-t",
    default=10.0,
    type=float,
    help="Scan duration in seconds.",
    show_default=True,
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Save results to JSON file.",
)
@click.pass_context
def scan(ctx: click.Context, timeout: float, output: str | None) -> None:
    """Scan for Cricut BLE devices in range."""
    from cricut_re.ble_scanner import CricutBleScanner

    console.print(f"[dim]{LEGAL_NOTICE}[/dim]\n")
    console.print(f"Scanning for Cricut BLE devices ({timeout}s timeout)...\n")

    scanner = CricutBleScanner(timeout=timeout)
    devices = _run_async(scanner.scan())

    if not devices:
        console.print("[yellow]No Cricut devices found.[/yellow]")
        console.print(
            "Ensure your Cricut is powered on and Bluetooth is enabled on this machine."
        )
        return

    table = Table(title=f"Cricut Devices Found ({len(devices)})")
    table.add_column("Address", style="cyan")
    table.add_column("Name", style="green")
    table.add_column("Model", style="magenta")
    table.add_column("RSSI", justify="right")
    table.add_column("Services", justify="right")

    for device in devices:
        table.add_row(
            device.address,
            device.name or "(unknown)",
            device.model.value,
            f"{device.rssi} dBm",
            str(len(device.service_uuids)),
        )

    console.print(table)

    if output:
        data = [
            {
                "address": d.address,
                "name": d.name,
                "model": d.model.value,
                "rssi": d.rssi,
                "service_uuids": d.service_uuids,
                "manufacturer_data": {
                    str(k): v.hex() for k, v in d.manufacturer_data.items()
                },
            }
            for d in devices
        ]
        Path(output).write_text(json.dumps(data, indent=2), encoding="utf-8")
        console.print(f"\nResults saved to {output}")


@main.command()
@click.argument("address")
@click.option(
    "--output",
    "-o",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format.",
    show_default=True,
)
@click.option(
    "--save",
    "-s",
    type=click.Path(),
    help="Save enumeration to file.",
)
@click.pass_context
def enumerate(ctx: click.Context, address: str, output: str, save: str | None) -> None:
    """Enumerate GATT services and characteristics of a Cricut device.

    ADDRESS is the BLE MAC address (e.g., AA:BB:CC:DD:EE:FF) or platform-
    specific identifier of the target device.
    """
    from cricut_re.ble_scanner import CricutBleScanner, enumeration_to_dict

    console.print(f"[dim]{LEGAL_NOTICE}[/dim]\n")
    console.print(f"Enumerating GATT services on {address}...\n")

    scanner = CricutBleScanner()
    enumeration = _run_async(scanner.enumerate_device(address))

    if output == "json":
        data = enumeration_to_dict(enumeration)
        formatted = json.dumps(data, indent=2)
        console.print_json(formatted)
        if save:
            Path(save).write_text(formatted, encoding="utf-8")
    else:
        # Rich tree output
        tree = Tree(
            f"[bold]{enumeration.name or address}[/bold] "
            f"({enumeration.model.value})"
        )

        if enumeration.firmware_version:
            tree.add(f"Firmware: {enumeration.firmware_version}")
        if enumeration.hardware_revision:
            tree.add(f"Hardware: {enumeration.hardware_revision}")
        if enumeration.serial_number:
            tree.add(f"Serial: {enumeration.serial_number}")

        for svc in enumeration.services:
            svc_node = tree.add(
                f"[cyan]Service:[/cyan] {svc.uuid}\n"
                f"  [dim]{svc.description}[/dim]"
            )
            for char in svc.characteristics:
                props = ", ".join(char.properties)
                char_node = svc_node.add(
                    f"[green]Char:[/green] {char.uuid}\n"
                    f"  Properties: {props}"
                )
                if char.description:
                    char_node.add(f"[dim]{char.description}[/dim]")
                for desc in char.descriptors:
                    char_node.add(
                        f"[yellow]Desc:[/yellow] {desc['uuid']}"
                    )

        console.print(tree)

        if save:
            data = enumeration_to_dict(enumeration)
            Path(save).write_text(
                json.dumps(data, indent=2), encoding="utf-8"
            )

    if save:
        console.print(f"\nEnumeration saved to {save}")


@main.command()
@click.argument("address")
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Save capture to file.",
)
@click.option(
    "--duration",
    "-d",
    type=float,
    default=None,
    help="Logging duration in seconds (default: until Ctrl+C).",
)
@click.option(
    "--json-format",
    is_flag=True,
    help="Save as JSON lines instead of binary capture format.",
)
@click.pass_context
def log(
    ctx: click.Context,
    address: str,
    output: str | None,
    duration: float | None,
    json_format: bool,
) -> None:
    """Log BLE traffic from a Cricut device.

    ADDRESS is the BLE MAC address or platform-specific identifier.
    Subscribes to all notification characteristics and logs all GATT
    activity with timestamps and hex dumps.

    This is passive observation only — no data is written to the device.
    """
    from cricut_re.ble_logger import CricutBleLogger, summarize_capture

    console.print(f"[dim]{LEGAL_NOTICE}[/dim]\n")

    output_path = Path(output) if output else None
    logger = CricutBleLogger(
        address=address,
        output_path=output_path,
        json_output=json_format,
    )

    console.print(f"Logging BLE traffic from {address}...")
    if duration:
        console.print(f"Duration: {duration}s")
    else:
        console.print("Press Ctrl+C to stop.")
    console.print()

    try:
        events = _run_async(logger.start(duration=duration))
    except KeyboardInterrupt:
        events = logger.events
        console.print("\n[yellow]Logging stopped by user.[/yellow]")

    # Print summary
    if events:
        summary = summarize_capture(events)
        console.print(f"\n[bold]Capture Summary[/bold]")

        summary_table = Table()
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Value", justify="right")
        summary_table.add_row("Total Events", str(summary["event_count"]))
        summary_table.add_row(
            "Duration",
            f"{summary.get('duration_seconds', 0)}s",
        )
        summary_table.add_row(
            "Unique Characteristics",
            str(summary.get("unique_characteristics", 0)),
        )

        ops = summary.get("operations", {})
        for op, count in ops.items():
            summary_table.add_row(f"  {op}", str(count))

        console.print(summary_table)

        if output:
            console.print(f"\nCapture saved to {output}")
    else:
        console.print("[yellow]No events captured.[/yellow]")


@main.command("analyze-electron")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Save analysis report to JSON file.",
)
@click.pass_context
def analyze_electron(ctx: click.Context, path: str, output: str | None) -> None:
    """Analyze the Cricut Design Space Electron application.

    PATH is the installation directory of Cricut Design Space.
    Extracts the asar archive and searches for protocol-related artifacts
    (BLE UUIDs, command definitions, API endpoints).
    """
    from cricut_re.electron_extractor import DesignSpaceAnalyzer

    console.print(f"[dim]{LEGAL_NOTICE}[/dim]\n")
    console.print(f"Analyzing Design Space at: {path}\n")

    output_path = Path(output) if output else None
    analyzer = DesignSpaceAnalyzer(install_path=Path(path))

    try:
        report = analyzer.analyze(output_path=output_path)
    finally:
        analyzer.cleanup()

    if report.errors:
        for error in report.errors:
            console.print(f"[red]Error:[/red] {error}")
        if not report.artifacts:
            return

    console.print(f"Files scanned: {report.file_count} ({report.js_file_count} JS)")
    console.print(f"Artifacts found: {len(report.artifacts)}\n")

    if report.artifacts:
        # Group by type
        by_type: dict[str, list] = {}
        for artifact in report.artifacts:
            by_type.setdefault(artifact.artifact_type, []).append(artifact)

        for artifact_type, artifacts in sorted(by_type.items()):
            table = Table(title=f"{artifact_type.upper()} ({len(artifacts)})")
            table.add_column("Value", style="cyan", max_width=50)
            table.add_column("File", style="dim")
            table.add_column("Line", justify="right")
            table.add_column("Confidence", style="magenta")

            for a in artifacts[:50]:  # Limit display to 50 per type
                table.add_row(
                    a.value,
                    a.source_file,
                    str(a.line_number),
                    a.confidence,
                )

            console.print(table)
            console.print()

            if len(artifacts) > 50:
                console.print(
                    f"  [dim]... and {len(artifacts) - 50} more "
                    f"(see JSON report for complete list)[/dim]"
                )

    if output:
        console.print(f"\nFull report saved to {output}")


@main.command("analyze-usb")
@click.argument("pcap", type=click.Path(exists=True))
@click.option(
    "--key",
    "-k",
    type=str,
    help="XXTEA decryption key as hex string (32 hex chars = 16 bytes).",
)
@click.option(
    "--key-file",
    type=click.Path(exists=True),
    help="JSON file with candidate decryption keys.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Save analysis to JSON file.",
)
@click.pass_context
def analyze_usb(
    ctx: click.Context,
    pcap: str,
    key: str | None,
    key_file: str | None,
    output: str | None,
) -> None:
    """Analyze USB serial traffic from legacy Cricut models.

    PCAP is a packet capture file containing USB serial traffic, or a raw
    serial capture file.

    Parses packets, attempts XXTEA decryption, and provides statistical
    analysis of the traffic patterns.
    """
    from cricut_re.usb_analyzer import LegacyProtocolAnalyzer

    console.print(f"[dim]{LEGAL_NOTICE}[/dim]\n")

    # Parse decryption key if provided
    decryption_key: bytes | None = None
    if key:
        try:
            decryption_key = bytes.fromhex(key)
            if len(decryption_key) != 16:
                console.print(
                    "[red]Error:[/red] Key must be exactly 16 bytes "
                    "(32 hex characters)."
                )
                sys.exit(1)
        except ValueError:
            console.print("[red]Error:[/red] Invalid hex string for key.")
            sys.exit(1)

    analyzer = LegacyProtocolAnalyzer(key=decryption_key)

    # Load capture file
    pcap_path = Path(pcap)
    console.print(f"Loading capture: {pcap_path.name}")

    try:
        if pcap_path.suffix.lower() in (".pcap", ".pcapng", ".cap"):
            count = analyzer.load_pcap(pcap_path)
        else:
            count = analyzer.load_raw_capture(pcap_path)
        console.print(f"Loaded {count} packets.\n")
    except (ValueError, OSError) as e:
        console.print(f"[red]Error loading capture:[/red] {e}")
        sys.exit(1)

    if not analyzer.packets:
        console.print("[yellow]No packets found in capture file.[/yellow]")
        return

    # Attempt decryption
    console.print("Attempting XXTEA decryption...")
    decrypt_stats = analyzer.attempt_decryption()

    decrypt_table = Table(title="Decryption Results")
    decrypt_table.add_column("Metric", style="cyan")
    decrypt_table.add_column("Count", justify="right")
    decrypt_table.add_row("Packets Attempted", str(decrypt_stats["attempted"]))
    decrypt_table.add_row("Decrypted Successfully", str(decrypt_stats["succeeded"]))
    decrypt_table.add_row("Failed", str(decrypt_stats["failed"]))
    console.print(decrypt_table)
    console.print()

    # Traffic analysis
    analysis = analyzer.analyze_traffic_patterns()

    stats_table = Table(title="Traffic Analysis")
    stats_table.add_column("Metric", style="cyan")
    stats_table.add_column("Value", justify="right")
    stats_table.add_row("Total Packets", str(analysis["total_packets"]))
    stats_table.add_row("Total Bytes", str(analysis["total_bytes"]))
    stats_table.add_row(
        "Packet Size (min/avg/max)",
        f"{analysis['packet_sizes']['min']} / "
        f"{analysis['packet_sizes']['avg']} / "
        f"{analysis['packet_sizes']['max']}",
    )
    stats_table.add_row("Byte Entropy", str(analysis["byte_entropy"]))

    timing = analysis.get("timing", {})
    if timing:
        stats_table.add_row("Duration", f"{timing['total_duration_s']}s")
        stats_table.add_row("Avg Interval", f"{timing['avg_interval_ms']}ms")

    console.print(stats_table)

    # Direction breakdown
    if analysis["directions"]:
        dir_table = Table(title="Packet Directions")
        dir_table.add_column("Direction", style="cyan")
        dir_table.add_column("Count", justify="right")
        for direction, count in analysis["directions"].items():
            dir_table.add_row(direction, str(count))
        console.print(dir_table)

    # Show sample packets
    console.print("\n[bold]Sample Packets (first 5):[/bold]\n")
    for packet in analyzer.packets[:5]:
        status = "[green]DECRYPTED[/green]" if packet.is_decrypted else "[dim]encrypted[/dim]"
        console.print(
            f"  Offset {packet.offset}, Type: {packet.packet_type.value}, "
            f"Size: {len(packet.raw_data)}B, {status}"
        )
        console.print(packet.hex_dump())
        if packet.is_decrypted:
            console.print("  [green]Decrypted:[/green]")
            console.print(packet.hex_dump(decrypted=True))
        console.print()

    # Export
    if output:
        analyzer.export_analysis(Path(output))
        console.print(f"Full analysis saved to {output}")


@main.command("known-protocols")
@click.option(
    "--model",
    "-m",
    type=str,
    help="Show details for a specific model (e.g., maker-v1, personal).",
)
@click.option(
    "--format",
    "-f",
    "fmt",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format.",
    show_default=True,
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Save to file.",
)
@click.pass_context
def known_protocols(
    ctx: click.Context,
    model: str | None,
    fmt: str,
    output: str | None,
) -> None:
    """Display documented protocol information for Cricut devices.

    Shows all known protocol details gathered from public research,
    community efforts, and interoperability analysis.
    """
    from cricut_re.protocol_docs import (
        export_database,
        format_profile_text,
        get_all_profiles,
        get_model_ids,
        get_profile,
        profile_to_dict,
    )

    if model:
        profile = get_profile(model)
        if profile is None:
            console.print(f"[red]Unknown model:[/red] {model}")
            console.print(f"Available models: {', '.join(get_model_ids())}")
            sys.exit(1)

        if fmt == "json":
            data = profile_to_dict(profile)
            formatted = json.dumps(data, indent=2)
            console.print_json(formatted)
            if output:
                Path(output).write_text(formatted, encoding="utf-8")
        else:
            console.print(format_profile_text(profile))

    else:
        profiles = get_all_profiles()

        if fmt == "json":
            data = {
                mid: profile_to_dict(p) for mid, p in profiles.items()
            }
            formatted = json.dumps(data, indent=2)
            if output:
                Path(output).write_text(formatted, encoding="utf-8")
                console.print(f"Exported {len(profiles)} profiles to {output}")
            else:
                console.print_json(formatted)
        else:
            # Summary table
            table = Table(title="Known Cricut Protocol Documentation")
            table.add_column("Model ID", style="cyan")
            table.add_column("Name", style="green")
            table.add_column("Generation")
            table.add_column("Interface")
            table.add_column("MCU", style="dim")
            table.add_column("Confidence", style="magenta")

            for mid, profile in profiles.items():
                table.add_row(
                    mid,
                    profile.model_name,
                    profile.generation,
                    profile.interface,
                    profile.mcu,
                    profile.confidence.value,
                )

            console.print(table)
            console.print(
                f"\nUse [cyan]cricut-re known-protocols --model <id>[/cyan] "
                f"for detailed information."
            )

            if output:
                export_database(Path(output), fmt="text")
                console.print(f"\nExported to {output}")

    if output:
        console.print(f"Saved to {output}")


if __name__ == "__main__":
    main()
