# Cricut Protocol Analysis Toolkit

An open-source protocol analysis and interoperability research toolkit for
Cricut cutting machines. This project documents and analyzes the communication
protocols used by Cricut devices for the purpose of enabling third-party
interoperability, as permitted under DMCA Section 1201(f).

## Legal Notice

This toolkit is developed exclusively for **interoperability research** under
the provisions of the Digital Millennium Copyright Act, 17 U.S.C. Section
1201(f). It does not reproduce, distribute, or circumvent any copyrighted
software. It analyzes publicly observable communication protocols between
software and hardware that the user already owns.

See [LEGAL.md](LEGAL.md) for a detailed legal analysis.

## What This Tool Does

- **Scans** for Cricut BLE devices and enumerates their GATT services and
  characteristics
- **Logs** BLE traffic (GATT reads, writes, notifications) with timestamps and
  hex dumps for protocol analysis
- **Analyzes** USB serial traffic from legacy Cricut models (Personal,
  Expression) including XXTEA-encrypted payloads
- **Extracts** protocol-related artifacts from the Design Space Electron
  application (service UUIDs, command structures, API endpoints)
- **Documents** all publicly known protocol details in a structured,
  machine-readable format

## What This Tool Does NOT Do

- It does **not** drive any Cricut machine to cut, score, draw, or perform any
  physical operation
- It does **not** replace Cricut Design Space
- It does **not** bypass any authentication, licensing, or subscription systems
- It does **not** redistribute any Cricut software or firmware
- It does **not** modify device firmware

## Supported Devices (Analysis Only)

| Generation | Models | Interface | MCU |
|---|---|---|---|
| Legacy | Personal, Expression, Create | USB Serial (198,347 baud, XXTEA) | AVR ATMega1281 |
| Modern | Explore Air 2, Maker, Maker 3, Joy, Venture | BLE | Various (Maker V1: PIC32MX470F512L) |

## Installation

Requires Python 3.10 or later.

```bash
pip install cricut-re-toolkit
```

For development:

```bash
git clone https://github.com/your-org/cricut-re-toolkit.git
cd cricut-re-toolkit
pip install -e ".[dev]"
```

### Platform Requirements

- **BLE scanning/logging**: Requires `bleak` and a Bluetooth 4.0+ adapter.
  Linux users need BlueZ 5.43+. Windows requires Windows 10 1709+. macOS
  requires 10.15+.
- **USB analysis**: Requires `pyserial` for live capture or processes
  pre-captured PCAP files.
- **Electron extraction**: Requires Node.js and `asar` (installed automatically
  if `npx` is available).

## Usage

All commands are available through the `cricut-re` CLI.

### Scan for Cricut BLE Devices

```bash
cricut-re scan
cricut-re scan --timeout 15
```

### Enumerate GATT Services

```bash
cricut-re enumerate AA:BB:CC:DD:EE:FF
cricut-re enumerate AA:BB:CC:DD:EE:FF --output json
```

### Log BLE Traffic

```bash
cricut-re log AA:BB:CC:DD:EE:FF
cricut-re log AA:BB:CC:DD:EE:FF --output capture.log --duration 60
```

### Analyze Design Space Electron App

```bash
cricut-re analyze-electron "C:\Program Files\Cricut Design Space"
cricut-re analyze-electron /Applications/Cricut\ Design\ Space.app --output report.json
```

### Analyze Legacy USB Traffic

```bash
cricut-re analyze-usb capture.pcap
cricut-re analyze-usb capture.pcap --key-file known_keys.json
```

### Show Known Protocol Documentation

```bash
cricut-re known-protocols
cricut-re known-protocols --format json
cricut-re known-protocols --model maker-v1
```

## Project Structure

```
cricut-re-toolkit/
  cricut_re/
    __init__.py           # Package initialization
    ble_scanner.py        # BLE device discovery and identification
    ble_logger.py         # BLE traffic capture and logging
    usb_analyzer.py       # Legacy USB serial protocol analysis
    electron_extractor.py # Design Space Electron app analysis
    protocol_docs.py      # Structured protocol documentation
    xxtea.py              # XXTEA cipher implementation
    cli.py                # Command-line interface
  pyproject.toml
  LICENSE
  LEGAL.md
  README.md
```

## Contributing

Contributions are welcome. All contributions must comply with the
interoperability research framing of this project. Do not submit code that
directly controls Cricut hardware to perform cutting operations.

Before contributing, please read [LEGAL.md](LEGAL.md).

## References

- Damien Cauquil (virtualabs), "Cutting Ties of a Vinyl Cutter," leHACK 2023
- CutcutGo project (Maker V1 firmware replacement research)
- DMCA 17 U.S.C. Section 1201(f) — Reverse Engineering for Interoperability
- Lexmark v. Static Control Components, 387 F.3d 522 (6th Cir. 2004)
- Sony v. Connectix, 203 F.3d 596 (9th Cir. 2000)

## License

MIT. See [LICENSE](LICENSE).
