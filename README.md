# WCH340_ROM-Extractor

Optical mask ROM extraction, **WCH-RISC8A (14-bit)** disassembly, and C logic reconstruction for the WCH CH340 USB-to-Serial / IEEE-1284 Printer chip.

## Die Photos
- 20x image of the entire silicon chip can be found at [siliconpr0n](https://siliconpr0n.org/map/wch/ch340/s1_20x/)

## ISA & Reverse-Engineering Results
- **Identified ISA**: **WCH-RISC8A (14-bit)** — the 14-bit predecessor to WCH's 16-bit `WCH-RISC8B` (`CHRISC8B`) core.
- Full opcode table, SFR/RAM map, and optical dump bit-error audit: [`ANALYSIS.md`](ANALYSIS.md)
- Reconstructed C firmware logic (dual-mode USB-Serial + IEEE-1284 Printer): [`ch340_firmware_reconstructed.c`](ch340_firmware_reconstructed.c)
- Complete IDA Pro 7+ processor module: [`ch340_processor.py`](ch340_processor.py) (expects little-endian 16-bit words)

## Standalone Disassembler Usage

```bash
# Disassemble the raw optical dump
python3 ch340_disasm.py binary_output/ch340_full_rom_dump.bin

# Disassemble with the 60 verified optical bit-read fixes applied
python3 ch340_disasm.py binary_output/ch340_full_rom_dump.bin --apply-fixes

# Simulate the ROM USB descriptor table (Serial & Printer modes)
python3 ch340_disasm.py binary_output/ch340_full_rom_dump.bin --apply-fixes --dump-descriptors

# Export a corrected little-endian binary for loading into IDA Pro with ch340_processor.py
python3 ch340_disasm.py binary_output/ch340_full_rom_dump.bin --apply-fixes --write-fixed-le ch340_fixed_le.bin
```
