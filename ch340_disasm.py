#!/usr/bin/env python3
"""Standalone disassembler and optical-dump auditor for WCH-RISC8A (14-bit) CH340 Mask ROMs.

Usage:
    python3 ch340_disasm.py binary_output/ch340_full_rom_dump.bin --apply-fixes
    python3 ch340_disasm.py binary_output/ch340_full_rom_dump.bin --apply-fixes --dump-descriptors
    python3 ch340_disasm.py binary_output/ch340_full_rom_dump.bin --dump-fixes
    python3 ch340_disasm.py binary_output/ch340_full_rom_dump.bin --apply-fixes --write-fixed-le fixed_le.bin
"""

import argparse
import struct
import sys

SFR_NAMES = {
    0x00: "INDF",
    0x02: "PCL",
    0x03: "STATUS",
    0x04: "FSR",
    0x05: "PORTA",
    0x06: "PORTB",
    0x07: "PORTC",
    0x08: "OPT_STRAP",
    0x0B: "INTCON",
    0x0C: "PIR1",
    0x0F: "TMR0",
    0x12: "UART_PRE",
    0x13: "UART_DIV",
    0x15: "TRISA",
    0x18: "UART_LCR",
    0x19: "UART_DATA",
    0x1A: "USB_INT_ST",
    0x1B: "USB_ADDR",
    0x1C: "UEP0_CTRL",
    0x1D: "UEP1_CTRL",
    0x1E: "UEP2_CTRL",
    0x1F: "USB_LEN",
}

RAM_NAMES = {
    0x20: "rx_buf_count",
    0x21: "ep0_req_code",
    0x22: "ep0_rem_len",
    0x23: "desc_offset",
    0x24: "chip_flags",
    0x25: "mode_ctrl",
    0x26: "uart_err_flags",
    0x27: "flow_ctrl_mask",
    0x28: "ep1_buf0_or_mask",
    0x29: "ep1_buf1_or_cnt",
    0x2A: "ep1_buf2_or_id_lo",
    0x2B: "ep1_buf3_or_id_hi",
    0x2C: "rx_flush_to",
    0x2D: "tx_buf_idx",
    0x2E: "tx_cur_len",
    0x2F: "tx_next_len",
    0x30: "setup_bmReqType",
    0x31: "setup_bRequest",
    0x32: "setup_wValueL",
    0x33: "setup_wValueH",
    0x34: "setup_wIndexL",
    0x35: "setup_wIndexH",
    0x36: "setup_wLengthL",
    0x37: "setup_wLengthH",
    0x38: "ep0_tx_0",
    0x39: "ep0_tx_1",
}

KNOWN_LABELS = {
    0x000: "vec_reset",
    0x004: "vec_irq_peripheral",
    0x00C: "vec_irq_usb",
    0x019: "ep0_setup",
    0x03D: "ep0_stall",
    0x040: "ep0_exit",
    0x043: "std_clear_feature",
    0x05E: "std_get_config",
    0x062: "std_set_config",
    0x06A: "std_get_status",
    0x06F: "std_get_descriptor",
    0x081: "ep0_send_desc_chunk",
    0x08E: "ep0_arm_tx",
    0x099: "vendor_req_dispatch",
    0x0A8: "vendor_read_reg_95",
    0x0BC: "vendor_write_reg_9a",
    0x0C5: "vendor_serial_init_a1",
    0x0D5: "vendor_1284_ctrl_58",
    0x0E5: "vendor_modem_ctrl_a4",
    0x0EE: "usb_ep0_in_done",
    0x102: "usb_ep0_out_done",
    0x10A: "usb_ep1_in_done",
    0x113: "usb_ep2_out_done",
    0x128: "usb_ep2_in_done",
    0x131: "isr_uart_rx",
    0x15A: "isr_uart_tx",
    0x177: "isr_modem_change",
    0x17B: "ep1_try_send_status",
    0x18C: "usb_reset",
    0x196: "usb_ep_buffers_reset",
    0x1A0: "delay_short",
    0x1A4: "class_printer_dispatch",
    0x1AC: "prn_get_port_status",
    0x1B4: "prn_soft_reset_req",
    0x1B8: "prn_get_device_id",
    0x1E8: "printer_init",
    0x1EC: "printer_soft_reset",
    0x1F9: "boot_init",
    0x211: "serial_main_loop",
    0x247: "printer_mode_entry",
    0x24C: "printer_main_loop",
    0x2C4: "handle_usb_suspend",
    0x2E4: "soft_reset_recovery",
    0x2F0: "serial_init",
    0x30A: "ieee1284_wait_ack_low",
    0x30B: "ieee1284_wait_pins",
    0x322: "ieee1284_abort",
    0x32A: "delay_tiny_6cyc",
    0x32B: "ieee1284_negotiate",
    0x341: "ieee1284_terminate",
    0x34C: "ieee1284_read_nibble",
    0x35C: "ieee1284_read_bytes",
    0x37A: "rom_descriptor_table",
}

# Verified optical bit-read errors in binary_output/ch340_full_rom_dump.bin (1024 words).
# Each entry: word_addr: (raw_word, fixed_word, explanation)
OPTICAL_DUMP_FIXES = {
    # Row 0: top-left matrix edge bit 13 dropped (1 -> 0)
    0x009: (0x0A0C, 0x2A0C, "row0 bit13 dropped: BTSC PIR1, 4"),
    0x00A: (0x1177, 0x3177, "row0 bit13 dropped: JMP 0x177 (isr_modem_change)"),
    0x00B: (0x112E, 0x312E, "row0 bit13 dropped: JMP 0x12E (clear misc IRQ)"),
    0x00E: (0x099A, 0x299A, "row0 bit13 dropped: BTSC USB_INT_ST, 3"),
    0x00F: (0x112C, 0x312C, "row0 bit13 dropped: JMP 0x12C (USB bus reset)"),
    # Row 1: bit 10 dropped
    0x011: (0x0882, 0x0C82, "row1 bit10 dropped: ADD PCL, F (USB event jump table)"),
    # Row 2: top-left matrix edge bit 13 dropped (1 -> 0)
    0x02A: (0x0B30, 0x2B30, "row2 bit13 dropped: BTSC setup_bmReqType, 6 (Vendor req)"),
    0x02B: (0x1099, 0x3099, "row2 bit13 dropped: JMP 0x099 (vendor_req_dispatch)"),
    0x02C: (0x0AB0, 0x2AB0, "row2 bit13 dropped: BTSC setup_bmReqType, 5 (Class req)"),
    0x02D: (0x11A4, 0x31A4, "row2 bit13 dropped: JMP 0x1A4 (class_printer_dispatch)"),
    # Row 3: bit 13 dropped
    0x03F: (0x07A1, 0x27A1, "row3 bit13 dropped: BS ep0_req_code, 7 (STALL marker)"),
    # Row 8: bit 10 dropped
    0x08D: (0x1081, 0x1481, "row8 bit10 dropped: JNZ 0x081 (EP0 copy loop)"),
    # Isolated single-bit flips
    0x137: (0x24A7, 0x24A6, "row19 bit0 flipped: BS uart_err_flags, 1 (RX overrun)"),
    0x168: (0x0484, 0x0084, "row22 bit10 flipped: MOVA FSR (TX buf ptr)"),
    # Row 35: 3 consecutive words with bit 2 flipped
    0x233: (0x323D, 0x3239, "row35 bit2 flipped: JMP 0x239 (serial TX idle check)"),
    0x234: (0x12A4, 0x12A0, "row35 bit2 flipped: MOVL 0xA0 (EP2 OUT toggle mask)"),
    0x235: (0x238F, 0x238B, "row35 bit2 flipped: BC INTCON, 7 (disable GIE)"),
    0x243: (0x3046, 0x3246, "row36 bit9 dropped: JMP 0x246 (stay in serial loop)"),
    # Row 46: bit 12 inverted across row
    0x2E2: (0x108B, 0x008B, "row46 bit12 flipped: MOVA INTCON (restore INTCON)"),
    0x2E4: (0x118B, 0x018B, "row46 bit12 flipped: CLR INTCON"),
    0x2E7: (0x1195, 0x0195, "row46 bit12 flipped: CLR TRISA"),
    0x2EA: (0x29A0, 0x39A0, "row46 bit12 flipped: CALL 0x1A0 (delay_short)"),
    0x2EB: (0x17AE, 0x07AE, "row46 bit12 flipped: DECSZ tx_cur_len, F"),
    0x2EC: (0x22E9, 0x32E9, "row46 bit12 flipped: JMP 0x2E9"),
    0x2EE: (0x22E9, 0x32E9, "row46 bit12 flipped: JMP 0x2E9"),
    # Row 47 & 51 single-bit drops
    0x2F3: (0x0092, 0x0093, "row47 bit0 dropped: MOVA UART_DIV (9600 baud div 0xD9)"),
    0x335: (0x1422, 0x1522, "row51 bit8 dropped: JZ 0x322 (abort 1284 on timeout)"),
    # Rows 52-53: bottom-right half-matrix (bits 6..0) extraction corruption
    0x340: (0x3348, 0x3378, "row52 low7: JMP 0x378 (return success)"),
    0x341: (0x2FC5, 0x2FA5, "row52 low7: BTSS mode_ctrl, 7"),
    0x342: (0x3360, 0x3378, "row52 low7: JMP 0x378"),
    0x343: (0x39E0, 0x39A0, "row52 low7: CALL 0x1A0 (delay_short)"),
    0x344: (0x3B40, 0x3B22, "row52 low7: CALL 0x322 (ieee1284_abort)"),
    0x345: (0x3B2A, 0x3B0A, "row52 low7: CALL 0x30A (ieee1284_wait_ack_low)"),
    0x346: (0x1560, 0x1522, "row52 low7: JZ 0x322"),
    0x347: (0x2345, 0x2305, "row52 low7: BC PORTA, 6"),
    0x348: (0x3B62, 0x3B5A, "row52 low7: CALL 0x35A (wait PtrClk high)"),
    0x349: (0x1562, 0x1522, "row52 low7: JZ 0x322"),
    0x34A: (0x2765, 0x2705, "row52 low7: BS PORTA, 6"),
    0x34B: (0x0040, 0x0028, "row52 low7: RET"),
    0x34C: (0x2365, 0x2305, "row52 low7: BC PORTA, 6"),
    0x34D: (0x3B62, 0x3B0A, "row52 low7: CALL 0x30A"),
    0x34E: (0x1563, 0x154B, "row52 low7: JZ 0x34B (return on timeout)"),
    0x34F: (0x1247, 0x120F, "row52 low7: MOVL 0x0F"),
    0x351: (0x2825, 0x2805, "row53 low7: BTSC PORTA, 0 (nFault -> bit 4)"),
    0x352: (0x2640, 0x2600, "row53 low7: BS INDF, 4"),
    0x353: (0x29C0, 0x2985, "row53 low7: BTSC PORTA, 3 (Select -> bit 5)"),
    0x354: (0x26E0, 0x2680, "row53 low7: BS INDF, 5"),
    0x355: (0x28E5, 0x2885, "row53 low7: BTSC PORTA, 1 (PError -> bit 6)"),
    0x356: (0x2760, 0x2700, "row53 low7: BS INDF, 6"),
    0x358: (0x27C0, 0x2780, "row53 low7: BS INDF, 7"),
    0x359: (0x2764, 0x2705, "row53 low7: BS PORTA, 6"),
    0x35A: (0x1204, 0x1244, "row53 low7: MOVL 0x44"),
    0x35B: (0x3363, 0x330B, "row53 low7: JMP 0x30B (ieee1284_wait_pins)"),
    0x35C: (0x00C1, 0x00A9, "row53 low7: MOVA ep1_buf1_or_cnt"),
    0x35D: (0x2B01, 0x2B25, "row53 low7: BTSC mode_ctrl, 6"),
    0x35E: (0x3304, 0x3364, "row53 low7: JMP 0x364"),
    0x35F: (0x2C41, 0x2C05, "row53 low7: BTSS PORTA, 0"),
    # Rows 61-63: descriptor tail bit 10 dropped (BTSS -> BTSC)
    0x3DE: (0x2BA4, 0x2FA4, "row61 bit10 dropped: BTSS chip_flags, 7 (PID low 0x84/0x23)"),
    0x3ED: (0x2BA4, 0x2FA4, "row62 bit10 dropped: BTSS chip_flags, 7 ('P'/'S')"),
    0x3FC: (0x2BA4, 0x2FA4, "row63 bit10 dropped: BTSS chip_flags, 7 (' '/'l')"),
}


def fmt_reg(addr, raw_regs=False):
    if not raw_regs:
        if addr in SFR_NAMES:
            return SFR_NAMES[addr]
        if addr in RAM_NAMES:
            return f"{RAM_NAMES[addr]}[0x{addr:02X}]"
    return f"0x{addr:02X}"


def fmt_target(addr):
    if addr in KNOWN_LABELS:
        return f"{KNOWN_LABELS[addr]} (0x{addr:03X})"
    return f"loc_{addr:03X}"


def disasm_word(pc, w, raw_regs=False):
    """Disassemble a single 14-bit WCH-RISC8A instruction word."""
    if w & 0xC000:
        return f"DW    0x{w:04X}  ; invalid (>14-bit)"

    top2 = (w >> 12) & 3
    if top2 == 3:
        target = w & 0x7FF
        mn = "CALL" if (w & 0x800) else "JMP"
        return f"{mn:<6} {fmt_target(target)}"

    if top2 == 2:
        sub = (w >> 10) & 3
        bit = (w >> 7) & 7
        reg = w & 0x7F
        mn = ("BC", "BS", "BTSC", "BTSS")[sub]
        return f"{mn:<6} {fmt_reg(reg, raw_regs)}, {bit}"

    if top2 == 1:
        sub = (w >> 8) & 0xF
        k = w & 0xFF
        page = pc & 0x700
        if sub == 0x0:
            ch = f"  ; '{chr(k)}'" if 32 <= k < 127 else ""
            return f"RETL   #0x{k:02X}{ch}"
        if sub == 0x2:
            return f"MOVL   #0x{k:02X}"
        if sub in (0x4, 0x5, 0x6, 0x7):
            mn = {0x4: "JNZ", 0x5: "JZ", 0x6: "JNC", 0x7: "JC"}[sub]
            return f"{mn:<6} {fmt_target(page | k)}"
        lit_map = {
            0x9: "ANDL",
            0xA: "IORL",
            0xB: "XORL",
            0xC: "ADDL",
            0xD: "SUBL",
            0xE: "CMPLN",
            0xF: "CMPL",
        }
        if sub in lit_map:
            cmt = f"  ; cmp A == 0x{(256 - k) & 0xFF:02X}" if sub == 0xE else ""
            return f"{lit_map[sub]:<6} #0x{k:02X}{cmt}"
        return f"DW     0x{w:04X}  ; unknown literal opcode"

    # top2 == 0: Control or Byte-oriented
    sub = (w >> 8) & 0xF
    d = (w >> 7) & 1
    reg = w & 0x7F
    dst = "F" if d else "A"

    if sub == 0x0:
        if d == 1:
            return f"MOVA   {fmt_reg(reg, raw_regs)}"
        ctrl_map = {
            0x00: "NOP",
            0x08: "CLRWDT",
            0x18: "SLEEP",
            0x20: "PUSHAS",
            0x24: "POPAS",
            0x28: "RET",
            0x2C: "RETIE",
        }
        return ctrl_map.get(reg, f"DW     0x{w:04X}  ; unknown control opcode")

    if sub == 0x1:
        if d == 1:
            return f"CLR    {fmt_reg(reg, raw_regs)}"
        if reg == 0:
            return "CLRA"
        return f"DW     0x{w:04X}  ; unknown opcode"

    byte_map = {
        0x2: "MOV",
        0x4: "INC",
        0x5: "DEC",
        0x6: "INCSZ",
        0x7: "DECSZ",
        0x8: "SWAP",
        0x9: "AND",
        0xA: "IOR",
        0xB: "XOR",
        0xC: "ADD",
        0xD: "SUB",
        0xE: "RCL",
        0xF: "RCR",
    }
    if sub in byte_map:
        return f"{byte_map[sub]:<6} {fmt_reg(reg, raw_regs)}, {dst}"
    return f"DW     0x{w:04X}  ; unknown byte opcode"


def load_rom(path, endian=None):
    raw = open(path, "rb").read()
    if len(raw) % 2 != 0:
        raise ValueError(f"ROM size must be even (got {len(raw)} bytes)")
    n = len(raw) // 2
    if endian is None:
        be_words = struct.unpack(f">{n}H", raw)
        le_words = struct.unpack(f"<{n}H", raw)
        be_bad = sum(1 for w in be_words if w & 0xC000)
        le_bad = sum(1 for w in le_words if w & 0xC000)
        if be_bad == 0 and le_bad > 0:
            return list(be_words), "big"
        if le_bad == 0 and be_bad > 0:
            return list(le_words), "little"
        endian = "little" if path.lower().endswith("_le.bin") else "big"
    fmt = "<" if endian == "little" else ">"
    return list(struct.unpack(f"{fmt}{n}H", raw)), endian


def apply_optical_fixes(words):
    patched = list(words)
    applied = 0
    mismatched = []
    for addr, (raw_val, fix_val, _) in sorted(OPTICAL_DUMP_FIXES.items()):
        if addr < len(patched) and patched[addr] == raw_val:
            patched[addr] = fix_val
            applied += 1
        else:
            mismatched.append((addr, patched[addr] if addr < len(patched) else None, raw_val))
    return patched, applied, mismatched


def simulate_descriptors(words):
    """Evaluate the CH340 ROM descriptor lookup table at 0x37A for Serial & Printer modes."""
    def eval_byte(idx, is_serial, vid_wch=True, has_str=True):
        pc = 0x37B + idx
        for _ in range(32):
            w = words[pc]
            top2 = (w >> 12) & 3
            if top2 == 3 and not (w & 0x800):
                pc = w & 0x7FF
            elif (w >> 8) == 0x10:
                return w & 0xFF
            elif top2 == 2 and ((w >> 10) & 3) in (2, 3):
                sub = (w >> 10) & 3
                b = (w >> 7) & 7
                f = w & 0x7F
                bitval = 0
                if f == 0x24 and b == 7:
                    bitval = 1 if is_serial else 0
                elif f == 0x08 and b == 1:
                    bitval = 1 if vid_wch else 0
                elif f == 0x08 and b == 2:
                    bitval = 1 if has_str else 0
                skip = (sub == 2 and bitval == 0) or (sub == 3 and bitval == 1)
                pc += 2 if skip else 1
            else:
                raise RuntimeError(f"Unexpected instruction 0x{w:04X} at 0x{pc:03X}")
        raise RuntimeError("Descriptor evaluation exceeded step limit")

    for mode_name, is_ser in (("Serial Mode (CH340, PORTC.7=1)", True),
                              ("Printer Mode (CH340P, PORTC.7=0)", False)):
        print(f"=== {mode_name} ===")
        for label, off in (("Device Descriptor", 0x00),
                           ("Config Descriptor", 0x13),
                           ("String 0 (LangID)", 0x3B),
                           ("String 2 (Product)", 0x40)):
            dlen = eval_byte(off, is_ser)
            data = bytes(eval_byte(off + 1 + i, is_ser) for i in range(dlen))
            hex_str = " ".join(f"{b:02X}" for b in data)
            print(f"  {label:<18} ({dlen:2d}B): {hex_str}")
            if label.startswith("String 2") and len(data) >= 2:
                print(f"    -> UTF-16LE: {data[2:].decode('utf-16-le', errors='replace')!r}")


def collect_xrefs(words):
    xrefs = {}
    for pc, w in enumerate(words):
        top2 = (w >> 12) & 3
        if top2 == 3:
            t = w & 0x7FF
            kind = "CALL" if (w & 0x800) else "JMP"
            xrefs.setdefault(t, []).append(f"{kind}@0x{pc:03X}")
        elif top2 == 1 and ((w >> 8) & 0xF) in (4, 5, 6, 7):
            t = (pc & 0x700) | (w & 0xFF)
            xrefs.setdefault(t, []).append(f"BR@0x{pc:03X}")
    return xrefs


def main():
    parser = argparse.ArgumentParser(description="WCH-RISC8A (14-bit) CH340 ROM disassembler")
    parser.add_argument("rom", nargs="?", default="binary_output/ch340_full_rom_dump.bin",
                        help="Path to 14-bit ROM binary dump (default: binary_output/ch340_full_rom_dump.bin)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--be", action="store_const", dest="endian", const="big", help="Force big-endian 16-bit words")
    group.add_argument("--le", action="store_const", dest="endian", const="little", help="Force little-endian 16-bit words")
    parser.add_argument("--apply-fixes", action="store_true",
                        help="Apply the 60 verified optical bit-read fixes for ch340_full_rom_dump.bin")
    parser.add_argument("--dump-fixes", action="store_true",
                        help="Print the table of 60 optical bit-read errors and exit")
    parser.add_argument("--dump-descriptors", action="store_true",
                        help="Simulate and print the USB descriptors for Serial and Printer modes")
    parser.add_argument("--write-fixed-le", metavar="PATH",
                        help="Write the (fixed) ROM in little-endian format for IDA Pro")
    parser.add_argument("--raw-regs", action="store_true",
                        help="Show raw hex register addresses instead of symbolic SFR/RAM names")
    args = parser.parse_args()

    if args.dump_fixes:
        print(f"Verified optical bit-read fixes ({len(OPTICAL_DUMP_FIXES)} words):")
        for addr, (raw_v, fix_v, desc) in sorted(OPTICAL_DUMP_FIXES.items()):
            print(f"  0x{addr:03X}: 0x{raw_v:04X} -> 0x{fix_v:04X}  ({desc})")
        return 0

    words, detected_endian = load_rom(args.rom, args.endian)
    print(f"; Loaded {args.rom} ({len(words)} words, {detected_endian}-endian)", file=sys.stderr)

    fixed_set = set()
    if args.apply_fixes:
        words, applied, mismatched = apply_optical_fixes(words)
        fixed_set = set(OPTICAL_DUMP_FIXES.keys()) - {m[0] for m in mismatched}
        print(f"; Applied {applied}/{len(OPTICAL_DUMP_FIXES)} optical bit-read fixes", file=sys.stderr)
        if mismatched:
            print(f"; Skipped {len(mismatched)} non-matching addresses (different ROM revision?)", file=sys.stderr)

    if args.write_fixed_le:
        with open(args.write_fixed_le, "wb") as out_f:
            out_f.write(struct.pack(f"<{len(words)}H", *words))
        print(f"; Wrote {len(words)} little-endian words to {args.write_fixed_le}", file=sys.stderr)

    if args.dump_descriptors:
        simulate_descriptors(words)
        return 0

    xrefs = collect_xrefs(words)
    for pc, w in enumerate(words):
        if pc in KNOWN_LABELS or pc in xrefs:
            lbl = KNOWN_LABELS.get(pc, f"loc_{pc:03X}")
            xr = f"  ; xrefs: {', '.join(xrefs[pc])}" if pc in xrefs else ""
            print(f"\n{lbl}:{xr}")
        fix_note = "  ; [OPTICAL FIX]" if pc in fixed_set else ""
        print(f"  {pc:03X}: {w:04X}  {disasm_word(pc, w, raw_regs=args.raw_regs)}{fix_note}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
