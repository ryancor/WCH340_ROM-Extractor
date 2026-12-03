# WCH CH340 Mask ROM Architecture & Reverse-Engineering Notes

## 1. Instruction Set Identification: WCH-RISC8A (14-bit)

The 1024-word mask ROM in `binary_output/ch340_full_rom_dump.bin` (`bcdDevice = 0x0254`, chip version `0x30`) executes on **WCH-RISC8A**, Nanjing Qinheng Microelectronics' (WCH) proprietary 14-bit 8-bit-data RISC core.

WCH later extended this core to the 16-bit **WCH-RISC8B (`CHRISC8B`)** core documented in WCH's CH32X035/CH643 PIOC manuals (`CHRISC8B-EN.pdf`, which explicitly notes that RISC8B extends **RISC8A** and includes *"USB to serial port program compatible with CH341 chip"* among its reference libraries). While RISC8A borrows the core SFR numbering of Microchip PIC16 (`INDF=0x00`, `PCL=0x02`, `STATUS=0x03`, `FSR=0x04`, `INTCON=0x0B`, `PIR1=0x0C`), its opcode encoding is WCH's own clean design with extra hardware instructions (`PUSHAS`/`POPAS`, `JNZ`/`JZ`/`JNC`/`JC`, non-destructive `CMPLN`) and **two hardware interrupt vectors** (`0x004` for UART/Modem, `0x00C` for USB).

### WCH-RISC8A (14-bit) vs. WCH-RISC8B (16-bit) Opcode Map

| Class | WCH-RISC8A (14-bit) | WCH-RISC8B (16-bit) | Mnemonic | Operation | Flags |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Control** | `00 0000 0000 0000` (`0000`) | `0000` | `NOP` | No operation | - |
| | `00 0000 0000 1000` (`0008`) | `0008` | `CLRWDT` | Clear watchdog timer | - |
| | `00 0000 0001 1000` (`0018`) | `000C` | `SLEEP` | Enter sleep mode (USB suspend) | - |
| | `00 0000 0010 0000` (`0020`) | `0020` | `PUSHAS` | `{A, Z, C} -> TOS` | - |
| | `00 0000 0010 0100` (`0024`) | `0024` | `POPAS` | `TOS -> {A, Z, C}` | Z, C |
| | `00 0000 0010 1000` (`0028`) | `0030` | `RET` | `TOS -> PC` | - |
| | `00 0000 0010 1100` (`002C`) | `0038` | `RETIE` | `TOS -> PC, 1 -> GIE` | - |
| **Byte** | `00 0000 1 fffffff` (`0080..00FF`) | `10ff` | `MOVA f` | `A -> f` | - |
| | `00 0001 0 0000000` (`0100`) | `0004` | `CLRA` | `0 -> A, 1 -> Z` | Z |
| | `00 0001 1 fffffff` (`0180..01FF`) | `01ff` | `CLR f` | `0 -> f, 1 -> Z` | Z |
| | `00 0010 d fffffff` (`0200..02FF`) | `d2ff` | `MOV f, d` | `f -> d` (`d=0:A`, `d=1:F`) | Z |
| | `00 0100 d fffffff` (`0400..04FF`) | `d4ff` | `INC f, d` | `f + 1 -> d` | Z |
| | `00 0101 d fffffff` (`0500..05FF`) | `d5ff` | `DEC f, d` | `f - 1 -> d` | Z |
| | `00 0110 d fffffff` (`0600..06FF`) | `d6ff` | `INCSZ f, d` | `f + 1 -> d`, skip if 0 | - |
| | `00 0111 d fffffff` (`0700..07FF`) | `d7ff` | `DECSZ f, d` | `f - 1 -> d`, skip if 0 | - |
| | `00 1000 d fffffff` (`0800..08FF`) | `d8ff` | `SWAP f, d` | Swap nibbles of `f -> d` | - |
| | `00 1001 d fffffff` (`0900..09FF`) | `d9ff` | `AND f, d` | `A & f -> d` | Z |
| | `00 1010 d fffffff` (`0A00..0AFF`) | `dAff` | `IOR f, d` | `A \| f -> d` | Z |
| | `00 1011 d fffffff` (`0B00..0BFF`) | `dBff` | `XOR f, d` | `A ^ f -> d` | Z |
| | `00 1100 d fffffff` (`0C00..0CFF`) | `dCff` | `ADD f, d` | `A + f -> d` | Z, C |
| | `00 1101 d fffffff` (`0D00..0DFF`) | `dDff` | `SUB f, d` | `f - A -> d` | Z, C |
| | `00 1110 d fffffff` (`0E00..0EFF`) | `dEff` | `RCL f, d` | Rotate left through C | C |
| | `00 1111 d fffffff` (`0F00..0FFF`) | `dFff` | `RCR f, d` | Rotate right through C | C |
| **Literal / Branch** | `01 0000 kkkkkkkk` (`10kk`) | `20kk` | `RETL k` | `k -> A`, `TOS -> PC` | - |
| | `01 0010 kkkkkkkk` (`12kk`) | `28kk` | `MOVL k` | `k -> A` | - |
| | `01 0100 aaaaaaaa` (`14aa`) | `30xx..33xx` | `JNZ a` | `a -> PC[7:0]` if `Z == 0` | - |
| | `01 0101 aaaaaaaa` (`15aa`) | `34xx..37xx` | `JZ a` | `a -> PC[7:0]` if `Z == 1` | - |
| | `01 0110 aaaaaaaa` (`16aa`) | `38xx..3Bxx` | `JNC a` | `a -> PC[7:0]` if `C == 0` | - |
| | `01 0111 aaaaaaaa` (`17aa`) | `3Cxx..3Fxx` | `JC a` | `a -> PC[7:0]` if `C == 1` | - |
| | `01 1001 kkkkkkkk` (`19kk`) | `29kk` | `ANDL k` | `k & A -> A` | Z |
| | `01 1010 kkkkkkkk` (`1Akk`) | `2Akk` | `IORL k` | `k \| A -> A` | Z |
| | `01 1011 kkkkkkkk` (`1Bkk`) | `2Bkk` | `XORL k` | `k ^ A -> A` | Z |
| | `01 1100 kkkkkkkk` (`1Ckk`) | `2Ckk` | `ADDL k` | `k + A -> A` | Z, C |
| | `01 1101 kkkkkkkk` (`1Dkk`) | `2Dkk` | `SUBL k` | `k - A -> A` | Z, C |
| | `01 1110 kkkkkkkk` (`1Ekk`) | `2Ekk` | `CMPLN k` | Compute `k + A` (keep `A`) | Z, C |
| | `01 1111 kkkkkkkk` (`1Fkk`) | `2Fkk` | `CMPL k` | Compute `k - A` (keep `A`) | Z, C |
| **Bit** | `10 00 bbb fffffff` (`2000..23FF`) | `40ff..47ff` | `BC f, b` | `0 -> f[b]` | - |
| | `10 01 bbb fffffff` (`2400..27FF`) | `48ff..4FFF` | `BS f, b` | `1 -> f[b]` | - |
| | `10 10 bbb fffffff` (`2800..2BFF`) | `50ff..57ff` | `BTSC f, b` | Skip next if `f[b] == 0` | - |
| | `10 11 bbb fffffff` (`2C00..2FFF`) | `58ff..5FFF` | `BTSS f, b` | Skip next if `f[b] == 1` | - |
| **Transfer** | `11 0 kkkkkkkkkkk` (`3000..37FF`) | `6kkk` | `JMP k11` | `k11 -> PC` | - |
| | `11 1 kkkkkkkkkkk` (`3800..3FFF`) | `7kkk` | `CALL k11` | `PC + 1 -> TOS`, `k11 -> PC` | - |

---

## 2. Optical Dump Bit-Read Audit

The raw optical extraction in `binary_output/ch340_full_rom_dump.bin` contains **60 single-bit or row-aligned extraction errors** across localized spots of the ROM matrix (cross-checked against control-flow/register consistency and the 2K-word WCH340G SEM dump in PR #2):

1. **Rows 0–3 (`0x009..0x03F`)**: bit 13 dropped (`1 -> 0`) on the top-left edge (`0x009..0x00B`, `0x00E..0x00F`, `0x02A..0x02D`, `0x03F`), plus bit 10 dropped at `0x011` (`0882 -> 0C82`).
2. **Row 35 (`0x233..0x235`)**: bit 2 flipped across three consecutive words (`323D -> 3239`, `12A4 -> 12A0`, `238F -> 238B`).
3. **Row 46 (`0x2E2..0x2EE`)**: bit 12 inverted across 7 words.
4. **Rows 52–53 (`0x340..0x35F`)**: bottom-right half-matrix (bits 6..0) corrupted in the IEEE-1284 nibble reader (`0x34B` `0040 -> 0028`, `0x35C` `00C1 -> 00A9`, etc.; untouched bit planes `b2`/`b0` in Row 52 and `b4`/`b1` in Row 53 match 16/16 against the corrected words).
5. **Rows 61–63 (`0x3DE`, `0x3ED`, `0x3FC`)**: bit 10 dropped (`2BA4 -> 2FA4`) on 3 branches in the descriptor tail (without fixing these, the product strings read `"USB2.0-Peria "` / `"USB2.0-Srintl"` instead of `"USB2.0-Serial"` / `"USB2.0-Print "`).
6. **Isolated single-bit flips**: `0x08D`, `0x137`, `0x168`, `0x243`, `0x2F3` (`MOVA UART_PRE -> MOVA UART_DIV` for the 9600-baud divisor `0xD9`), and `0x335`.

Note: `0x000` is `0x018B` (`CLR INTCON` twice at `0x000`/`0x001`) whereas the 2K SEM dump has `0x018A` (`CLR 0x0A`, likely `PCLATH`). Because the 1K ROM does not require code-page switching, `0x000` is intentionally left unpatched.

After applying these 60 fixes (`python3 ch340_disasm.py --apply-fixes`), **1023 of 1024 words** are reachable from the reset/interrupt vectors (only the trailing word `0x3FF` is unused padding).

---

## 3. Dual-Mode Firmware Summary

At boot (`0x1F9`), the chip samples bonding pin **`PORTC.7`** and configures itself as either:

* **Serial Mode (`PORTC.7 == 1`, CH340, VID `0x1A86`, PID `0x7523`, `"USB2.0-Serial"`)**:
  * Defaults to **9600 8N1** (`UART_DIV=0xD9`, `UART_PRE=0x02`, `UART_LCR=0xC3`, `rx_flush_to=0x0B`).
  * Uses hardware double-buffered ping-pong SRAM banks (`0x40`/`0x60` for EP2 Bulk OUT, `0xC0`/`0xE0` for EP2 Bulk IN) flipped via `UEP2_CTRL`.
  * Reports RX overrun / framing / parity / modem pin-change events over 4-byte EP1 Interrupt IN packets (`[uart_err_flags, PORTA, PORTB, PORTC]`).
  * Exposes raw internal SFR/RAM read/write over CH341 vendor requests `0x95` (`READ_REG`) and `0x9A` (`WRITE_REG`), plus `0xA1` (`SERIAL_INIT`), `0xA4` (`MODEM_CTRL`), and `0x5F` (`READ_VERSION -> 0x30, 0x00`).
* **Printer Mode (`PORTC.7 == 0`, CH340P, VID `0x1A86`, PID `0x7584`, `"USB2.0-Print "`)**:
  * Drives an 8-bit Centronics parallel bus on `PORTB` with `nStrobe#` (`PORTC.1`) and `nInit#` (`PORTC.0`).
  * Implements USB Printer Class 1.1 (`GET_DEVICE_ID`, `GET_PORT_STATUS`, `SOFT_RESET`) and bit-banged **IEEE-1284 Nibble Mode** reverse-channel streaming (`0x30A..0x379`), plus raw 1284 vendor control via request `0x58`.
* **Brown-Out-Safe USB Suspend (`0x2C4..0x2EF`)**:
  * Pushes sentinel `0x59` onto the stack and loads `0xA6` into `A` before executing `SLEEP` (`0x0018`); if either sentinel is corrupted on wake-up, the chip executes a delayed full soft-reset back to `0x000`.

See [`ch340_firmware_reconstructed.c`](ch340_firmware_reconstructed.c) for the complete line-by-line C reconstruction.
