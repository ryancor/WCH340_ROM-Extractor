/*
 * Reconstructed C logic for the WCH CH340 Mask ROM (1024 x 14-bit words)
 *
 * Target binary : binary_output/ch340_full_rom_dump.bin (v2.54, chip version 0x30)
 * Core ISA      : WCH-RISC8A (14-bit predecessor to WCH-RISC8B / CHRISC8B)
 *
 * Overview:
 *   This single 1024-word ROM implements TWO full USB 1.1 devices selected at
 *   boot by hardware bonding pin PORTC.7:
 *     1. USB-to-Serial / UART bridge (CH340,  PID 0x7523, "USB2.0-Serial")
 *     2. USB-to-IEEE-1284 Printer    (CH340P, PID 0x7584, "USB2.0-Print ")
 *
 * Notes:
 *   - Intended as a faithful, readable high-level reconstruction (syntax-clean C11)
 *     rather than buildable firmware for a real toolchain.
 *   - Addresses in comments (e.g. "0x211") refer to 14-bit ROM word addresses
 *     after correcting the 60 optical extraction bit-read errors documented in
 *     ANALYSIS.md and ch340_disasm.py.
 */

#include <stdbool.h>
#include <stdint.h>

/* ==========================================================================
 * 1. Hardware SFRs & Internal SRAM Layout (0x00 .. 0xFF)
 * ========================================================================== */

/* Unified 256-byte addressable space (SFRs 0x00..0x1F, RAM 0x20..0x3F,
 * USB endpoint buffers 0x30..0x3F, 0x40..0x7F, 0xC0..0xFF).
 * CH341_REQ_READ_REG (0x95) and CH341_REQ_WRITE_REG (0x9A) access MEM[]
 * directly via FSR (0x04) / INDF (0x00), which is why host drivers (e.g.
 * Linux drivers/usb/serial/ch341.c) read/write 0x1312, 0x2518, 0x0F2C,
 * 0x2727, and 0x0706. */
static volatile uint8_t MEM[256];

#define STATUS          MEM[0x03]
#define PORTA           MEM[0x05]
#define PORTB           MEM[0x06]
#define PORTC           MEM[0x07]
#define OPT_STRAP       MEM[0x08]
#define INTCON          MEM[0x0B]
#define PIR1            MEM[0x0C]
#define TMR0            MEM[0x0F]
#define UART_PRE        MEM[0x12]
#define UART_DIV        MEM[0x13]
#define TRISA           MEM[0x15]
#define UART_LCR        MEM[0x18]
#define UART_DATA       MEM[0x19]
#define USB_INT_ST      MEM[0x1A]
#define USB_ADDR        MEM[0x1B]
#define UEP0_CTRL       MEM[0x1C]
#define UEP1_CTRL       MEM[0x1D]
#define UEP2_CTRL       MEM[0x1E]
#define USB_LEN         MEM[0x1F]

/* STATUS (0x03) bit masks */
#define ST_UART_ERR     (1U << 1) /* UART parity/receive error */
#define ST_UART_FE      (1U << 3) /* UART framing error */
#define ST_PORTB_MODE0  (1U << 4) /* PORTB driver mode bit 0 */
#define ST_PORTB_MODE1  (1U << 5) /* PORTB driver mode bit 1 (0x20=serial, 0x30=parallel out) */
#define ST_UART_TX_IDLE (1U << 6) /* 1 = UART TX shift register idle */

/* INTCON (0x0B) & PIR1 (0x0C) bit masks */
#define INT_MISC_BIT    (1U << 0)
#define INT_USB_BIT     (1U << 3)
#define INT_MODEM_BIT   (1U << 4)
#define INT_UART_IE_BIT (1U << 5) /* INTCON: UART RX/TX interrupt enable */
#define PIR_UART_TX_BIT (1U << 6) /* PIR1:   UART TX empty interrupt flag */
#define PIR_UART_RX_BIT (1U << 7) /* PIR1:   UART RX ready interrupt flag */
#define INT_GIE_BIT     (1U << 7) /* INTCON: Global interrupt enable */

/* USB_INT_ST (0x1A) bit masks */
#define USB_ST_EVENT_MASK 0x07U   /* bits 2..0: token/endpoint event code */
#define USB_ST_BUS_RESET  (1U << 3)
#define USB_ST_SYNC_OK    (1U << 4) /* EP2 OUT DATA0/DATA1 toggle matched */
#define USB_ST_SUSPEND    (1U << 6)

/* UEP2_CTRL (0x1E) double-buffered ping-pong control bits */
#define EP2_IN_IDLE     (1U << 1) /* 1 = IN ready for CPU to commit; 0 = armed */
#define EP2_OUT_NAK     (1U << 5) /* 1 = both OUT banks full (NAK host) */
#define EP2_IN_BANK_A   (1U << 6) /* 1 = CPU writes 0xC0..0xDF; 0 = 0xE0..0xFF */
#define EP2_OUT_BANK_A  (1U << 7) /* 1 = CPU reads  0x40..0x5F; 0 = 0x60..0x7F */

/* Internal RAM variables (0x20 .. 0x2F) */
#define rx_buf_count    MEM[0x20] /* Buffered UART RX bytes in active EP2 IN bank (0..32) */
#define ep0_req_code    MEM[0x21] /* Active EP0 bRequest (b6=class req, b7=error/idle) */
#define ep0_rem_len     MEM[0x22] /* Remaining descriptor bytes for multi-packet EP0 IN */
#define desc_offset     MEM[0x23] /* Current index into ROM descriptor table (0x37A) */
#define chip_flags      MEM[0x24] /* b7=Serial(1)/Printer(0), b6=FastStrobe, b5=Configured, b3..0=pin expect */
#define mode_ctrl       MEM[0x25] /* Serial: b4=drop bad RX; Printer: b7=1284, b6=nib, b5=DevID, b4=err, b3=fastpoll, b2=printed */
#define uart_err_flags  MEM[0x26] /* EP1 status byte: b1=overrun, b2=parity/err, b3=modem, b6=framing */
#define flow_ctrl_mask  MEM[0x27] /* Hardware flow control mask (e.g. 0x01=CTS#) */

#define ep1_tx_buf      (&MEM[0x28]) /* Serial mode: 4-byte EP1 interrupt packet [0x28..0x2B] */
#define pin_wait_mask   MEM[0x28]    /* Printer mode: wait_pins() PORTA bit mask */
#define prn_read_cnt    MEM[0x29]    /* Printer mode: IEEE-1284 remaining byte count */
#define devid_rem_lo    MEM[0x2A]    /* Printer mode: GET_DEVICE_ID remaining len low */
#define devid_rem_hi    MEM[0x2B]    /* Printer mode: GET_DEVICE_ID remaining len high */

#define rx_flush_to     MEM[0x2C] /* UART RX idle flush timeout threshold (default 0x0B) */
#define tx_buf_idx      MEM[0x2D] /* Read offset within active EP2 OUT bank (0..31) */
#define tx_cur_len      MEM[0x2E] /* Remaining bytes in current EP2 OUT bank */
#define tx_next_len     MEM[0x2F] /* Queued byte count in alternate EP2 OUT bank */

/* Hardware USB endpoint buffers */
typedef struct {
    uint8_t bmRequestType;        /* 0x30 */
    uint8_t bRequest;             /* 0x31 */
    uint8_t wValueL;              /* 0x32 */
    uint8_t wValueH;              /* 0x33 */
    uint8_t wIndexL;              /* 0x34 */
    uint8_t wIndexH;              /* 0x35 */
    uint8_t wLengthL;             /* 0x36 */
    uint8_t wLengthH;             /* 0x37 */
} usb_setup_t;

#define EP0_SETUP       (*(volatile usb_setup_t *)&MEM[0x30])
#define EP0_TX_BUF      (&MEM[0x38]) /* 0x38..0x3F (8 bytes) */
#define EP2_OUT_BUF_A   (&MEM[0x40]) /* 0x40..0x5F (32 bytes) */
#define EP2_OUT_BUF_B   (&MEM[0x60]) /* 0x60..0x7F (32 bytes) */
#define EP2_IN_BUF_A    (&MEM[0xC0]) /* 0xC0..0xDF (32 bytes) */
#define EP2_IN_BUF_B    (&MEM[0xE0]) /* 0xE0..0xFF (32 bytes) */

#define IS_SERIAL_MODE() ((chip_flags & 0x80U) != 0U)
#define IS_CONFIGURED()  ((chip_flags & 0x20U) != 0U)

/* CPU primitives */
extern void hw_sleep_until_usb_wakeup(void); /* WCH-RISC8A 0x0018: SLEEP */
extern void hw_soft_reset_to_0x000(void);    /* WCH-RISC8A 0x3000: JMP 0x000 */

/* Forward declarations */
static void usb_reset(void);
static void usb_ep_buffers_reset(void);
static void serial_init(void);
static void printer_init(void);
static void printer_soft_reset(void);
static void handle_usb_suspend(void);
static void soft_reset_recovery(void);
static bool ieee1284_negotiate(uint8_t ext_req);
static bool ieee1284_terminate(void);
static bool ieee1284_read_bytes(volatile uint8_t *dst, uint8_t count, volatile uint8_t **end_ptr);


/* ==========================================================================
 * 2. ROM USB Descriptor Lookup Table (0x37A .. 0x3FE)
 *    Shared between Serial and Printer modes via dynamic BTSS/BTSC branches
 * ========================================================================== */

static uint8_t read_descriptor_byte(uint8_t idx) /* 0x37A */
{
    bool ser     = IS_SERIAL_MODE();
    bool vid_wch = (OPT_STRAP & (1U << 1)) != 0U; /* 1 -> 0x1A86, 0 -> 0x9986 */
    bool has_str = (OPT_STRAP & (1U << 2)) != 0U; /* 1 -> iProduct=2, 0 -> 0 */

    /* Each descriptor is prefixed by its total length byte (used at 0x079
     * to clamp ep0_rem_len before streaming bytes [idx+1 ..]). */
    const uint8_t table[0x5D] = {
        /* [0x00] Device Descriptor (18 bytes) */
        0x12,
        0x12, 0x01, 0x10, 0x01,
        (uint8_t)(ser ? 0xFF : 0x00), 0x00, 0x00, 0x08,
        0x86, (uint8_t)(vid_wch ? 0x1A : 0x99),
        (uint8_t)(ser ? 0x23 : 0x84), 0x75,
        0x54, 0x02,
        0x00, (uint8_t)(has_str ? 0x02 : 0x00), 0x00, 0x01,

        /* [0x13] Configuration Descriptor (39B Serial / 32B Printer) */
        (uint8_t)(ser ? 0x27 : 0x20),
        0x09, 0x02, (uint8_t)(ser ? 0x27 : 0x20), 0x00,
        0x01, 0x01, 0x00, 0x80, 0x30,
        /* Interface Descriptor */
        0x09, 0x04, 0x00, 0x00,
        (uint8_t)(ser ? 0x03 : 0x02),
        (uint8_t)(ser ? 0xFF : 0x07), 0x01, 0x02, 0x00,
        /* EP2 Bulk IN  (0x82, 32B) */
        0x07, 0x05, 0x82, 0x02, 0x20, 0x00, 0x00,
        /* EP2 Bulk OUT (0x02, 32B) */
        0x07, 0x05, 0x02, 0x02, 0x20, 0x00, 0x00,
        /* EP1 Int IN   (0x81, 8B, 1ms) — omitted in Printer mode by wTotalLength=0x20 */
        0x07, 0x05, 0x81, 0x03, 0x08, 0x00, 0x01,

        /* [0x3B] String Descriptor 0 (LangID = 0x0409 en-US) */
        0x04,
        0x04, 0x03, 0x09, 0x04,

        /* [0x40] String Descriptor 2 ("USB2.0-Serial" / "USB2.0-Print ") */
        0x1C,
        0x1C, 0x03,
        'U', 0, 'S', 0, 'B', 0, '2', 0, '.', 0, '0', 0, '-', 0,
        (uint8_t)(ser ? 'S' : 'P'), 0,
        (uint8_t)(ser ? 'e' : 'r'), 0,
        (uint8_t)(ser ? 'r' : 'i'), 0,
        (uint8_t)(ser ? 'i' : 'n'), 0,
        (uint8_t)(ser ? 'a' : 't'), 0,
        (uint8_t)(ser ? 'l' : ' '), 0,
    };

    return (idx < sizeof(table)) ? table[idx] : 0U;
}


/* ==========================================================================
 * 3. Delay & Hardware Init Subroutines (0x18C .. 0x1F8, 0x2F0 .. 0x309)
 * ========================================================================== */

static void delay_short(void) /* 0x1A0 */
{
    for (volatile uint8_t i = 0x4D; i != 0U; i--) {
        /* ~0x4D * 3 instruction cycles */
    }
}

static void delay_tiny_6cyc(void) /* 0x32A -> 0x34B (JMP + RET pulse delay) */
{
}

static void clear_queues_and_modem_if(void) /* 0x19A */
{
    rx_buf_count   = 0;
    tx_cur_len     = 0;
    tx_next_len    = 0;
    uart_err_flags = 0;
    PIR1          &= (uint8_t)~INT_MODEM_BIT;
}

static void usb_ep_buffers_reset(void) /* 0x196 */
{
    UEP2_CTRL = 0x42; /* EP2 IN idle + Bank A; EP2 OUT ready */
    UEP1_CTRL = 0x1E; /* EP1 INT idle (NAK), DATA0 */
    clear_queues_and_modem_if();
}

static void usb_reset(void) /* 0x18C */
{
    INTCON       &= (uint8_t)~INT_USB_BIT;
    USB_ADDR      = 0x80; /* Enable SIE at device address 0 */
    UEP0_CTRL     = 0x00;
    chip_flags   &= (uint8_t)~0x20U;
    ep0_req_code |= 0x80U;
    usb_ep_buffers_reset();
    PIR1         &= (uint8_t)~INT_USB_BIT;
    INTCON       |= INT_USB_BIT;
}

static void serial_init(void) /* 0x2F0: default 9600-8N1 */
{
    INTCON       &= (uint8_t)~INT_UART_IE_BIT;
    PORTC        &= (uint8_t)~(1U << 0); /* TNOW = 0 */
    UART_DIV      = 0xD9;                /* 9600 baud divisor (0x2F3 fixed 0092->0093) */
    rx_flush_to   = 0x0B;                /* RX idle flush timeout */
    TMR0          = 0;
    UART_PRE      = 0x02;                /* 9600 baud prescaler */
    PORTB         = 0xFF;                /* DTR#/RTS# inactive high */
    STATUS        = 0x20;                /* PORTB serial modem pin mode */
    PIR1         &= (uint8_t)~INT_MODEM_BIT;
    INTCON       |= INT_MODEM_BIT;       /* Enable modem pin-change IRQ */
    PORTA         = 0xC1;                /* TXD=1, ACT#=1 (unconfigured), b7=1 */
    TRISA         = 0xC1;
    UART_LCR      = 0xC3;                /* RX enable + TX enable + 8N1 */

    mode_ctrl      = 0;
    flow_ctrl_mask = 0;
    PIR1          &= (uint8_t)~(PIR_UART_RX_BIT | PIR_UART_TX_BIT);
    INTCON        |= INT_UART_IE_BIT;
    clear_queues_and_modem_if();
}

static void printer_soft_reset(void) /* 0x1EC */
{
    PORTC |= (1U << 1);                  /* nStrobe# = 1 */
    PORTA |= (1U << 6);                  /* nAutoFd# = 1 */
    clear_queues_and_modem_if();

    PORTA |= (1U << 7);                  /* Pulse nSelectIn# */
    delay_short();
    PORTA &= (uint8_t)~(1U << 7);

    /* Assert Centronics nInit# (PORTC.0) low for 256 iterations */
    for (uint16_t i = 0; i < 256U; i++) {
        STATUS = 0;
        PORTC &= (uint8_t)~(1U << 0);
    }
    PORTC |= (1U << 0);                  /* Release nInit# high */
}

static void printer_init(void) /* 0x1E8 */
{
    PORTA     = 0xC0;
    TRISA     = 0xC0;                    /* PORTA.6/7 outputs */
    mode_ctrl = 0;
    printer_soft_reset();
}


/* ==========================================================================
 * 4. IEEE-1284 Nibble Mode Reverse-Channel Engine (0x30A .. 0x379)
 * ========================================================================== */

/* Wait until ((PORTA & mask) == expect) on bits 3..0 with TMR0 timeout.
 * param: high nibble = mask, low nibble = expected state. (0x30B) */
static bool ieee1284_wait_pins(uint8_t param)
{
    uint8_t mask   = (uint8_t)(param >> 4);
    uint8_t expect = (uint8_t)(param & 0x0FU);
    chip_flags     = (uint8_t)((chip_flags & 0xF0U) | expect);
    pin_wait_mask  = mask;
    TMR0           = 0;

    for (;;) {
        if ((((PORTA & mask) ^ expect) & 0x0FU) == 0U)
            return true;
        if ((uint16_t)TMR0 + 0x32U >= 0x100U)
            return false; /* Timeout (~206 timer ticks) */
    }
}

static bool ieee1284_abort(void) /* 0x322 */
{
    PORTC     |= (1U << 1);              /* nStrobe# = 1 */
    mode_ctrl &= (uint8_t)~(1U << 7);    /* Clear 1284 active */
    PORTA     |= (1U << 6);              /* HostBusy = 1 */
    PORTA     &= (uint8_t)~(1U << 7);    /* 1284Active = 0 */
    mode_ctrl &= (uint8_t)~(1U << 6);    /* Clear nibble-in-progress */
    STATUS     = 0;                      /* Tri-state PORTB */
    PORTB      = 0;
    delay_tiny_6cyc();
    return false;
}

/* Negotiate IEEE-1284 mode: ext_req = 0x00 (Nibble) or 0x04 (Device ID). (0x32B) */
static bool ieee1284_negotiate(uint8_t ext_req)
{
    ieee1284_abort();
    PORTB   = ext_req;
    STATUS |= (ST_PORTB_MODE0 | ST_PORTB_MODE1);
    delay_tiny_6cyc();
    PORTA  &= (uint8_t)~(1U << 6);       /* HostBusy = 0 */
    PORTA  |= (1U << 7);                 /* 1284Active = 1 */

    /* Expect nAck=0, PError=1, Select=1, nFault=1 -> mask=0xF, expect=0xB */
    if (!ieee1284_wait_pins(0xFB))
        return ieee1284_abort();

    PORTC &= (uint8_t)~(1U << 1);        /* nStrobe# = 0 */
    delay_tiny_6cyc();
    PORTA |= (1U << 6);                  /* HostBusy = 1 */
    delay_tiny_6cyc();
    PORTC |= (1U << 1);                  /* nStrobe# = 1 */

    if (!ieee1284_wait_pins(0x44))       /* Wait PtrClk (nAck) == 1 */
        return ieee1284_abort();

    STATUS     = 0;
    PORTB      = 0;
    mode_ctrl |= (1U << 7);              /* IEEE-1284 active */
    mode_ctrl &= (uint8_t)~(1U << 4);    /* Clear printer error flag */
    return true;
}

static bool ieee1284_terminate(void) /* 0x341 */
{
    if ((mode_ctrl & (1U << 7)) == 0U)
        return true;
    delay_short();
    ieee1284_abort();
    if (!ieee1284_wait_pins(0x40))       /* Wait PtrClk == 0 */
        return ieee1284_abort();
    PORTA &= (uint8_t)~(1U << 6);        /* HostBusy = 0 */
    if (!ieee1284_wait_pins(0x44))       /* Wait PtrClk == 1 */
        return ieee1284_abort();
    PORTA |= (1U << 6);                  /* HostBusy = 1 */
    return true;
}

/* Read one 4-bit nibble from {nFault, Select, PError, Busy} into (*dst)[7:4]. (0x34C) */
static bool ieee1284_read_nibble(volatile uint8_t *dst)
{
    PORTA &= (uint8_t)~(1U << 6);        /* HostBusy = 0 */
    if (!ieee1284_wait_pins(0x40))       /* Wait PtrClk == 0 */
        return false;

    uint8_t hi = 0;
    if (PORTA & (1U << 0)) hi |= 0x10U;  /* nFault -> bit 0 */
    if (PORTA & (1U << 3)) hi |= 0x20U;  /* Select -> bit 1 */
    if (PORTA & (1U << 1)) hi |= 0x40U;  /* PError -> bit 2 */
    if (PORTA & (1U << 5)) hi |= 0x80U;  /* Busy   -> bit 3 */
    *dst = (uint8_t)((*dst & 0x0FU) | hi);

    PORTA |= (1U << 6);                  /* HostBusy = 1 */
    return ieee1284_wait_pins(0x44);     /* Wait PtrClk == 1 */
}

/* Read up to `count` bytes in IEEE-1284 Nibble Mode into `dst`. (0x35C) */
static bool ieee1284_read_bytes(volatile uint8_t *dst, uint8_t count, volatile uint8_t **end_ptr)
{
    prn_read_cnt = count;
    bool resume = (mode_ctrl & (1U << 6)) != 0U;

    while (prn_read_cnt > 0U) {
        if (!resume) {
            if (PORTA & (1U << 0)) {     /* nDataAvail == 1: probe reverse channel */
                PORTA     &= (uint8_t)~(1U << 6);
                mode_ctrl |= (1U << 6);
                delay_tiny_6cyc();
                goto check_avail;
            }
        } else {
            resume = false;
        check_avail:
            if (PORTA & (1U << 3))       /* Xflag set -> abort */
                return ieee1284_abort();
            if (PORTA & (1U << 0)) {     /* No more data available -> early normal exit */
                *end_ptr = dst;
                return true;
            }
            mode_ctrl &= (uint8_t)~(1U << 6);
            PORTA     |= (1U << 6);
            if (!ieee1284_wait_pins(0x20)) /* Wait Busy == 0 */
                return ieee1284_abort();
        }

        if (!ieee1284_read_nibble(dst))
            return ieee1284_abort();
        *dst = (uint8_t)(*dst >> 4);
        if (!ieee1284_read_nibble(dst))
            return ieee1284_abort();

        dst++;
        prn_read_cnt--;
    }

    *end_ptr = dst;
    return true;
}


/* ==========================================================================
 * 5. USB Suspend (with 0x59 / 0xA6 Brown-Out Sentinels) & Soft Reset (0x2C4)
 * ========================================================================== */

static void soft_reset_recovery(void) /* 0x2E4 */
{
    INTCON    = 0;
    UEP1_CTRL = 0;
    STATUS    = 0;
    TRISA     = 0;

    /* Long disconnect delay (~256 * 256 * 2 * delay_short) before rebooting */
    tx_next_len = 0;
    do {
        do {
            delay_short();
            delay_short();
        } while (--tx_cur_len != 0U);
    } while (--tx_next_len != 0U);

    hw_soft_reset_to_0x000();
}

static void handle_usb_suspend(void) /* 0x2C4 */
{
    if ((PORTA & (1U << 4)) == 0U)
        return;                          /* Hardware suspend disabled */
    if (tx_cur_len != 0U || tx_next_len != 0U)
        return;                          /* Pending TX data */
    if ((STATUS & ST_UART_TX_IDLE) == 0U)
        return;                          /* UART TX still shifting */

    uint8_t saved_intcon = INTCON;
    INTCON &= (uint8_t)~INT_GIE_BIT;
    INTCON  = INT_USB_BIT;               /* Only USB wake-up interrupt enabled */
    if (IS_SERIAL_MODE())
        PORTA |= (1U << 6);              /* Turn off ACT# LED during suspend */

    /* Push sentinels (0x59 on stack, 0xA6 in A) across SLEEP; if VCC sag /
     * brown-out corrupts CPU state during sleep, trigger clean soft reset. */
    volatile uint8_t stack_sentinel = 0x59;
    volatile uint8_t acc_sentinel   = 0xA6;
    hw_sleep_until_usb_wakeup();
    if (acc_sentinel != 0xA6U || stack_sentinel != 0x59U)
        soft_reset_recovery();

    delay_short();
    if (USB_INT_ST & USB_ST_BUS_RESET)
        usb_reset();
    PIR1   = 0;
    INTCON = saved_intcon;
}


/* ==========================================================================
 * 6. Interrupt Vector 1 (0x004): UART RX, UART TX, Modem Pin-Change
 * ========================================================================== */

static void ep1_try_send_status(void) /* 0x17B */
{
    if ((UEP1_CTRL & (1U << 3)) == 0U)
        return; /* EP1 IN busy; keep flags accumulated in uart_err_flags */

    ep1_tx_buf[0]  = uart_err_flags;
    uart_err_flags = 0;
    ep1_tx_buf[1]  = PORTA;
    ep1_tx_buf[2]  = PORTB;
    ep1_tx_buf[3]  = PORTC;
    UEP1_CTRL      = (uint8_t)((UEP1_CTRL & 0x50U) | 0x14U); /* Arm 4-byte EP1 IN */
}

void isr_peripheral_0x004(void) /* 0x004 */
{
    /* ---- 1. UART RX Ready (0x131) ---- */
    if (PIR1 & PIR_UART_RX_BIT) {
        PIR1 &= (uint8_t)~PIR_UART_RX_BIT;

        if (rx_buf_count >= 32U) {
            if ((UEP2_CTRL & EP2_IN_IDLE) == 0U) {
                uart_err_flags |= (1U << 1); /* RX buffer overrun */
                ep1_try_send_status();
                return;
            }
            USB_LEN      = rx_buf_count;
            UEP2_CTRL   ^= (EP2_IN_BANK_A | EP2_IN_IDLE);
            rx_buf_count = 0;
        }

        volatile uint8_t *in_buf = (UEP2_CTRL & EP2_IN_BANK_A) ? EP2_IN_BUF_A : EP2_IN_BUF_B;
        in_buf[rx_buf_count] = UART_DATA;

        if (STATUS & (ST_UART_FE | ST_UART_ERR)) {
            uart_err_flags |= (1U << 2);
            if (STATUS & ST_UART_FE)
                uart_err_flags |= (1U << 6);
            if (mode_ctrl & (1U << 4)) {
                ep1_try_send_status();
                return;
            }
        }

        TMR0 = 0;
        rx_buf_count++;

        if (rx_buf_count >= 32U && (UEP2_CTRL & EP2_IN_IDLE)) {
            USB_LEN      = rx_buf_count;
            UEP2_CTRL   ^= (EP2_IN_BANK_A | EP2_IN_IDLE);
            rx_buf_count = 0;
        }
        return;
    }

    /* ---- 2. UART TX Buffer Empty (0x15A) ---- */
    if (PIR1 & PIR_UART_TX_BIT) {
        PIR1 &= (uint8_t)~PIR_UART_TX_BIT;

        if (tx_cur_len == 0U) {
            tx_buf_idx = 0;
            if (tx_next_len == 0U) {
                if (UEP2_CTRL & EP2_OUT_NAK)
                    UEP2_CTRL ^= (EP2_OUT_BANK_A | EP2_OUT_NAK);
                return;
            }
            tx_cur_len  = tx_next_len;
            tx_next_len = 0;
            UEP2_CTRL  ^= (EP2_OUT_BANK_A | EP2_OUT_NAK);
        }

        if ((flow_ctrl_mask & PORTB) != 0U)
            return; /* Paused by hardware flow control (CTS#) */

        volatile uint8_t *out_buf = (UEP2_CTRL & EP2_OUT_BANK_A) ? EP2_OUT_BUF_A : EP2_OUT_BUF_B;
        UART_DATA = out_buf[tx_buf_idx];
        tx_cur_len--;
        tx_buf_idx++;
        return;
    }

    /* ---- 3. PORTB Modem Input Pin-Change (0x177) ---- */
    if (PIR1 & INT_MODEM_BIT) {
        PORTB = PORTB;                   /* Latch current inputs to clear mismatch */
        uart_err_flags |= (1U << 3);     /* Modem status changed */
        PIR1 &= (uint8_t)~INT_MODEM_BIT;
        ep1_try_send_status();
        return;
    }

    /* ---- 4. Misc fallback (0x12E) ---- */
    INTCON &= (uint8_t)~INT_MISC_BIT;
}


/* ==========================================================================
 * 7. Interrupt Vector 2 (0x00C): USB SIE Events (EP0 / EP1 / EP2)
 * ========================================================================== */

static void ep0_arm_tx(uint8_t len) /* 0x08E */
{
    UEP0_CTRL = (uint8_t)((UEP0_CTRL & 0xF0U) | (len & 0x0FU));
}

static void ep0_stall(void) /* 0x03D */
{
    UEP0_CTRL    |= 0x3FU;
    ep0_req_code |= 0x80U;
}

static void ep0_send_next_desc_chunk(void) /* 0x081 */
{
    uint8_t n = 0;
    while (n < 8U && ep0_rem_len > 0U) {
        ep0_rem_len--;
        desc_offset++;
        EP0_TX_BUF[n++] = (desc_offset < 0x5EU) ? read_descriptor_byte(desc_offset) : 0U;
    }
    ep0_arm_tx(n);
}

static void ep0_stream_device_id(volatile uint8_t *dst, uint8_t max_chunk) /* 0x1D6 */
{
    uint8_t to_read = max_chunk;
    if (devid_rem_hi == 0U && devid_rem_lo < max_chunk) {
        to_read      = devid_rem_lo;
        devid_rem_lo = 0;
    } else {
        if (devid_rem_lo < max_chunk)
            devid_rem_hi--;
        devid_rem_lo = (uint8_t)(devid_rem_lo - max_chunk);
    }

    if (to_read == 0U) {
        ep0_arm_tx((uint8_t)(dst - EP0_TX_BUF));
        return;
    }

    volatile uint8_t *end = dst;
    ieee1284_read_bytes(dst, to_read, &end);
    mode_ctrl |= (1U << 5);              /* Multi-packet GET_DEVICE_ID active */
    TMR0       = 0;
    ep0_arm_tx((uint8_t)(end - EP0_TX_BUF));
}

static void handle_ep0_setup(void) /* 0x019 */
{
    UEP0_CTRL = 0xC0;
    if (USB_LEN != 8U) {
        ep0_stall();
        return;
    }

    ep0_rem_len  = (EP0_SETUP.wLengthH != 0U || (EP0_SETUP.wLengthL & 0x80U))
                   ? 0x7FU : EP0_SETUP.wLengthL;
    ep0_req_code = EP0_SETUP.bRequest;

    uint8_t req_type = EP0_SETUP.bmRequestType;
    uint8_t req      = EP0_SETUP.bRequest;

    /* ---- A. Vendor Requests (CH340 / CH341 protocol, 0x099) ---- */
    if (req_type & 0x40U) {
        switch (req) {
        case 0x95: /* CH341_REQ_READ_REG (0x0A8) */
            EP0_TX_BUF[0] = MEM[EP0_SETUP.wValueL];
            EP0_TX_BUF[1] = MEM[EP0_SETUP.wValueH];
            if (!IS_SERIAL_MODE() && EP0_SETUP.wValueH == 0x2BU) {
                EP0_TX_BUF[0] = tx_cur_len;
                EP0_TX_BUF[1] = tx_next_len;
            }
            ep0_arm_tx(2);
            return;

        case 0x9A: /* CH341_REQ_WRITE_REG (0x0BC) */
            MEM[EP0_SETUP.wValueL] = EP0_SETUP.wIndexL;
            MEM[EP0_SETUP.wValueH] = EP0_SETUP.wIndexH;
            ep0_arm_tx(0);
            return;

        case 0xA4: /* CH341_REQ_MODEM_CTRL (0x0E5) */
            PORTB = (uint8_t)((PORTB & 0x0FU) | (EP0_SETUP.wValueL & 0xF0U));
            ep0_arm_tx(0);
            return;

        case 0xA1: /* CH341_REQ_SERIAL_INIT (0x0C5) */
            serial_init();
            if (EP0_SETUP.wValueL & (1U << 7)) UART_LCR    = EP0_SETUP.wValueH;
            if (EP0_SETUP.wValueL & (1U << 2)) UART_PRE    = (uint8_t)(EP0_SETUP.wIndexL & 0x07U);
            if (EP0_SETUP.wValueL & (1U << 3)) UART_DIV    = EP0_SETUP.wIndexH;
            if (EP0_SETUP.wValueL & (1U << 4)) rx_flush_to = (uint8_t)(EP0_SETUP.wIndexL & 0xF8U);
            ep0_arm_tx(0);
            return;

        case 0x58: /* Raw IEEE-1284 Vendor Control (0x0D5) */
            if (EP0_SETUP.wIndexH == 0U) {
                if (!ieee1284_terminate()) ep0_stall();
                else ep0_arm_tx(0);
            } else if (EP0_SETUP.wIndexH == 1U) {
                if (!ieee1284_negotiate(EP0_SETUP.wIndexL)) ep0_stall();
                else ep0_arm_tx(0);
            } else if (EP0_SETUP.wIndexH == 2U) {
                volatile uint8_t *end = EP0_TX_BUF;
                if (!ieee1284_read_bytes(EP0_TX_BUF, EP0_SETUP.wIndexL, &end))
                    ep0_stall();
                else
                    ep0_arm_tx((uint8_t)(end - EP0_TX_BUF));
            } else {
                ep0_stall();
            }
            return;

        case 0x5F: /* CH341_REQ_READ_VERSION (0x0A5) */
            EP0_TX_BUF[0] = 0x30;
            EP0_TX_BUF[1] = 0x00;
            ep0_arm_tx(2);
            return;

        default:
            ep0_stall();
            return;
        }
    }

    /* ---- B. Class Requests (USB Printer Class 1.1, 0x1A4) ---- */
    if (req_type & 0x20U) {
        ep0_req_code |= 0x40U;
        switch (req) {
        case 0x00: { /* GET_DEVICE_ID (0x1B8) */
            if (((PORTA & 0x2FU) != 0x2FU) || ((PORTA & (1U << 0)) == 0U))
                mode_ctrl |= (1U << 4);
            bool ok = ieee1284_negotiate(0x04); /* IEEE-1284 Device ID Nibble Mode */
            mode_ctrl &= (uint8_t)~((1U << 5) | (1U << 3) | (1U << 2));
            if (!ok) {
                EP0_TX_BUF[0] = 0; EP0_TX_BUF[1] = 0;
                ep0_arm_tx(2);
                return;
            }
            volatile uint8_t *end = EP0_TX_BUF;
            if (!ieee1284_read_bytes(EP0_TX_BUF, 2, &end)) {
                EP0_TX_BUF[0] = 0; EP0_TX_BUF[1] = 0;
                ep0_arm_tx(2);
                return;
            }
            uint8_t hi = (EP0_TX_BUF[0] >= 4U) ? 3U : EP0_TX_BUF[0];
            uint16_t total = (uint16_t)(((uint16_t)hi << 8) | EP0_TX_BUF[1]);
            if (total <= 2U) {
                ep0_arm_tx(2);
                return;
            }
            uint16_t rem = (uint16_t)(total - 2U);
            devid_rem_hi = (uint8_t)(rem >> 8);
            devid_rem_lo = (uint8_t)(rem & 0xFFU);
            if (OPT_STRAP & (1U << 4))
                chip_flags |= (1U << 6);
            ep0_stream_device_id(&EP0_TX_BUF[2], 6);
            return;
        }

        case 0x01: { /* GET_PORT_STATUS (0x1AC) */
            uint8_t st = 0;
            if (PORTA & (1U << 0)) st |= (1U << 3); /* Not Error */
            if (PORTA & (1U << 3)) st |= (1U << 4); /* Selected */
            if (PORTA & (1U << 1)) st |= (1U << 5); /* Paper Empty */
            EP0_TX_BUF[0] = st;
            ep0_arm_tx(1);
            return;
        }

        case 0x02: /* SOFT_RESET (0x1B4) */
            UEP2_CTRL = 0x42;
            printer_soft_reset();
            ep0_arm_tx(0);
            return;

        default:
            ep0_stall();
            return;
        }
    }

    /* ---- C. Standard USB Device Requests (0x031 .. 0x03C) ---- */
    switch (req) {
    case 0: /* GET_STATUS (0x06A) */
        EP0_TX_BUF[0] = 0;
        EP0_TX_BUF[1] = 0;
        ep0_arm_tx(2);
        return;

    case 1: /* CLEAR_FEATURE (0x043) */
        if ((req_type & 0x1FU) == 2U && EP0_SETUP.wValueL == 0U) {
            if (EP0_SETUP.wIndexL == 0x82U) {
                UEP2_CTRL    = (uint8_t)((UEP2_CTRL & 0xBCU) | 0x42U);
                rx_buf_count = 0;
            } else if (EP0_SETUP.wIndexL == 0x02U) {
                UEP2_CTRL  &= 0x4FU;
                tx_cur_len  = 0;
                tx_next_len = 0;
            } else if (EP0_SETUP.wIndexL == 0x81U) {
                UEP1_CTRL   = 0x1E;
            }
        }
        ep0_arm_tx(0);
        return;

    case 5: /* SET_ADDRESS (0x05D): applied on EP0 IN status completion */
        ep0_arm_tx(0);
        return;

    case 6: { /* GET_DESCRIPTOR (0x06F) */
        if (EP0_SETUP.wValueH == 1U)      desc_offset = 0x00;
        else if (EP0_SETUP.wValueH == 2U) desc_offset = 0x13;
        else if (EP0_SETUP.wValueH == 3U) desc_offset = (EP0_SETUP.wValueL == 0U) ? 0x3B : 0x40;
        else { ep0_stall(); return; }

        uint8_t dlen = read_descriptor_byte(desc_offset);
        if (ep0_rem_len > dlen)
            ep0_rem_len = dlen;
        ep0_send_next_desc_chunk();
        return;
    }

    case 8: /* GET_CONFIGURATION (0x05E) */
        EP0_TX_BUF[0] = IS_CONFIGURED() ? 1U : 0U;
        ep0_arm_tx(1);
        return;

    case 9: /* SET_CONFIGURATION (0x062) */
        if (EP0_SETUP.wValueL != 0U) chip_flags |= 0x20U;
        else                         chip_flags &= (uint8_t)~0x20U;
        usb_ep_buffers_reset();
        if (!IS_SERIAL_MODE())
            printer_soft_reset();
        ep0_arm_tx(0);
        return;

    case 10: /* GET_INTERFACE (0x06C) */
        EP0_TX_BUF[0] = 0;
        ep0_arm_tx(1);
        return;

    case 11: /* SET_INTERFACE (0x040) */
        ep0_arm_tx(0);
        return;

    default:
        ep0_stall();
        return;
    }
}

void isr_usb_0x00C(void) /* 0x00C */
{
    uint8_t st = USB_INT_ST;

    if (st & USB_ST_BUS_RESET) {
        usb_reset();
        PIR1 &= (uint8_t)~INT_USB_BIT;
        return;
    }

    switch (st & USB_ST_EVENT_MASK) {
    case 0: /* EP0 OUT (0x102) */
        if (ep0_req_code == 0x40U)
            ieee1284_terminate();
        UEP0_CTRL &= 0x4FU;
        break;

    case 2: /* EP2 Bulk OUT (0x113) */
        if (st & USB_ST_SYNC_OK) {
            if (tx_cur_len == 0U) {
                tx_buf_idx = 0;
                if (tx_next_len == 0U) {
                    tx_cur_len = USB_LEN;
                    UEP2_CTRL ^= EP2_OUT_BANK_A;
                } else {
                    tx_cur_len  = tx_next_len;
                    tx_next_len = USB_LEN;
                    UEP2_CTRL  |= EP2_OUT_NAK;
                }
            } else {
                tx_next_len = USB_LEN;
                UEP2_CTRL  |= EP2_OUT_NAK;
            }
        }
        break;

    case 4: /* EP0 IN (0x0EE) */
        UEP0_CTRL ^= 0x40U;
        if (ep0_req_code == 6U) {
            ep0_send_next_desc_chunk();
        } else if ((mode_ctrl & (1U << 5)) && ep0_req_code == 0x40U) {
            ep0_stream_device_id(EP0_TX_BUF, 8);
        } else {
            if (ep0_req_code == 5U)
                USB_ADDR = (uint8_t)(0x80U | EP0_SETUP.wValueL);
            UEP0_CTRL &= 0xB0U;
        }
        break;

    case 5: /* EP1 Int IN (0x10A) */
        UEP1_CTRL = (UEP1_CTRL & 0x40U) ? 0x1EU : 0x5EU;
        PIR1     &= (uint8_t)~INT_USB_BIT;
        if (uart_err_flags != 0U)
            ep1_try_send_status();
        return;

    case 6: /* EP2 Bulk IN (0x128) */
        UEP2_CTRL |= EP2_IN_IDLE;
        break;

    case 7: /* EP0 SETUP (0x019) */
        handle_ep0_setup();
        break;

    default:
        break;
    }

    PIR1 &= (uint8_t)~INT_USB_BIT;
}


/* ==========================================================================
 * 8. Reset Entry & Dual-Mode Main Loops (0x000 -> 0x1F9 .. 0x2C3)
 * ========================================================================== */

void main_reset_0x000(void)
{
    INTCON = 0; STATUS = 0;
    TRISA = 0; PORTA = 0; PORTC = 0x0A;
    PORTB = 0; OPT_STRAP = 0;
    UEP1_CTRL = 0; UART_LCR = 0; UART_PRE = 0;
    PIR1 = 0; chip_flags = 0;
    PORTC = 0x0A;
    delay_short();

    bool is_serial = (PORTC & (1U << 7)) != 0U;
    PORTC |= (1U << 2); /* Enable USB D+ pull-up */

    /* ---- Mode 1: USB-to-Serial / UART Bridge (CH340, 0x20D .. 0x246) ---- */
    if (is_serial) {
        chip_flags |= 0x80U;
        serial_init();
        usb_reset();
        INTCON |= INT_GIE_BIT;

        for (;;) { /* 0x211 */
            PORTA ^= (1U << 7);
            if (IS_CONFIGURED()) PORTA &= (uint8_t)~(1U << 6);
            else                 PORTA |= (1U << 6);

            /* Flush partial UART RX packet after idle timeout (0x217..0x22B) */
            if ((UEP2_CTRL & EP2_IN_IDLE) && rx_buf_count != 0U) {
                if (TMR0 != 0U && TMR0 > rx_flush_to) {
                    INTCON &= (uint8_t)~INT_GIE_BIT;
                    if ((UEP2_CTRL & EP2_IN_IDLE) && rx_buf_count != 0U) {
                        USB_LEN      = rx_buf_count;
                        UEP2_CTRL   ^= (EP2_IN_BANK_A | EP2_IN_IDLE);
                        rx_buf_count = 0;
                    }
                    INTCON |= INT_GIE_BIT;
                    TMR0    = 0;
                }
            }

            /* Kick UART TX engine or enter USB Suspend when idle (0x22C..0x246) */
            if ((STATUS & ST_UART_TX_IDLE) == 0U) continue;
            uint8_t pending = tx_cur_len;
            if ((STATUS & ST_UART_TX_IDLE) == 0U) continue;

            if (pending == 0U) {
                if (UEP2_CTRL & EP2_OUT_NAK) {
                    INTCON &= (uint8_t)~INT_GIE_BIT;
                    if (UEP2_CTRL & EP2_OUT_NAK)
                        UEP2_CTRL ^= (EP2_OUT_BANK_A | EP2_OUT_NAK);
                    INTCON |= INT_GIE_BIT;
                }
                if ((STATUS & ST_UART_TX_IDLE) == 0U) continue;
                PORTC &= (uint8_t)~(1U << 0); /* TNOW = 0 */
                if (USB_INT_ST & USB_ST_SUSPEND)
                    handle_usb_suspend();
            } else {
                if ((flow_ctrl_mask & PORTB) != 0U) {
                    if ((STATUS & ST_UART_TX_IDLE) == 0U) continue;
                    PORTC &= (uint8_t)~(1U << 0);
                    if (USB_INT_ST & USB_ST_SUSPEND)
                        handle_usb_suspend();
                } else {
                    if ((STATUS & ST_UART_TX_IDLE) == 0U) continue;
                    PORTC |= (1U << 0);        /* TNOW = 1 */
                    PIR1  |= PIR_UART_TX_BIT;  /* Software-trigger UART TX ISR */
                }
            }
        }
    }

    /* ---- Mode 2: USB-to-IEEE-1284 Parallel Printer (CH340P, 0x247 .. 0x2C3) ---- */
    printer_init();
    if ((PORTC & (1U << 7)) == 0U)
        PORTC &= (uint8_t)~(1U << 3);
    usb_reset();
    INTCON |= INT_GIE_BIT;

    for (;;) { /* 0x24C */
        INTCON &= (uint8_t)~INT_GIE_BIT;
        if (tx_cur_len == 0U) {
            tx_buf_idx = 0;
            if (tx_next_len == 0U) {
                if (UEP2_CTRL & EP2_OUT_NAK)
                    UEP2_CTRL ^= (EP2_OUT_BANK_A | EP2_OUT_NAK);
                INTCON |= INT_GIE_BIT;
                STATUS  = 0;

                if (USB_INT_ST & USB_ST_SUSPEND)
                    handle_usb_suspend();

                uint8_t thr = ((PORTC & (1U << 6)) == 0U) ? 0x00U
                            : ((mode_ctrl & (1U << 3)) ? 0xF0U : 0x44U);
                if ((uint16_t)TMR0 + thr >= 0x100U) {
                    /* Printer came back online after error -> soft-reset to re-enumerate USB */
                    if (((PORTA & (1U << 1)) == 0U) && (mode_ctrl & (1U << 4))) {
                        if ((PORTA & 0x2FU) == 0x0DU)
                            soft_reset_recovery();
                        TMR0 = 0;
                        continue;
                    }

                    /* Poll IEEE-1284 Nibble Mode reverse channel into EP2 Bulk IN */
                    if (((mode_ctrl & (1U << 5)) == 0U) &&
                        (mode_ctrl & (1U << 2)) &&
                        (UEP2_CTRL & EP2_IN_IDLE)) {
                        INTCON &= (uint8_t)~INT_GIE_BIT;
                        bool ok = (mode_ctrl & (1U << 7)) ? true : ieee1284_negotiate(0x00);
                        if (ok) {
                            volatile uint8_t *in_buf =
                                (UEP2_CTRL & EP2_IN_BANK_A) ? EP2_IN_BUF_A : EP2_IN_BUF_B;
                            volatile uint8_t *end = in_buf;
                            if (ieee1284_read_bytes(in_buf, 32, &end)) {
                                uint8_t got = (uint8_t)(end - in_buf);
                                if (got > 0U) {
                                    USB_LEN    = got;
                                    UEP2_CTRL ^= (EP2_IN_BANK_A | EP2_IN_IDLE);
                                    mode_ctrl |= (1U << 3);
                                    if (got == 32U) {
                                        INTCON |= INT_GIE_BIT;
                                        continue;
                                    }
                                }
                            }
                        }
                        ieee1284_terminate();
                        INTCON |= INT_GIE_BIT;
                    }
                    TMR0 = 0;
                }
                continue;
            }
            tx_cur_len  = tx_next_len;
            tx_next_len = 0;
            UEP2_CTRL  ^= (EP2_OUT_BANK_A | EP2_OUT_NAK);
        }
        INTCON |= INT_GIE_BIT;

        if (mode_ctrl & (1U << 7)) {
            INTCON &= (uint8_t)~INT_GIE_BIT;
            ieee1284_terminate();
            INTCON |= INT_GIE_BIT;
            TMR0    = 0;
            continue;
        }

        /* Forward Centronics parallel print loop (0x25B .. 0x286) */
        volatile uint8_t *out_buf = (UEP2_CTRL & EP2_OUT_BANK_A) ? EP2_OUT_BUF_A : EP2_OUT_BUF_B;
        STATUS |= (ST_PORTB_MODE0 | ST_PORTB_MODE1);
        PORTA   = 0x40;

        while (tx_cur_len > 0U) {
            if (PORTA & (1U << 5)) {     /* Printer BUSY */
                uint8_t wait = 60;
                while (wait > 0U && (PORTA & (1U << 5)))
                    wait--;
                if (wait == 0U)
                    break;
            }

            PORTB = out_buf[tx_buf_idx++];

            if ((chip_flags & (1U << 6)) == 0U) {
                delay_tiny_6cyc();
                PORTC &= (uint8_t)~(1U << 1); /* nStrobe# = 0 */
                delay_tiny_6cyc();
                if ((PORTA & (1U << 5)) == 0U) delay_tiny_6cyc();
                if ((PORTA & (1U << 5)) == 0U) delay_tiny_6cyc();
                PORTC |= (1U << 1);           /* nStrobe# = 1 */
                delay_tiny_6cyc();
            } else {
                uint8_t w = 0;
                bool timeout = false;
                do {
                    PORTC &= (uint8_t)~(1U << 1);
                    if (--w == 0U) {
                        timeout = true;
                        break;
                    }
                } while ((PORTA & (1U << 5)) == 0U);
                PORTC |= (1U << 1);
                if (timeout) {
                    tx_cur_len--;
                    break;
                }
            }

            tx_cur_len--;
        }

        if (tx_cur_len == 0U) {
            mode_ctrl &= (uint8_t)~(1U << 4);
            mode_ctrl |= (1U << 2);
        }
        TMR0 = 0;
    }
}
