import idaapi
from idaapi import *

# For IDA Version 7+ (Python 3)
from ida_bytes import *
from ida_ua import *
from ida_idp import *
from ida_auto import *
from ida_nalt import *
from ida_funcs import *
from ida_lines import *
from ida_problems import *
from ida_offset import *
from ida_segment import *
from ida_name import *
from ida_netnode import *
from ida_xref import *
from ida_idaapi import *


# ----------------------------------------------------------------------
# Auxiliary bit manipulation functions
#

def BITS(val, high, low):
    """Extract bitfield occupying bits high..low from val (inclusive, 0-based)."""
    return (val >> low) & ((1 << (high - low + 1)) - 1)


def BIT(val, bit):
    """Extract one bit."""
    return (val >> bit) & 1


def SIGNEXT(x, b):
    """Sign-extend b low bits in x."""
    m = 1 << (b - 1)
    x = x & ((1 << b) - 1)
    return (x ^ m) - m


def read_code_word(ea):
    """Read a 16-bit code word (compatible with IDA 7/8/9)."""
    if 'get_wide_word' in globals():
        return get_wide_word(ea)
    return get_16bit(ea)


# ----------------------------------------------------------------------
# WCH-RISC8A (CH340) Special Function Register names (0x00..0x1F)
#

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

# Global pointer index
GP_IDX = 1


# ----------------------------------------------------------------------
# WCH-RISC8A (14-bit) CH340 processor module class
#

class ch340_processor_t(idaapi.processor_t):
    # IDP id (Numbers above 0x8000 are reserved for third-party modules)
    id = 0x8000 + 340

    # Processor features
    flag = PR_ASSEMBLE | PR_SEGS | PRN_HEX | PR_RNAMESOK

    # Number of bits in a byte for code segments (16-bit container per 14-bit word)
    cnbits = 16

    # Number of bits in a byte for non-code segments
    dnbits = 8

    # Short processor names (< 9 chars)
    psnames = ['ch340']

    # Long processor names
    plnames = ['WCH-RISC8A / CH340 (14-bit, little endian)']

    # Size of a segment register in bytes
    segreg_size = 0

    # icode of the first instruction
    instruc_start = 0

    real_width = (0, 7, 15, 0)

    assembler = {
        'flag': ASH_HEXF3 | ASD_DECF0 | AS_UNEQU | AS_COLON | ASB_BINF0 | AS_N2CHR,
        'uflag': 0,
        'name': "WCH-RISC8A (little endian)",
        'header': [".WCH_RISC8A"],
        'origin': "ORG",
        'end': "END",
        'cmnt': ";",
        'ascsep': "\"",
        'accsep': "'",
        'esccodes': "\"'",
        'a_ascii': ".ascii",
        'a_byte': "DB",
        'a_word': "DW",
        'a_dword': ".dword",
        'a_float': ".float",
        'a_double': ".double",
        'a_dups': "#d dup(#v)",
        'a_bss': "%s dup ?",
        'a_equ': "EQU",
        'a_seg': "seg",
        'a_curip': "$",
        'a_public': "public",
        'a_weak': ".weak",
        'a_extrn': "extrn",
        'a_comdef': "",
        'a_align': ".align",
        'lbrace': "(",
        'rbrace': ")",
        'a_mod': "%",
        'a_band': "&",
        'a_bor': "|",
        'a_xor': "^",
        'a_bnot': "~",
        'a_shl': "<<",
        'a_shr': ">>",
        'a_sizeof_fmt': ".size %s",
        'flag2': 0,
        'cmnt2': "",
        'low8': "",
        'high8': "",
        'low16': "%lo",
        'high16': "%hi",
        'a_include_fmt': "INCLUDE %s",
        'a_vstruc_fmt': "",
        'a_3byte': "",
        'a_rva': "rva",
    }

    FL_SIGNED = 0x01

    GlobalPointerNode = None
    GlobalPointer = BADADDR

    def notify_get_autocmt(self, insn):
        if insn.itype == self.itype_cmpln:
            eq_val = (256 - insn.Op1.value) & 0xFF
            return "Compare A == 0x%02X (Z=1 if eq, C=1 if A >= 0x%02X)" % (eq_val, eq_val)
        if 'cmt' in self.instruc[insn.itype]:
            return self.instruc[insn.itype]['cmt']
        return None

    def can_have_type(self, op):
        return op.type != o_reg

    # ------------------------------------------------------------------
    # Global pointer manipulations
    #

    def notify_init(self, idp_file):
        self.GlobalPointerNode = idaapi.netnode("$ Global Pointer", 0, True)
        return 1

    def notify_oldfile(self, filename):
        self.GlobalPointer = self.GlobalPointerNode.altval(GP_IDX)

    def notify_savebase(self):
        self.GlobalPointerNode.altset(GP_IDX, self.GlobalPointer)

    # ------------------------------------------------------------------
    # Output formatting
    #

    def notify_out_operand(self, ctx, op):
        optype = op.type
        signed_flag = OOF_SIGNED if (op.specflag1 & self.FL_SIGNED) != 0 else 0

        if optype == o_near:
            r = ctx.out_name_expr(op, op.addr, BADADDR)
            if not r:
                ctx.out_tagon(COLOR_ERROR)
                ctx.out_btoa(op.addr, 16)
                ctx.out_tagoff(COLOR_ERROR)
                remember_problem(PR_NONAME, ctx.insn.ea)
        elif optype == o_mem:
            sfr = SFR_NAMES.get(op.addr)
            if sfr is not None:
                ctx.out_register(sfr)
            else:
                ctx.out_tagon(COLOR_NUMBER)
                ctx.out_line("0x%02X" % op.addr)
                ctx.out_tagoff(COLOR_NUMBER)
        elif optype == o_reg:
            ctx.out_register(self.reg_names[op.reg])
        elif optype == o_imm:
            ctx.out_symbol('#')
            ctx.out_value(op, OOFW_IMM | OOFW_8 | signed_flag)
        return True

    def out_mnem(self, ctx):
        ctx.out_mnem(10, "")

    def notify_out_insn(self, ctx):
        ctx.out_mnemonic()
        if ctx.insn.Op1.type != o_void:
            ctx.out_one_operand(0)
        for i in range(1, 4):
            if ctx.insn[i].type == o_void:
                break
            ctx.out_symbol(',')
            ctx.out_char(' ')
            ctx.out_one_operand(i)
        ctx.set_gen_cmt()
        ctx.flush_outbuf()

    # ------------------------------------------------------------------
    # Emulator & cross-references
    #

    def handle_operand(self, insn, op, is_read):
        if op.type == o_near:
            if insn.get_canon_feature() & CF_CALL:
                xref_type = fl_CN
            else:
                xref_type = fl_JN
            insn.add_cref(op.addr, op.offb, xref_type)

    def notify_emu(self, insn):
        feature = insn.get_canon_feature()
        if feature & CF_USE1:
            self.handle_operand(insn, insn.Op1, True)
        if feature & CF_CHG1:
            self.handle_operand(insn, insn.Op1, False)
        if feature & CF_USE2:
            self.handle_operand(insn, insn.Op2, True)
        if feature & CF_CHG2:
            self.handle_operand(insn, insn.Op2, False)

        # Computed jump via ADD PCL, F (jump tables / ROM lookup tables)
        if (insn.itype == self.itype_add and
                insn.Op1.type == o_mem and insn.Op1.addr == 0x02 and
                insn.Op2.type == o_reg and insn.Op2.reg == self.ireg_F):
            remember_problem(PR_JUMP, insn.ea)

        # Skip instructions can jump over insn.ea + 1 (even if +1 has CF_STOP)
        if insn.itype in self.skip_itypes:
            add_cref(insn.ea, insn.ea + 2, fl_JN)

        if (feature & CF_STOP) == 0:
            add_cref(insn.ea, insn.ea + insn.size, fl_F)

        return 1

    # ------------------------------------------------------------------
    # WCH-RISC8A (14-bit) instruction decoder
    #

    def notify_ana(self, insn):
        code = read_code_word(insn.ea)
        if code & 0xC000:
            return 0  # WCH-RISC8A instructions are strictly 14 bits wide

        insn.size = 1
        top2 = BITS(code, 13, 12)

        # 1. Transfer class: 11 o kkkkkkkkkkk (JMP / CALL)
        if top2 == 0b11:
            insn.itype = self.itype_call if BIT(code, 11) else self.itype_jmp
            insn.Op1.type = o_near
            insn.Op1.addr = BITS(code, 10, 0)
            return insn.size

        # 2. Bit-oriented class: 10 oo bbb fffffff (BC / BS / BTSC / BTSS)
        if top2 == 0b10:
            sub = BITS(code, 11, 10)
            insn.itype = self.bit_itypes[sub]
            insn.Op1.type = o_mem
            insn.Op1.dtype = dt_byte
            insn.Op1.addr = BITS(code, 6, 0)
            insn.Op2.type = o_imm
            insn.Op2.dtype = dt_byte
            insn.Op2.value = BITS(code, 9, 7)
            return insn.size

        # 3. Constant & page-relative branch class: 01 xxxx kkkkkkkk
        if top2 == 0b01:
            sub = BITS(code, 11, 8)
            k = BITS(code, 7, 0)
            if sub in self.branch_itypes:
                insn.itype = self.branch_itypes[sub]
                insn.Op1.type = o_near
                insn.Op1.addr = (insn.ea & 0x700) | k
                return insn.size
            if sub in self.lit_itypes:
                insn.itype = self.lit_itypes[sub]
                insn.Op1.type = o_imm
                insn.Op1.dtype = dt_byte
                insn.Op1.value = k
                return insn.size
            return 0

        # 4. Control & byte-oriented class: 00 xxxx d fffffff
        sub = BITS(code, 11, 8)
        d = BIT(code, 7)
        f = BITS(code, 6, 0)

        if sub == 0x0:
            if d == 1:
                insn.itype = self.itype_mova
                insn.Op1.type = o_mem
                insn.Op1.dtype = dt_byte
                insn.Op1.addr = f
                return insn.size
            if f in self.ctrl_itypes:
                insn.itype = self.ctrl_itypes[f]
                return insn.size
            return 0

        if sub == 0x1:
            if d == 1:
                insn.itype = self.itype_clr
                insn.Op1.type = o_mem
                insn.Op1.dtype = dt_byte
                insn.Op1.addr = f
                return insn.size
            if f == 0:
                insn.itype = self.itype_clra
                return insn.size
            return 0

        if sub in self.byte_itypes:
            insn.itype = self.byte_itypes[sub]
            insn.Op1.type = o_mem
            insn.Op1.dtype = dt_byte
            insn.Op1.addr = f
            insn.Op2.type = o_reg
            insn.Op2.reg = self.ireg_F if d else self.ireg_A
            return insn.size

        return 0

    # ------------------------------------------------------------------
    # Instruction & register tables
    #

    def init_instructions(self):
        class idef:
            def __init__(self, name, cf, comment=''):
                self.name = name
                self.cf = cf
                self.comment = comment

        itable = [
            # Control class
            idef('nop',    0,                 'No operation'),
            idef('clrwdt', 0,                 'Clear watchdog timer'),
            idef('sleep',  0,                 'Enter low-power sleep mode'),
            idef('pushas', 0,                 'Push {A, Z, C} onto hardware stack'),
            idef('popas',  0,                 'Pop {A, Z, C} from hardware stack'),
            idef('ret',    CF_STOP,           'Return from subroutine'),
            idef('retie',  CF_STOP,           'Return from interrupt and enable GIE'),

            # Byte-oriented class
            idef('clra',   0,                 'Clear accumulator A (0 -> A, 1 -> Z)'),
            idef('clr',    CF_CHG1,           'Clear register f (0 -> f, 1 -> Z)'),
            idef('mova',   CF_CHG1,           'Move A to register f (A -> f)'),
            idef('mov',    CF_USE1 | CF_USE2, 'Move f to d (f -> d)'),
            idef('inc',    CF_USE1 | CF_USE2, 'Increment f (f + 1 -> d)'),
            idef('dec',    CF_USE1 | CF_USE2, 'Decrement f (f - 1 -> d)'),
            idef('incsz',  CF_USE1 | CF_USE2, 'Increment f, skip next if 0'),
            idef('decsz',  CF_USE1 | CF_USE2, 'Decrement f, skip next if 0'),
            idef('swap',   CF_USE1 | CF_USE2, 'Swap nibbles of f'),
            idef('and',    CF_USE1 | CF_USE2, 'A & f -> d'),
            idef('ior',    CF_USE1 | CF_USE2, 'A | f -> d'),
            idef('xor',    CF_USE1 | CF_USE2, 'A ^ f -> d'),
            idef('add',    CF_USE1 | CF_USE2, 'A + f -> d'),
            idef('sub',    CF_USE1 | CF_USE2, 'f - A -> d'),
            idef('rcl',    CF_USE1 | CF_USE2, 'Rotate f left through carry'),
            idef('rcr',    CF_USE1 | CF_USE2, 'Rotate f right through carry'),

            # Constant & conditional page-branch class
            idef('retl',   CF_USE1 | CF_STOP, 'Return with literal k in A'),
            idef('movl',   CF_USE1,           'Move literal k to A'),
            idef('jnz',    CF_USE1,           'Jump within page if Z == 0'),
            idef('jz',     CF_USE1,           'Jump within page if Z == 1'),
            idef('jnc',    CF_USE1,           'Jump within page if C == 0'),
            idef('jc',     CF_USE1,           'Jump within page if C == 1'),
            idef('andl',   CF_USE1,           'k & A -> A'),
            idef('iorl',   CF_USE1,           'k | A -> A'),
            idef('xorl',   CF_USE1,           'k ^ A -> A'),
            idef('addl',   CF_USE1,           'k + A -> A'),
            idef('subl',   CF_USE1,           'k - A -> A'),
            idef('cmpln',  CF_USE1,           'Compare k + A (sets Z/C, keeps A)'),
            idef('cmpl',   CF_USE1,           'Compare k - A (sets Z/C, keeps A)'),

            # Bit-oriented class
            idef('bc',     CF_CHG1 | CF_USE2, 'Clear bit b of f'),
            idef('bs',     CF_CHG1 | CF_USE2, 'Set bit b of f'),
            idef('btsc',   CF_USE1 | CF_USE2, 'Skip next instruction if f[b] == 0'),
            idef('btss',   CF_USE1 | CF_USE2, 'Skip next instruction if f[b] == 1'),

            # Transfer class
            idef('jmp',    CF_USE1 | CF_STOP, 'Unconditional jump to 11-bit address'),
            idef('call',   CF_USE1 | CF_CALL, 'Call subroutine at 11-bit address'),
        ]

        instructions = []
        for i, x in enumerate(itable):
            d = {'name': x.name, 'feature': x.cf}
            if x.comment:
                d['cmt'] = x.comment
            instructions.append(d)
            setattr(self, 'itype_' + x.name, i)

        self.instruc_end = len(instructions)
        self.instruc = instructions
        self.icode_return = self.itype_ret

        # Fast lookup tables for decoder & emulator
        self.ctrl_itypes = {
            0x00: self.itype_nop,
            0x08: self.itype_clrwdt,
            0x18: self.itype_sleep,
            0x20: self.itype_pushas,
            0x24: self.itype_popas,
            0x28: self.itype_ret,
            0x2C: self.itype_retie,
        }
        self.byte_itypes = {
            0x2: self.itype_mov,
            0x4: self.itype_inc,
            0x5: self.itype_dec,
            0x6: self.itype_incsz,
            0x7: self.itype_decsz,
            0x8: self.itype_swap,
            0x9: self.itype_and,
            0xA: self.itype_ior,
            0xB: self.itype_xor,
            0xC: self.itype_add,
            0xD: self.itype_sub,
            0xE: self.itype_rcl,
            0xF: self.itype_rcr,
        }
        self.branch_itypes = {
            0x4: self.itype_jnz,
            0x5: self.itype_jz,
            0x6: self.itype_jnc,
            0x7: self.itype_jc,
        }
        self.lit_itypes = {
            0x0: self.itype_retl,
            0x2: self.itype_movl,
            0x9: self.itype_andl,
            0xA: self.itype_iorl,
            0xB: self.itype_xorl,
            0xC: self.itype_addl,
            0xD: self.itype_subl,
            0xE: self.itype_cmpln,
            0xF: self.itype_cmpl,
        }
        self.bit_itypes = [
            self.itype_bc,
            self.itype_bs,
            self.itype_btsc,
            self.itype_btss,
        ]
        self.skip_itypes = {
            self.itype_btsc,
            self.itype_btss,
            self.itype_incsz,
            self.itype_decsz,
        }

    def init_registers(self):
        self.reg_names = [
            "A",    # Working accumulator register
            "F",    # File register destination specifier
            "CS",   # Virtual code segment register
            "DS",   # Virtual data segment register
        ]
        for i, name in enumerate(self.reg_names):
            setattr(self, 'ireg_' + name, i)

        self.reg_first_sreg = self.ireg_CS
        self.reg_last_sreg = self.ireg_DS
        self.reg_code_sreg = self.ireg_CS
        self.reg_data_sreg = self.ireg_DS

    def __init__(self):
        idaapi.processor_t.__init__(self)
        self.init_instructions()
        self.init_registers()


def PROCESSOR_ENTRY():
    return ch340_processor_t()
