// Package x86 encodes parsed ir.Program instructions into standard 32-bit x86
// machine code matching GNU `as --32` (including iterative branch relaxation).
package x86

import (
	"encoding/binary"
	"fmt"
	"strings"

	"gophenc/internal/ir"
)

func fitsI8(v int64) bool { return v >= -128 && v <= 127 }

// encInsn holds the encoded bytes and optional relocation for a single instruction.
type encInsn struct {
	bytes       []byte
	hasReloc    bool
	relocOff    uint8
	relocType   ir.RelocType
	relocSym    int
	relocAddend int32
}

func (e *encInsn) emit(b ...byte) {
	e.bytes = append(e.bytes, b...)
}

func (e *encInsn) emitU16(v uint16) {
	e.bytes = binary.LittleEndian.AppendUint16(e.bytes, v)
}

func (e *encInsn) emitU32(v uint32) {
	e.bytes = binary.LittleEndian.AppendUint32(e.bytes, v)
}

func (e *encInsn) emitModRM(mod, reg, rm int) {
	e.emit(byte(((mod & 3) << 6) | ((reg & 7) << 3) | (rm & 7)))
}

func (e *encInsn) emitSIB(scale, idx, base int) {
	ss := 0
	switch scale {
	case 2:
		ss = 1
	case 4:
		ss = 2
	case 8:
		ss = 3
	}
	e.emit(byte((ss << 6) | ((idx & 7) << 3) | (base & 7)))
}

func (e *encInsn) setReloc(typ ir.RelocType, symIdx int, addend int32) {
	e.hasReloc = true
	e.relocOff = uint8(len(e.bytes))
	e.relocType = typ
	e.relocSym = symIdx
	e.relocAddend = addend
}

// resolveOpSym folds an .equ constant into imm, or returns the symbol index for relocation.
func resolveOpSym(prog *ir.Program, op ir.Operand) (symIdx int, imm int64) {
	imm = op.Imm
	if op.Sym == "" {
		return -1, imm
	}
	idx := prog.GetOrAddSym(op.Sym)
	if prog.Syms[idx].IsEqu {
		imm += int64(int32(prog.Syms[idx].Value))
		return -1, imm
	}
	return idx, imm
}

// emitRM emits ModR/M, optional SIB, and displacement bytes for a reg or mem operand.
func (e *encInsn) emitRM(prog *ir.Program, regField int, rmOp ir.Operand) {
	if rmOp.Kind == ir.OpReg {
		e.emitModRM(3, regField, rmOp.Reg.Code())
		return
	}

	sidx, disp := resolveOpSym(prog, rmOp)
	base, index, scale := rmOp.Base, rmOp.Index, rmOp.Scale
	if scale == 0 {
		scale = 1
	}

	// Pure absolute address / bare symbol: mod=00, rm=5, disp32
	if base == ir.RegNone && index == ir.RegNone {
		e.emitModRM(0, regField, 5)
		if sidx >= 0 {
			e.setReloc(ir.Reloc32, sidx, int32(disp))
		}
		e.emitU32(uint32(disp))
		return
	}

	// Indexed without base: disp(,index,scale) -> mod=00, rm=4, SIB(ss, idx, 5), disp32
	if base == ir.RegNone && index != ir.RegNone {
		e.emitModRM(0, regField, 4)
		e.emitSIB(scale, index.Code(), 5)
		if sidx >= 0 {
			e.setReloc(ir.Reloc32, sidx, int32(disp))
		}
		e.emitU32(uint32(disp))
		return
	}

	bc := base.Code()
	needSIB := index != ir.RegNone || bc == 4 // %esp always requires SIB

	var mod int
	switch {
	case sidx >= 0:
		mod = 2
	case disp == 0 && bc != 5: // (%ebp) requires disp8=0
		mod = 0
	case fitsI8(disp):
		mod = 1
	default:
		mod = 2
	}

	if needSIB {
		e.emitModRM(mod, regField, 4)
		ic := 4 // no index
		if index != ir.RegNone {
			ic = index.Code()
		}
		e.emitSIB(scale, ic, bc)
	} else {
		e.emitModRM(mod, regField, bc)
	}

	if mod == 1 {
		e.emit(byte(int8(disp)))
	} else if mod == 2 {
		if sidx >= 0 {
			e.setReloc(ir.Reloc32, sidx, int32(disp))
		}
		e.emitU32(uint32(disp))
	}
}

// Condition code lookup for Jcc / SETcc / CMOVcc.
var ccTable = map[string]byte{
	"o": 0x0, "no": 0x1,
	"b": 0x2, "c": 0x2, "nae": 0x2,
	"ae": 0x3, "nb": 0x3, "nc": 0x3,
	"e": 0x4, "z": 0x4,
	"ne": 0x5, "nz": 0x5,
	"be": 0x6, "na": 0x6,
	"a": 0x7, "nbe": 0x7,
	"s": 0x8, "ns": 0x9,
	"p": 0xA, "pe": 0xA,
	"np": 0xB, "po": 0xB,
	"l": 0xC, "nge": 0xC,
	"ge": 0xD, "nl": 0xD,
	"le": 0xE, "ng": 0xE,
	"g": 0xF, "nle": 0xF,
}

// Zero-operand instruction lookup table.
var zeroOpTable = map[string][]byte{
	"ret": {0xC3}, "retl": {0xC3},
	"leave": {0xC9}, "leavel": {0xC9},
	"nop": {0x90},
	"cltd": {0x99}, "cdq": {0x99},
	"cwtd": {0x66, 0x99}, "cwd": {0x66, 0x99},
	"cwtl": {0x98}, "cwde": {0x98},
	"cbtw": {0x66, 0x98}, "cbw": {0x66, 0x98},
	"clc": {0xF8}, "stc": {0xF9}, "cld": {0xFC}, "std": {0xFD}, "cmc": {0xF5},
	"pushal": {0x60}, "pusha": {0x60}, "popal": {0x61}, "popa": {0x61},
	"pushfl": {0x9C}, "pushf": {0x9C}, "popfl": {0x9D}, "popf": {0x9D},
	"movsb": {0xA4}, "movsw": {0x66, 0xA5}, "movsl": {0xA5},
	"cmpsb": {0xA6}, "cmpsl": {0xA7},
	"stosb": {0xAA}, "stosw": {0x66, 0xAB}, "stosl": {0xAB},
	"lodsb": {0xAC}, "lodsl": {0xAD},
	"scasb": {0xAE}, "scasl": {0xAF},
	"cpuid": {0x0F, 0xA2}, "rdtsc": {0x0F, 0x31},
	"ud2": {0x0F, 0x0B}, "int3": {0xCC}, "pause": {0xF3, 0x90},
	"xlat": {0xD7}, "xlatb": {0xD7},
	"hlt": {0xF4}, "sahf": {0x9E}, "lahf": {0x9F},
	"wait": {0x9B}, "fwait": {0x9B}, "fninit": {0xDB, 0xE3}, "finit": {0x9B, 0xDB, 0xE3},
	"fldz": {0xD9, 0xEE}, "fld1": {0xD9, 0xE8}, "fldpi": {0xD9, 0xEB},
	"fldl2t": {0xD9, 0xE9}, "fldl2e": {0xD9, 0xEA}, "fldlg2": {0xD9, 0xEC}, "fldln2": {0xD9, 0xED},
	"fchs": {0xD9, 0xE0}, "fabs": {0xD9, 0xE1}, "fsqrt": {0xD9, 0xFA},
	"fsin": {0xD9, 0xFE}, "fcos": {0xD9, 0xFF}, "fsincos": {0xD9, 0xFB},
	"frndint": {0xD9, 0xFC}, "fscale": {0xD9, 0xFD},
	"faddp": {0xDE, 0xC1}, "fsubp": {0xDE, 0xE9}, "fsubrp": {0xDE, 0xE1},
	"fmulp": {0xDE, 0xC9}, "fdivp": {0xDE, 0xF9}, "fdivrp": {0xDE, 0xF1},
	"fcompp": {0xDE, 0xD9}, "fucompp": {0xDA, 0xE9},
}

// Regular SSE/SSE2 two-operand instructions: [pfx] 0F op /r.
var sseTable = map[string][2]byte{
	"addss": {0xF3, 0x58}, "addsd": {0xF2, 0x58},
	"subss": {0xF3, 0x5C}, "subsd": {0xF2, 0x5C},
	"mulss": {0xF3, 0x59}, "mulsd": {0xF2, 0x59},
	"divss": {0xF3, 0x5E}, "divsd": {0xF2, 0x5E},
	"sqrtss": {0xF3, 0x51}, "sqrtsd": {0xF2, 0x51},
	"sqrtps": {0x00, 0x51}, "sqrtpd": {0x66, 0x51},
	"rcpss": {0xF3, 0x53}, "rcpps": {0x00, 0x53},
	"rsqrtss": {0xF3, 0x52}, "rsqrtps": {0x00, 0x52},
	"minss": {0xF3, 0x5D}, "minsd": {0xF2, 0x5D},
	"minps": {0x00, 0x5D}, "minpd": {0x66, 0x5D},
	"maxss": {0xF3, 0x5F}, "maxsd": {0xF2, 0x5F},
	"maxps": {0x00, 0x5F}, "maxpd": {0x66, 0x5F},
	"cvtss2sd": {0xF3, 0x5A}, "cvtsd2ss": {0xF2, 0x5A},
	"cvtsi2ss": {0xF3, 0x2A}, "cvtsi2sd": {0xF2, 0x2A},
	"cvtsi2ssl": {0xF3, 0x2A}, "cvtsi2sdl": {0xF2, 0x2A},
	"cvttss2si": {0xF3, 0x2C}, "cvttsd2si": {0xF2, 0x2C},
	"cvtss2si": {0xF3, 0x2D}, "cvtsd2si": {0xF2, 0x2D},
	"cvtdq2ps": {0x00, 0x5B}, "cvtps2dq": {0x66, 0x5B}, "cvttps2dq": {0xF3, 0x5B},
	"cvtdq2pd": {0xF3, 0xE6}, "cvtpd2dq": {0xF2, 0xE6}, "cvttpd2dq": {0x66, 0xE6},
	"ucomiss": {0x00, 0x2E}, "ucomisd": {0x66, 0x2E},
	"comiss": {0x00, 0x2F}, "comisd": {0x66, 0x2F},
	"xorps": {0x00, 0x57}, "xorpd": {0x66, 0x57},
	"andps": {0x00, 0x54}, "andpd": {0x66, 0x54},
	"andnps": {0x00, 0x55}, "andnpd": {0x66, 0x55},
	"orps": {0x00, 0x56}, "orpd": {0x66, 0x56},
	"addps": {0x00, 0x58}, "addpd": {0x66, 0x58},
	"subps": {0x00, 0x5C}, "subpd": {0x66, 0x5C},
	"mulps": {0x00, 0x59}, "mulpd": {0x66, 0x59},
	"divps": {0x00, 0x5E}, "divpd": {0x66, 0x5E},
	"movhlps": {0x00, 0x12}, "movlhps": {0x00, 0x16},
	"movmskps": {0x00, 0x50}, "movmskpd": {0x66, 0x50},
	// SSE2 packed integer
	"pxor": {0x66, 0xEF}, "pand": {0x66, 0xDB}, "por": {0x66, 0xEB}, "pandn": {0x66, 0xDF},
	"paddb": {0x66, 0xFC}, "paddw": {0x66, 0xFD}, "paddd": {0x66, 0xFE}, "paddq": {0x66, 0xD4},
	"psubb": {0x66, 0xF8}, "psubw": {0x66, 0xF9}, "psubd": {0x66, 0xFA}, "psubq": {0x66, 0xFB},
	"pcmpeqb": {0x66, 0x74}, "pcmpeqw": {0x66, 0x75}, "pcmpeqd": {0x66, 0x76},
	"pcmpgtb": {0x66, 0x64}, "pcmpgtw": {0x66, 0x65}, "pcmpgtd": {0x66, 0x66},
	"pmullw": {0x66, 0xD5}, "pmuludq": {0x66, 0xF4},
	"pminub": {0x66, 0xDA}, "pmaxub": {0x66, 0xDE},
	"pminsw": {0x66, 0xEA}, "pmaxsw": {0x66, 0xEE},
}

// x87 single-operand memory instructions: opcode, ModR/M reg extension.
var x87MemTable = map[string][2]byte{
	"flds": {0xD9, 0}, "fldl": {0xDD, 0}, "fildl": {0xDB, 0}, "filds": {0xDF, 0}, "fildll": {0xDF, 5},
	"fsts": {0xD9, 2}, "fstps": {0xD9, 3}, "fstl": {0xDD, 2}, "fstpl": {0xDD, 3},
	"fistl": {0xDB, 2}, "fistpl": {0xDB, 3}, "fistps": {0xDF, 3}, "fistpll": {0xDF, 7},
	"fadds": {0xD8, 0}, "fmuls": {0xD8, 1}, "fcoms": {0xD8, 2}, "fcomps": {0xD8, 3},
	"fsubs": {0xD8, 4}, "fsubrs": {0xD8, 5}, "fdivs": {0xD8, 6}, "fdivrs": {0xD8, 7},
	"faddl": {0xDC, 0}, "fmull": {0xDC, 1}, "fcoml": {0xDC, 2}, "fcompl": {0xDC, 3},
	"fsubl": {0xDC, 4}, "fsubrl": {0xDC, 5}, "fdivl": {0xDC, 6}, "fdivrl": {0xDC, 7},
	"fiaddl": {0xDA, 0}, "fimull": {0xDA, 1}, "fisubl": {0xDA, 4}, "fidivl": {0xDA, 6},
}

func parseALU(m string) (alu int, width int, ok bool) {
	names := [8]string{"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"}
	for i, nm := range names {
		if strings.HasPrefix(m, nm) {
			switch m[len(nm):] {
			case "b":
				return i, 1, true
			case "w":
				return i, 2, true
			case "l", "":
				return i, 4, true
			}
		}
	}
	return 0, 0, false
}

func parseShift(m string) (ext int, width int, ok bool) {
	shifts := []struct {
		name string
		ext  int
	}{
		{"rol", 0}, {"ror", 1}, {"rcl", 2}, {"rcr", 3},
		{"shl", 4}, {"sal", 4}, {"shr", 5}, {"sar", 7},
	}
	for _, s := range shifts {
		if strings.HasPrefix(m, s.name) {
			switch m[len(s.name):] {
			case "b":
				return s.ext, 1, true
			case "w":
				return s.ext, 2, true
			case "l", "":
				return s.ext, 4, true
			}
		}
	}
	return 0, 0, false
}

func encodeOne(prog *ir.Program, ins *ir.Instruction, relaxNear bool, curOff uint32, filename string) (encInsn, error) {
	var e encInsn
	m := ins.Mnemonic
	nops := len(ins.Ops)

	switch ins.Prefix {
	case ir.PrefixRep:
		e.emit(0xF3)
	case ir.PrefixRepne:
		e.emit(0xF2)
	case ir.PrefixLock:
		e.emit(0xF0)
	}

	// ---- 0-operand instructions ----
	if nops == 0 {
		if seq, ok := zeroOpTable[m]; ok {
			e.emit(seq...)
			return e, nil
		}
		return e, fmt.Errorf("%s:%d: unsupported 0-op instruction %q", filename, ins.Line, m)
	}

	o0 := ins.Ops[0]

	// ---- Branches & Calls ----
	if nops == 1 && (m == "call" || m == "calll") {
		if o0.IsAbsMem() && o0.Sym != "" {
			sidx := prog.GetOrAddSym(o0.Sym)
			sym := &prog.Syms[sidx]
			e.emit(0xE8)
			if sym.IsDefined && sym.Section == ir.SecText && !sym.IsGlobal {
				rel := int32(sym.Value) - int32(curOff+5)
				e.emitU32(uint32(rel))
			} else {
				e.setReloc(ir.RelocPC32, sidx, -4)
				e.emitU32(0xFFFFFFFC)
			}
			return e, nil
		}
		e.emit(0xFF)
		e.emitRM(prog, 2, o0)
		return e, nil
	}

	if nops == 1 && (m == "jmp" || m == "jmpl") {
		if o0.IsAbsMem() && o0.Sym != "" {
			sidx := prog.GetOrAddSym(o0.Sym)
			sym := &prog.Syms[sidx]
			if sym.IsDefined && sym.Section == ir.SecText && !sym.IsGlobal {
				if !relaxNear {
					rel := int32(sym.Value) - int32(curOff+2)
					e.emit(0xEB, byte(int8(rel)))
				} else {
					rel := int32(sym.Value) - int32(curOff+5)
					e.emit(0xE9)
					e.emitU32(uint32(rel))
				}
			} else {
				e.emit(0xE9)
				e.setReloc(ir.RelocPC32, sidx, -4)
				e.emitU32(0xFFFFFFFC)
			}
			return e, nil
		}
		e.emit(0xFF)
		e.emitRM(prog, 4, o0)
		return e, nil
	}

	if nops == 1 {
		loopOps := map[string]byte{
			"loopne": 0xE0, "loopnz": 0xE0,
			"loope": 0xE1, "loopz": 0xE1,
			"loop": 0xE2, "jecxz": 0xE3,
		}
		if op, ok := loopOps[m]; ok {
			sidx := prog.GetOrAddSym(o0.Sym)
			rel := int32(prog.Syms[sidx].Value) - int32(curOff+2)
			e.emit(op, byte(int8(rel)))
			return e, nil
		}
	}

	if nops == 1 && strings.HasPrefix(m, "j") {
		if cc, ok := ccTable[m[1:]]; ok {
			sidx := prog.GetOrAddSym(o0.Sym)
			sym := &prog.Syms[sidx]
			if sym.IsDefined && sym.Section == ir.SecText && !sym.IsGlobal {
				if !relaxNear {
					rel := int32(sym.Value) - int32(curOff+2)
					e.emit(0x70+cc, byte(int8(rel)))
				} else {
					rel := int32(sym.Value) - int32(curOff+6)
					e.emit(0x0F, 0x80+cc)
					e.emitU32(uint32(rel))
				}
			} else {
				e.emit(0x0F, 0x80+cc)
				e.setReloc(ir.RelocPC32, sidx, -4)
				e.emitU32(0xFFFFFFFC)
			}
			return e, nil
		}
	}

	if nops == 1 && strings.HasPrefix(m, "set") {
		if cc, ok := ccTable[m[3:]]; ok {
			e.emit(0x0F, 0x90+cc)
			e.emitRM(prog, 0, o0)
			return e, nil
		}
	}

	if nops == 2 && strings.HasPrefix(m, "cmov") {
		ccStr := m[4:]
		if len(ccStr) > 1 && strings.HasSuffix(ccStr, "l") && ccStr != "nl" {
			ccStr = ccStr[:len(ccStr)-1]
		}
		if cc, ok := ccTable[ccStr]; ok && ins.Ops[1].Kind == ir.OpReg {
			e.emit(0x0F, 0x40+cc)
			e.emitRM(prog, ins.Ops[1].Reg.Code(), o0)
			return e, nil
		}
	}

	// ---- RET $imm16 / INT ----
	if nops == 1 && (m == "ret" || m == "retl") && o0.Kind == ir.OpImm {
		_, imm := resolveOpSym(prog, o0)
		e.emit(0xC2)
		e.emitU16(uint16(imm))
		return e, nil
	}
	if nops == 1 && m == "int" && o0.Kind == ir.OpImm {
		_, imm := resolveOpSym(prog, o0)
		if imm == 3 {
			e.emit(0xCC)
		} else {
			e.emit(0xCD, byte(imm))
		}
		return e, nil
	}
	if nops == 2 && m == "enter" && o0.Kind == ir.OpImm && ins.Ops[1].Kind == ir.OpImm {
		_, imm16 := resolveOpSym(prog, o0)
		_, imm8 := resolveOpSym(prog, ins.Ops[1])
		e.emit(0xC8)
		e.emitU16(uint16(imm16))
		e.emit(byte(imm8))
		return e, nil
	}

	// ---- PUSH / POP ----
	if nops == 1 && (m == "pushl" || m == "push") {
		switch o0.Kind {
		case ir.OpReg:
			e.emit(byte(0x50 + o0.Reg.Code()))
			return e, nil
		case ir.OpImm:
			sidx, imm := resolveOpSym(prog, o0)
			if sidx < 0 && fitsI8(imm) {
				e.emit(0x6A, byte(int8(imm)))
			} else {
				e.emit(0x68)
				if sidx >= 0 {
					e.setReloc(ir.Reloc32, sidx, int32(imm))
				}
				e.emitU32(uint32(imm))
			}
			return e, nil
		case ir.OpMem:
			e.emit(0xFF)
			e.emitRM(prog, 6, o0)
			return e, nil
		}
	}

	if nops == 1 && (m == "popl" || m == "pop") {
		if o0.Kind == ir.OpReg {
			e.emit(byte(0x58 + o0.Reg.Code()))
			return e, nil
		}
		if o0.Kind == ir.OpMem {
			e.emit(0x8F)
			e.emitRM(prog, 0, o0)
			return e, nil
		}
	}

	// ---- INC / DEC ----
	if nops == 1 && (m == "incl" || m == "decl" || m == "incb" || m == "decb" ||
		m == "incw" || m == "decw" || m == "inc" || m == "dec") {
		isDec := m[0] == 'd'
		w := 4
		if strings.HasSuffix(m, "b") {
			w = 1
		} else if strings.HasSuffix(m, "w") {
			w = 2
		}
		if w == 2 {
			e.emit(0x66)
		}
		if o0.Kind == ir.OpReg && w != 1 {
			base := byte(0x40)
			if isDec {
				base = 0x48
			}
			e.emit(base + byte(o0.Reg.Code()))
			return e, nil
		}
		op := byte(0xFF)
		if w == 1 {
			op = 0xFE
		}
		ext := 0
		if isDec {
			ext = 1
		}
		e.emit(op)
		e.emitRM(prog, ext, o0)
		return e, nil
	}

	// ---- Unary F6/F7: NOT(2), NEG(3), MUL(4), IMUL(5), DIV(6), IDIV(7) ----
	if nops == 1 {
		unaryOps := []struct {
			stem string
			ext  int
		}{
			{"not", 2}, {"neg", 3}, {"mul", 4}, {"imul", 5}, {"div", 6}, {"idiv", 7},
		}
		for _, u := range unaryOps {
			if strings.HasPrefix(m, u.stem) {
				suf := m[len(u.stem):]
				if suf == "b" || suf == "w" || suf == "l" || suf == "" {
					w := 4
					if suf == "b" {
						w = 1
					} else if suf == "w" {
						w = 2
					}
					if w == 2 {
						e.emit(0x66)
					}
					op := byte(0xF7)
					if w == 1 {
						op = 0xF6
					}
					e.emit(op)
					e.emitRM(prog, u.ext, o0)
					return e, nil
				}
			}
		}
	}

	// ---- x87 FPU 1-operand ----
	if nops == 1 {
		if seq, ok := x87MemTable[m]; ok {
			e.emit(seq[0])
			e.emitRM(prog, int(seq[1]), o0)
			return e, nil
		}
		if o0.Kind == ir.OpReg && o0.Reg.IsST() {
			st := byte(o0.Reg.Code())
			switch m {
			case "fxch":
				e.emit(0xD9, 0xC8+st)
				return e, nil
			case "fld":
				e.emit(0xD9, 0xC0+st)
				return e, nil
			case "fst":
				e.emit(0xDD, 0xD0+st)
				return e, nil
			case "fstp":
				e.emit(0xDD, 0xD8+st)
				return e, nil
			case "fcom":
				e.emit(0xD8, 0xD0+st)
				return e, nil
			case "fcomp":
				e.emit(0xD8, 0xD8+st)
				return e, nil
			case "fucom":
				e.emit(0xDD, 0xE0+st)
				return e, nil
			case "fucomp":
				e.emit(0xDD, 0xE8+st)
				return e, nil
			case "fcomi":
				e.emit(0xDB, 0xF0+st)
				return e, nil
			case "fcomip":
				e.emit(0xDF, 0xF0+st)
				return e, nil
			case "fucomi":
				e.emit(0xDB, 0xE8+st)
				return e, nil
			case "fucomip":
				e.emit(0xDF, 0xE8+st)
				return e, nil
			}
		}
		if (m == "fnstsw" || m == "fstsw") && o0.Kind == ir.OpReg && o0.Reg == ir.RegAX {
			if m == "fstsw" {
				e.emit(0x9B)
			}
			e.emit(0xDF, 0xE0)
			return e, nil
		}
		if (m == "bswapl" || m == "bswap") && o0.Kind == ir.OpReg {
			e.emit(0x0F, byte(0xC8+o0.Reg.Code()))
			return e, nil
		}
	}

	// ---- SHIFTS / ROTATES (1 or 2 operands) ----
	if ext, w, ok := parseShift(m); ok {
		if w == 2 {
			e.emit(0x66)
		}
		if nops == 1 {
			op := byte(0xD1)
			if w == 1 {
				op = 0xD0
			}
			e.emit(op)
			e.emitRM(prog, ext, o0)
			return e, nil
		}
		o1 := ins.Ops[1]
		if nops == 2 && o0.Kind == ir.OpReg && o0.Reg == ir.RegCL {
			op := byte(0xD3)
			if w == 1 {
				op = 0xD2
			}
			e.emit(op)
			e.emitRM(prog, ext, o1)
			return e, nil
		}
		if nops == 2 && o0.Kind == ir.OpImm {
			_, imm := resolveOpSym(prog, o0)
			if imm == 1 {
				op := byte(0xD1)
				if w == 1 {
					op = 0xD0
				}
				e.emit(op)
				e.emitRM(prog, ext, o1)
			} else {
				op := byte(0xC1)
				if w == 1 {
					op = 0xC0
				}
				e.emit(op)
				e.emitRM(prog, ext, o1)
				e.emit(byte(imm))
			}
			return e, nil
		}
	}

	if nops < 2 {
		return e, fmt.Errorf("%s:%d: unsupported instruction %q (nops=%d)", filename, ins.Line, m, nops)
	}
	o1 := ins.Ops[1]

	// ---- MOV (b / w / l) ----
	if nops == 2 && (m == "movl" || m == "movb" || m == "movw" || m == "mov") {
		w := 4
		if m == "movb" {
			w = 1
		} else if m == "movw" {
			w = 2
		} else if m == "mov" {
			if (o0.Kind == ir.OpReg && o0.Reg.IsR8()) || (o1.Kind == ir.OpReg && o1.Reg.IsR8()) {
				w = 1
			} else if (o0.Kind == ir.OpReg && o0.Reg.IsR16()) || (o1.Kind == ir.OpReg && o1.Reg.IsR16()) {
				w = 2
			}
		}
		if w == 2 {
			e.emit(0x66)
		}
		if o0.Kind == ir.OpImm && o1.Kind == ir.OpReg {
			sidx, imm := resolveOpSym(prog, o0)
			base := byte(0xB8)
			if w == 1 {
				base = 0xB0
			}
			e.emit(base + byte(o1.Reg.Code()))
			if w == 1 {
				e.emit(byte(imm))
			} else if w == 2 {
				e.emitU16(uint16(imm))
			} else {
				if sidx >= 0 {
					e.setReloc(ir.Reloc32, sidx, int32(imm))
				}
				e.emitU32(uint32(imm))
			}
			return e, nil
		}
		if o0.Kind == ir.OpImm && o1.Kind == ir.OpMem {
			sidx, imm := resolveOpSym(prog, o0)
			op := byte(0xC7)
			if w == 1 {
				op = 0xC6
			}
			e.emit(op)
			e.emitRM(prog, 0, o1)
			if w == 1 {
				e.emit(byte(imm))
			} else if w == 2 {
				e.emitU16(uint16(imm))
			} else {
				if sidx >= 0 {
					e.setReloc(ir.Reloc32, sidx, int32(imm))
				}
				e.emitU32(uint32(imm))
			}
			return e, nil
		}
		// moffs shortcut for %eax / %al / %ax
		if o0.IsAbsMem() && o1.Kind == ir.OpReg && o1.Reg.Code() == 0 {
			sidx, disp := resolveOpSym(prog, o0)
			op := byte(0xA1)
			if w == 1 {
				op = 0xA0
			}
			e.emit(op)
			if sidx >= 0 {
				e.setReloc(ir.Reloc32, sidx, int32(disp))
			}
			e.emitU32(uint32(disp))
			return e, nil
		}
		if o0.Kind == ir.OpReg && o0.Reg.Code() == 0 && o1.IsAbsMem() {
			sidx, disp := resolveOpSym(prog, o1)
			op := byte(0xA3)
			if w == 1 {
				op = 0xA2
			}
			e.emit(op)
			if sidx >= 0 {
				e.setReloc(ir.Reloc32, sidx, int32(disp))
			}
			e.emitU32(uint32(disp))
			return e, nil
		}
		if o0.Kind == ir.OpReg && (o1.Kind == ir.OpReg || o1.Kind == ir.OpMem) {
			op := byte(0x89)
			if w == 1 {
				op = 0x88
			}
			e.emit(op)
			e.emitRM(prog, o0.Reg.Code(), o1)
			return e, nil
		}
		if o0.Kind == ir.OpMem && o1.Kind == ir.OpReg {
			op := byte(0x8B)
			if w == 1 {
				op = 0x8A
			}
			e.emit(op)
			e.emitRM(prog, o1.Reg.Code(), o0)
			return e, nil
		}
	}

	// ---- MOVZX / MOVSX ----
	if nops == 2 {
		extMap := map[string]struct {
			op2 byte
			w16 bool
		}{
			"movzbl": {0xB6, false}, "movzwl": {0xB7, false},
			"movsbl": {0xBE, false}, "movswl": {0xBF, false},
			"movzbw": {0xB6, true}, "movsbw": {0xBE, true},
		}
		if info, ok := extMap[m]; ok {
			if info.w16 {
				e.emit(0x66)
			}
			e.emit(0x0F, info.op2)
			e.emitRM(prog, o1.Reg.Code(), o0)
			return e, nil
		}
	}

	// ---- Bit Test (bt / bts / btr / btc) ----
	if nops == 2 && strings.HasPrefix(m, "bt") {
		btOps := map[string]struct {
			rOp  byte
			iExt int
			w16  bool
		}{
			"bt": {0xA3, 4, false}, "btl": {0xA3, 4, false}, "btw": {0xA3, 4, true},
			"bts": {0xAB, 5, false}, "btsl": {0xAB, 5, false}, "btsw": {0xAB, 5, true},
			"btr": {0xB3, 6, false}, "btrl": {0xB3, 6, false}, "btrw": {0xB3, 6, true},
			"btc": {0xBB, 7, false}, "btcl": {0xBB, 7, false}, "btcw": {0xBB, 7, true},
		}
		if info, ok := btOps[m]; ok {
			if info.w16 {
				e.emit(0x66)
			}
			if o0.Kind == ir.OpImm {
				_, imm := resolveOpSym(prog, o0)
				e.emit(0x0F, 0xBA)
				e.emitRM(prog, info.iExt, o1)
				e.emit(byte(imm))
				return e, nil
			}
			if o0.Kind == ir.OpReg {
				e.emit(0x0F, info.rOp)
				e.emitRM(prog, o0.Reg.Code(), o1)
				return e, nil
			}
		}
	}

	// ---- Double-Precision Shifts (shld / shrd) ----
	if nops == 3 && (m == "shld" || m == "shldl" || m == "shrd" || m == "shrdl") {
		o2 := ins.Ops[2]
		isRight := strings.HasPrefix(m, "shrd")
		if o0.Kind == ir.OpImm && o1.Kind == ir.OpReg {
			_, imm := resolveOpSym(prog, o0)
			op := byte(0xA4)
			if isRight {
				op = 0xAC
			}
			e.emit(0x0F, op)
			e.emitRM(prog, o1.Reg.Code(), o2)
			e.emit(byte(imm))
			return e, nil
		}
		if o0.Kind == ir.OpReg && o0.Reg == ir.RegCL && o1.Kind == ir.OpReg {
			op := byte(0xA5)
			if isRight {
				op = 0xAD
			}
			e.emit(0x0F, op)
			e.emitRM(prog, o1.Reg.Code(), o2)
			return e, nil
		}
	}

	// ---- XADD / CMPXCHG ----
	if nops == 2 && (m == "xaddb" || m == "xaddw" || m == "xaddl" || m == "xadd" ||
		m == "cmpxchgb" || m == "cmpxchgw" || m == "cmpxchgl" || m == "cmpxchg") {
		isCmp := strings.HasPrefix(m, "cmpxchg")
		w := 4
		if strings.HasSuffix(m, "b") {
			w = 1
		} else if strings.HasSuffix(m, "w") {
			w = 2
		}
		if w == 2 {
			e.emit(0x66)
		}
		base := byte(0xC0)
		if isCmp {
			base = 0xB0
		}
		if w != 1 {
			base++
		}
		e.emit(0x0F, base)
		e.emitRM(prog, o0.Reg.Code(), o1)
		return e, nil
	}

	// ---- x87 2-operand (fcomi/fcomip/fucomi/fucomip %st(i), %st(0)) ----
	if nops == 2 && o0.Kind == ir.OpReg && o0.Reg.IsST() && o1.Kind == ir.OpReg && o1.Reg == ir.RegST0 {
		st := byte(o0.Reg.Code())
		switch m {
		case "fcomi":
			e.emit(0xDB, 0xF0+st)
			return e, nil
		case "fcomip":
			e.emit(0xDF, 0xF0+st)
			return e, nil
		case "fucomi":
			e.emit(0xDB, 0xE8+st)
			return e, nil
		case "fucomip":
			e.emit(0xDF, 0xE8+st)
			return e, nil
		}
	}

	// ---- LEA ----
	if nops == 2 && (m == "leal" || m == "lea") {
		e.emit(0x8D)
		e.emitRM(prog, o1.Reg.Code(), o0)
		return e, nil
	}

	// ---- XCHG ----
	if nops == 2 && (m == "xchgl" || m == "xchg") {
		if o0.Kind == ir.OpReg && o1.Kind == ir.OpReg {
			if o0.Reg.Code() == 0 {
				e.emit(byte(0x90 + o1.Reg.Code()))
				return e, nil
			}
			if o1.Reg.Code() == 0 {
				e.emit(byte(0x90 + o0.Reg.Code()))
				return e, nil
			}
			e.emit(0x87)
			e.emitRM(prog, o0.Reg.Code(), o1)
			return e, nil
		}
		e.emit(0x87)
		if o0.Kind == ir.OpReg {
			e.emitRM(prog, o0.Reg.Code(), o1)
		} else {
			e.emitRM(prog, o1.Reg.Code(), o0)
		}
		return e, nil
	}

	// ---- ALU (add, or, adc, sbb, and, sub, xor, cmp) ----
	if alu, w, ok := parseALU(m); ok && nops == 2 {
		if w == 2 {
			e.emit(0x66)
		}
		if o0.Kind == ir.OpImm {
			sidx, imm := resolveOpSym(prog, o0)
			if w == 1 {
				if o1.Kind == ir.OpReg && o1.Reg.Code() == 0 {
					e.emit(byte(alu*8+4), byte(imm))
				} else {
					e.emit(0x80)
					e.emitRM(prog, alu, o1)
					e.emit(byte(imm))
				}
				return e, nil
			}
			if sidx < 0 && fitsI8(imm) {
				e.emit(0x83)
				e.emitRM(prog, alu, o1)
				e.emit(byte(int8(imm)))
				return e, nil
			}
			if o1.Kind == ir.OpReg && o1.Reg.Code() == 0 {
				e.emit(byte(alu*8 + 5))
			} else {
				e.emit(0x81)
				e.emitRM(prog, alu, o1)
			}
			if w == 2 {
				e.emitU16(uint16(imm))
			} else {
				if sidx >= 0 {
					e.setReloc(ir.Reloc32, sidx, int32(imm))
				}
				e.emitU32(uint32(imm))
			}
			return e, nil
		}
		if o0.Kind == ir.OpReg {
			off := 1
			if w == 1 {
				off = 0
			}
			e.emit(byte(alu*8 + off))
			e.emitRM(prog, o0.Reg.Code(), o1)
			return e, nil
		}
		if o0.Kind == ir.OpMem && o1.Kind == ir.OpReg {
			off := 3
			if w == 1 {
				off = 2
			}
			e.emit(byte(alu*8 + off))
			e.emitRM(prog, o1.Reg.Code(), o0)
			return e, nil
		}
	}

	// ---- TEST ----
	if nops == 2 && (m == "testl" || m == "testb" || m == "testw" || m == "test") {
		w := 4
		if m == "testb" {
			w = 1
		} else if m == "testw" {
			w = 2
		}
		if w == 2 {
			e.emit(0x66)
		}
		if o0.Kind == ir.OpImm {
			sidx, imm := resolveOpSym(prog, o0)
			if o1.Kind == ir.OpReg && o1.Reg.Code() == 0 {
				op := byte(0xA9)
				if w == 1 {
					op = 0xA8
				}
				e.emit(op)
			} else {
				op := byte(0xF7)
				if w == 1 {
					op = 0xF6
				}
				e.emit(op)
				e.emitRM(prog, 0, o1)
			}
			if w == 1 {
				e.emit(byte(imm))
			} else if w == 2 {
				e.emitU16(uint16(imm))
			} else {
				if sidx >= 0 {
					e.setReloc(ir.Reloc32, sidx, int32(imm))
				}
				e.emitU32(uint32(imm))
			}
			return e, nil
		}
		op := byte(0x85)
		if w == 1 {
			op = 0x84
		}
		e.emit(op)
		if o0.Kind == ir.OpReg {
			e.emitRM(prog, o0.Reg.Code(), o1)
		} else {
			e.emitRM(prog, o1.Reg.Code(), o0)
		}
		return e, nil
	}

	// ---- IMUL (2-op & 3-op) ----
	if (m == "imull" || m == "imul") && (nops == 2 || nops == 3) {
		if nops == 2 && o0.Kind == ir.OpImm && o1.Kind == ir.OpReg {
			sidx, imm := resolveOpSym(prog, o0)
			if sidx < 0 && fitsI8(imm) {
				e.emit(0x6B)
				e.emitRM(prog, o1.Reg.Code(), o1)
				e.emit(byte(int8(imm)))
			} else {
				e.emit(0x69)
				e.emitRM(prog, o1.Reg.Code(), o1)
				e.emitU32(uint32(imm))
			}
			return e, nil
		}
		if nops == 2 && o1.Kind == ir.OpReg {
			e.emit(0x0F, 0xAF)
			e.emitRM(prog, o1.Reg.Code(), o0)
			return e, nil
		}
		if nops == 3 && o0.Kind == ir.OpImm && ins.Ops[2].Kind == ir.OpReg {
			o2 := ins.Ops[2]
			sidx, imm := resolveOpSym(prog, o0)
			if sidx < 0 && fitsI8(imm) {
				e.emit(0x6B)
				e.emitRM(prog, o2.Reg.Code(), o1)
				e.emit(byte(int8(imm)))
			} else {
				e.emit(0x69)
				e.emitRM(prog, o2.Reg.Code(), o1)
				e.emitU32(uint32(imm))
			}
			return e, nil
		}
	}

	// ---- Bit scan / popcnt ----
	if nops == 2 && (m == "bsrl" || m == "bsfl" || m == "popcntl") {
		switch m {
		case "popcntl":
			e.emit(0xF3, 0x0F, 0xB8)
		case "bsrl":
			e.emit(0x0F, 0xBD)
		case "bsfl":
			e.emit(0x0F, 0xBC)
		}
		e.emitRM(prog, o1.Reg.Code(), o0)
		return e, nil
	}

	// ---- SSE / SSE2 ----
	if nops == 3 && (m == "shufps" || m == "shufpd" || m == "pshufd") && o0.Kind == ir.OpImm && ins.Ops[2].Kind == ir.OpReg {
		_, imm := resolveOpSym(prog, o0)
		o2 := ins.Ops[2]
		switch m {
		case "shufps":
			e.emit(0x0F, 0xC6)
		case "shufpd":
			e.emit(0x66, 0x0F, 0xC6)
		case "pshufd":
			e.emit(0x66, 0x0F, 0x70)
		}
		e.emitRM(prog, o2.Reg.Code(), o1)
		e.emit(byte(imm))
		return e, nil
	}
	if nops == 2 {
		// SSE/SSE2 load/store moves with bidirectional opcodes
		sseMoves := map[string][3]byte{
			"movss":  {0xF3, 0x10, 0x11},
			"movsd":  {0xF2, 0x10, 0x11},
			"movups": {0x00, 0x10, 0x11},
			"movupd": {0x66, 0x10, 0x11},
			"movaps": {0x00, 0x28, 0x29},
			"movapd": {0x66, 0x28, 0x29},
			"movdqa": {0x66, 0x6F, 0x7F},
			"movdqu": {0xF3, 0x6F, 0x7F},
			"movd":   {0x66, 0x6E, 0x7E},
		}
		if info, ok := sseMoves[m]; ok {
			if info[0] != 0 {
				e.emit(info[0])
			}
			e.emit(0x0F)
			if o1.Kind == ir.OpReg && o1.Reg.IsXMM() {
				e.emit(info[1])
				e.emitRM(prog, o1.Reg.Code(), o0)
			} else {
				e.emit(info[2])
				e.emitRM(prog, o0.Reg.Code(), o1)
			}
			return e, nil
		}
		if m == "movq" {
			if o1.Kind == ir.OpReg && o1.Reg.IsXMM() {
				e.emit(0xF3, 0x0F, 0x7E)
				e.emitRM(prog, o1.Reg.Code(), o0)
			} else {
				e.emit(0x66, 0x0F, 0xD6)
				e.emitRM(prog, o0.Reg.Code(), o1)
			}
			return e, nil
		}
		// SSE2 immediate shifts: psllw/pslld/psrlw/psrld/psraw/psrad $imm8, %xmm
		sseShifts := map[string][2]byte{
			"psrlw": {0x71, 2}, "psraw": {0x71, 4}, "psllw": {0x71, 6},
			"psrld": {0x72, 2}, "psrad": {0x72, 4}, "pslld": {0x72, 6},
			"psrlq": {0x73, 2}, "psllq": {0x73, 6},
		}
		if info, ok := sseShifts[m]; ok && o0.Kind == ir.OpImm && o1.Kind == ir.OpReg && o1.Reg.IsXMM() {
			_, imm := resolveOpSym(prog, o0)
			e.emit(0x66, 0x0F, info[0])
			e.emitRM(prog, int(info[1]), o1)
			e.emit(byte(imm))
			return e, nil
		}
		if seq, ok := sseTable[m]; ok {
			if seq[0] != 0 {
				e.emit(seq[0])
			}
			e.emit(0x0F, seq[1])
			e.emitRM(prog, o1.Reg.Code(), o0)
			return e, nil
		}
	}

	return e, fmt.Errorf("%s:%d: unsupported instruction %q (nops=%d)", filename, ins.Line, m, nops)
}

func isRelaxableBranch(prog *ir.Program, ins *ir.Instruction) bool {
	if len(ins.Ops) != 1 {
		return false
	}
	o0 := ins.Ops[0]
	if !o0.IsAbsMem() || o0.Sym == "" {
		return false
	}
	m := ins.Mnemonic
	isJ := m == "jmp" || m == "jmpl"
	if !isJ && strings.HasPrefix(m, "j") {
		_, isJ = ccTable[m[1:]]
	}
	if !isJ {
		return false
	}
	sidx := prog.FindSym(o0.Sym)
	if sidx < 0 {
		return false
	}
	sym := &prog.Syms[sidx]
	return sym.IsDefined && sym.Section == ir.SecText && !sym.IsGlobal
}

// MeasureInsns returns the exact encoded byte length of a sequence of
// instructions (using short-branch encoding for local branches).
func MeasureInsns(prog *ir.Program, insns []ir.Instruction) (int, error) {
	total := 0
	for i := range insns {
		enc, err := encodeOne(prog, &insns[i], false, 0, "<opt>")
		if err != nil {
			return 0, err
		}
		total += len(enc.bytes)
	}
	return total, nil
}

// Encode encodes all instructions in prog.Insns into prog.Text, resolves all
// .text symbol byte offsets, and records .text relocations.
func Encode(prog *ir.Program, filename string) error {
	n := len(prog.Insns)
	nearBr := make([]bool, n)

	// Iterative branch relaxation (rel8 -> rel32 until fixed point)
	for iter := 0; iter < 64; iter++ {
		var off uint32
		for i := 0; i < n; i++ {
			prog.Insns[i].Offset = off
			enc, err := encodeOne(prog, &prog.Insns[i], nearBr[i], off, filename)
			if err != nil {
				return err
			}
			off += uint32(len(enc.bytes))
		}
		for s := range prog.Syms {
			sym := &prog.Syms[s]
			if sym.IsDefined && sym.Section == ir.SecText {
				if sym.InsnIdx >= 0 && sym.InsnIdx < n {
					sym.Value = prog.Insns[sym.InsnIdx].Offset
				} else {
					sym.Value = off
				}
			}
		}
		changed := false
		for i := 0; i < n; i++ {
			if !nearBr[i] && isRelaxableBranch(prog, &prog.Insns[i]) {
				sidx := prog.FindSym(prog.Insns[i].Ops[0].Sym)
				rel := int64(prog.Syms[sidx].Value) - int64(prog.Insns[i].Offset+2)
				if !fitsI8(rel) {
					nearBr[i] = true
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}

	// Final emission pass with converged symbol offsets
	prog.Text = prog.Text[:0]
	for i := 0; i < n; i++ {
		off := uint32(len(prog.Text))
		prog.Insns[i].Offset = off
		enc, err := encodeOne(prog, &prog.Insns[i], nearBr[i], off, filename)
		if err != nil {
			return err
		}
		prog.Insns[i].Bytes = enc.bytes
		prog.Text = append(prog.Text, enc.bytes...)
		if enc.hasReloc {
			prog.AddReloc(ir.SecText, off+uint32(enc.relocOff), enc.relocType, enc.relocSym, enc.relocAddend)
		}
	}
	return nil
}
