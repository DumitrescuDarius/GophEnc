// Package opt implements size-optimizing peephole and instruction-sequence
// transformations on parsed x86-32 IR before machine-code emission.
package opt

import (
	"strings"

	"gophenc/internal/ir"
)

// FlagMask tracks EFLAGS liveness split between Carry Flag (CF), Zero Flag (ZF),
// and the remaining arithmetic/condition flags (SF, OF, PF, AF).
type FlagMask uint8

const (
	flagNone  FlagMask = 0
	flagCF    FlagMask = 1 << 0
	flagZF    FlagMask = 1 << 1
	flagOther FlagMask = 1 << 2
	flagAll   FlagMask = flagCF | flagZF | flagOther
)

// RegMask is a bitmask over the 8 x86-32 general-purpose registers (EAX..EDI).
type RegMask uint8

const (
	regNone RegMask = 0
	regEAX  RegMask = 1 << 0
	regECX  RegMask = 1 << 1
	regEDX  RegMask = 1 << 2
	regEBX  RegMask = 1 << 3
	regESP  RegMask = 1 << 4
	regEBP  RegMask = 1 << 5
	regESI  RegMask = 1 << 6
	regEDI  RegMask = 1 << 7
	regAll  RegMask = 0xFF
)

// gpIndex maps any 32/16/8-bit GP register to its parent 32-bit register index (0..7),
// or -1 for non-GP registers (XMM, ST, RegNone).
func gpIndex(r ir.RegID) int {
	switch {
	case r >= ir.RegEAX && r <= ir.RegEDI:
		return int(r - ir.RegEAX)
	case r >= ir.RegAX && r <= ir.RegDI:
		return int(r - ir.RegAX)
	case r >= ir.RegAL && r <= ir.RegBL:
		return int(r - ir.RegAL)
	case r >= ir.RegAH && r <= ir.RegBH:
		return int(r - ir.RegAH)
	default:
		return -1
	}
}

func regBit(r ir.RegID) RegMask {
	idx := gpIndex(r)
	if idx < 0 {
		return 0
	}
	return 1 << uint(idx)
}

func memReadRegs(op ir.Operand) RegMask {
	if op.Kind != ir.OpMem {
		return 0
	}
	return regBit(op.Base) | regBit(op.Index)
}

// Standard cdecl C/POSIX/math functions that never read EFLAGS or caller-saved
// registers (EAX, ECX, EDX) on entry, and clobber EAX, ECX, EDX, and EFLAGS.
var cdeclExtFuncs = map[string]bool{
	"printf": true, "scanf": true, "puts": true, "putchar": true, "getchar": true,
	"fgets": true, "fflush": true, "exit": true, "atoi": true,
	"malloc": true, "calloc": true, "realloc": true, "free": true,
	"memcpy": true, "memset": true, "strlen": true, "strcpy": true, "strcmp": true,
	"sinf": true, "cosf": true, "sqrtf": true, "logf": true, "log2f": true,
	"expf": true, "powf": true, "fabsf": true, "sqrt": true, "log": true, "exp": true,
}

type insnEffect struct {
	regRead   RegMask
	regWrite  RegMask // full 32-bit writes only (kills prior value)
	flagRead  FlagMask
	flagWrite FlagMask
	writesMem bool
	readsMem  bool
}

func ccFlagRead(cc string) FlagMask {
	switch cc {
	case "b", "c", "nae", "ae", "nb", "nc":
		return flagCF
	case "e", "z", "ne", "nz":
		return flagZF
	case "be", "na", "a", "nbe":
		return flagCF | flagZF
	case "l", "nge", "ge", "nl", "s", "ns", "p", "pe", "np", "po", "o", "no":
		return flagOther
	case "le", "ng", "g", "nle":
		return flagZF | flagOther
	default:
		return flagAll
	}
}

func isKnownCC(cc string) bool {
	switch cc {
	case "o", "no", "b", "c", "nae", "ae", "nb", "nc",
		"e", "z", "ne", "nz", "be", "na", "a", "nbe",
		"s", "ns", "p", "pe", "np", "po",
		"l", "nge", "ge", "nl", "le", "ng", "g", "nle":
		return true
	}
	return false
}

func analyzeEffect(prog *ir.Program, ins *ir.Instruction, retReadsFlags bool) insnEffect {
	m := ins.Mnemonic
	n := len(ins.Ops)
	var eff insnEffect

	// Add memory base/index reads for all operands first.
	for _, op := range ins.Ops {
		if op.Kind == ir.OpMem {
			eff.regRead |= memReadRegs(op)
			eff.readsMem = true
		}
	}

	// Prefix rep/repe/repne reads & modifies ECX and potentially skips 0 iterations.
	if ins.Prefix == ir.PrefixRep || ins.Prefix == ir.PrefixRepne {
		eff.regRead |= regECX | regESI | regEDI | regEAX
		eff.readsMem = true
		eff.writesMem = true
		return eff
	}

	// ---- Zero-operand instructions ----
	if n == 0 {
		switch m {
		case "ret", "retl":
			eff.regRead = regAll
			if retReadsFlags {
				eff.flagRead = flagAll
			}
			eff.readsMem = true
			return eff
		case "leave", "leavel":
			eff.regRead = regEBP
			eff.regWrite = regESP | regEBP
			eff.readsMem = true
			return eff
		case "nop":
			return eff
		case "cltd", "cdq":
			eff.regRead = regEAX
			eff.regWrite = regEDX
			return eff
		case "cwtl", "cwde":
			eff.regRead = regEAX
			return eff
		case "cwtd", "cwd":
			eff.regRead = regEAX
			return eff
		case "cbtw", "cbw":
			eff.regRead = regEAX
			return eff
		case "clc", "stc":
			eff.flagWrite = flagCF
			return eff
		case "cmc":
			eff.flagRead = flagCF
			eff.flagWrite = flagCF
			return eff
		case "cld", "std":
			return eff
		case "sahf":
			eff.regRead = regEAX
			eff.flagWrite = flagAll
			return eff
		case "lahf":
			eff.flagRead = flagAll
			eff.regRead = regEAX
			return eff
		case "pushfl", "pushf":
			eff.regRead = regESP
			eff.flagRead = flagAll
			eff.writesMem = true
			return eff
		case "popfl", "popf":
			eff.regRead = regESP
			eff.flagWrite = flagAll
			eff.readsMem = true
			return eff
		case "stosl", "stosw", "stosb":
			eff.regRead = regEAX | regEDI
			eff.writesMem = true
			return eff
		case "lodsl", "lodsb":
			eff.regRead = regESI
			if m == "lodsl" {
				eff.regWrite = regEAX
			} else {
				eff.regRead |= regEAX
			}
			eff.readsMem = true
			return eff
		case "movsl", "movsw", "movsb":
			eff.regRead = regESI | regEDI
			eff.readsMem = true
			eff.writesMem = true
			return eff
		case "scasl", "scasb":
			eff.regRead = regEAX | regEDI
			eff.flagWrite = flagAll
			eff.readsMem = true
			return eff
		case "cmpsl", "cmpsb":
			eff.regRead = regESI | regEDI
			eff.flagWrite = flagAll
			eff.readsMem = true
			return eff
		default:
			// Conservative fallback for x87/cpuid/rdtsc/etc.
			eff.regRead = regAll
			eff.flagRead = flagAll
			eff.readsMem = true
			eff.writesMem = true
			return eff
		}
	}

	o0 := ins.Ops[0]

	// ---- Branches & Calls ----
	if n == 1 && (m == "jmp" || m == "jmpl") {
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		}
		return eff
	}
	if n == 1 && strings.HasPrefix(m, "j") && isKnownCC(m[1:]) {
		eff.flagRead = ccFlagRead(m[1:])
		return eff
	}
	if n == 1 && (m == "loop" || m == "loope" || m == "loopz" || m == "loopne" || m == "loopnz" || m == "jecxz") {
		eff.regRead |= regECX
		if m != "loop" && m != "jecxz" {
			eff.flagRead = flagZF
		}
		return eff
	}
	if n == 1 && (m == "call" || m == "calll") {
		eff.regRead |= regESP
		eff.readsMem = true
		eff.writesMem = true
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		}
		if o0.IsAbsMem() && o0.Sym != "" {
			sidx := prog.FindSym(o0.Sym)
			isExt := sidx < 0 || !prog.Syms[sidx].IsDefined
			if isExt && cdeclExtFuncs[o0.Sym] {
				// Standard cdecl C function: reads stack & callee-saved regs (preserved),
				// does NOT read EAX/ECX/EDX or EFLAGS, and clobbers EAX/ECX/EDX + EFLAGS.
				eff.regRead |= regEBX | regEBP | regESI | regEDI
				eff.regWrite = regEAX | regECX | regEDX
				eff.flagWrite = flagAll
				return eff
			}
		}
		// Local or unknown call: conservatively assume all regs read.
		eff.regRead = regAll
		if retReadsFlags {
			eff.flagRead = flagAll
		}
		return eff
	}

	// ---- INT ----
	if n == 1 && m == "int" {
		// Linux int $0x80 syscall reads GP regs, writes EAX, does not read EFLAGS.
		eff.regRead = regAll
		eff.readsMem = true
		eff.writesMem = true
		return eff
	}

	// ---- RET $imm16 ----
	if n == 1 && (m == "ret" || m == "retl") {
		eff.regRead = regAll
		if retReadsFlags {
			eff.flagRead = flagAll
		}
		eff.readsMem = true
		return eff
	}

	// ---- ENTER ----
	if n == 2 && m == "enter" {
		eff.regRead = regESP | regEBP
		eff.writesMem = true
		return eff
	}

	// ---- PUSH / POP ----
	if n == 1 && (m == "pushl" || m == "push") {
		eff.regRead |= regESP
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		}
		eff.writesMem = true
		return eff
	}
	if n == 1 && (m == "popl" || m == "pop") {
		eff.regRead |= regESP
		eff.readsMem = true
		if o0.Kind == ir.OpReg && o0.Reg.IsR32() {
			eff.regWrite = regBit(o0.Reg)
		} else if o0.Kind == ir.OpMem {
			eff.writesMem = true
		}
		return eff
	}

	// ---- INC / DEC ----
	if n == 1 && (m == "incl" || m == "decl" || m == "inc" || m == "dec" ||
		m == "incb" || m == "decb" || m == "incw" || m == "decw") {
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		} else {
			eff.writesMem = true
		}
		eff.flagWrite = flagZF | flagOther // preserves CF!
		return eff
	}

	// ---- SETcc ----
	if n == 1 && strings.HasPrefix(m, "set") && isKnownCC(m[3:]) {
		eff.flagRead = ccFlagRead(m[3:])
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg) // partial write to 8-bit reg
		} else {
			eff.writesMem = true
		}
		return eff
	}

	// ---- Unary NOT / NEG / MUL / IMUL / DIV / IDIV ----
	if n == 1 {
		switch {
		case strings.HasPrefix(m, "not"):
			if o0.Kind == ir.OpReg {
				eff.regRead |= regBit(o0.Reg)
			} else {
				eff.writesMem = true
			}
			return eff
		case strings.HasPrefix(m, "neg"):
			if o0.Kind == ir.OpReg {
				eff.regRead |= regBit(o0.Reg)
			} else {
				eff.writesMem = true
			}
			eff.flagWrite = flagAll
			return eff
		case strings.HasPrefix(m, "mul") || strings.HasPrefix(m, "imul"):
			eff.regRead |= regEAX
			if o0.Kind == ir.OpReg {
				eff.regRead |= regBit(o0.Reg)
			}
			if m == "mull" || m == "mul" || m == "imull" || m == "imul" {
				eff.regWrite = regEDX
			}
			eff.flagWrite = flagAll
			return eff
		case strings.HasPrefix(m, "div") || strings.HasPrefix(m, "idiv"):
			eff.regRead |= regEAX | regEDX
			if o0.Kind == ir.OpReg {
				eff.regRead |= regBit(o0.Reg)
			}
			eff.flagWrite = flagAll
			return eff
		case m == "bswapl" || m == "bswap":
			if o0.Kind == ir.OpReg {
				eff.regRead |= regBit(o0.Reg)
			}
			return eff
		}
	}

	if n < 2 {
		eff.regRead = regAll
		eff.flagRead = flagAll
		eff.readsMem = true
		eff.writesMem = true
		return eff
	}
	o1 := ins.Ops[1]

	// ---- MOV / MOVZX / MOVSX / LEA ----
	if n == 2 && (m == "movl" || m == "mov" || m == "movb" || m == "movw" ||
		m == "movzbl" || m == "movzwl" || m == "movsbl" || m == "movswl" ||
		m == "movzbw" || m == "movsbw" || m == "leal" || m == "lea") {
		if m == "leal" || m == "lea" {
			eff.readsMem = false // lea computes address only
		}
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		}
		if o1.Kind == ir.OpReg {
			isFull32 := o1.Reg.IsR32() && m != "movb" && m != "movw" && m != "movzbw" && m != "movsbw"
			if isFull32 {
				eff.regWrite = regBit(o1.Reg)
			} else {
				eff.regRead |= regBit(o1.Reg) // partial write preserves upper bits
			}
		} else if o1.Kind == ir.OpMem {
			eff.writesMem = true
		}
		return eff
	}

	// ---- XCHG ----
	if n == 2 && (m == "xchgl" || m == "xchg") {
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		} else {
			eff.writesMem = true
		}
		if o1.Kind == ir.OpReg {
			eff.regRead |= regBit(o1.Reg)
		} else {
			eff.writesMem = true
		}
		return eff
	}

	// ---- ALU (add, or, adc, sbb, and, sub, xor, cmp) ----
	if alu, w, ok := parseALUName(m); ok && n == 2 {
		if alu == 2 || alu == 3 { // adc, sbb
			eff.flagRead = flagCF
		}
		eff.flagWrite = flagAll
		// Special case: xorl %r, %r or subl %r, %r kills %r without reading it!
		if w == 4 && (alu == 6 || alu == 5) && o0.Kind == ir.OpReg && o1.Kind == ir.OpReg && o0.Reg == o1.Reg && o0.Reg.IsR32() {
			eff.regWrite = regBit(o0.Reg)
			return eff
		}
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		}
		if o1.Kind == ir.OpReg {
			eff.regRead |= regBit(o1.Reg)
		} else if o1.Kind == ir.OpMem && alu != 7 { // cmp doesn't write mem
			eff.writesMem = true
		}
		return eff
	}

	// ---- TEST ----
	if n == 2 && (m == "testl" || m == "testb" || m == "testw" || m == "test") {
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		}
		if o1.Kind == ir.OpReg {
			eff.regRead |= regBit(o1.Reg)
		}
		eff.flagWrite = flagAll
		return eff
	}

	// ---- SHIFTS / ROTATES ----
	if isShiftName(m) {
		if strings.HasPrefix(m, "rcl") || strings.HasPrefix(m, "rcr") {
			eff.flagRead = flagCF
		}
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		}
		if o1.Kind == ir.OpReg {
			eff.regRead |= regBit(o1.Reg)
		} else if o1.Kind == ir.OpMem {
			eff.writesMem = true
		}
		// Only immediate non-zero shift counts unconditionally write flags.
		if o0.Kind == ir.OpImm && o0.Imm != 0 {
			eff.flagWrite = flagAll
		}
		return eff
	}

	// ---- IMUL 2-op / 3-op ----
	if (m == "imull" || m == "imul") && (n == 2 || n == 3) {
		if o0.Kind == ir.OpReg {
			eff.regRead |= regBit(o0.Reg)
		}
		if o1.Kind == ir.OpReg {
			eff.regRead |= regBit(o1.Reg)
		}
		if n == 3 && ins.Ops[2].Kind == ir.OpReg && ins.Ops[2].Reg.IsR32() {
			eff.regWrite = regBit(ins.Ops[2].Reg)
		}
		eff.flagWrite = flagAll
		return eff
	}

	// ---- CMOVcc ----
	if n == 2 && strings.HasPrefix(m, "cmov") {
		ccStr := m[4:]
		if len(ccStr) > 1 && strings.HasSuffix(ccStr, "l") && ccStr != "nl" {
			ccStr = ccStr[:len(ccStr)-1]
		}
		if isKnownCC(ccStr) {
			eff.flagRead = ccFlagRead(ccStr)
			if o0.Kind == ir.OpReg {
				eff.regRead |= regBit(o0.Reg)
			}
			if o1.Kind == ir.OpReg {
				eff.regRead |= regBit(o1.Reg) // conditional write -> still reads old value
			}
			return eff
		}
	}

	// ---- SSE / x87 / other instructions ----
	// Preserve flag liveness for SSE moves/arithmetic (except ucomi/comi which write flags).
	if m == "ucomiss" || m == "ucomisd" || m == "comiss" || m == "comisd" {
		eff.flagWrite = flagAll
		return eff
	}
	if strings.HasPrefix(m, "movss") || strings.HasPrefix(m, "movsd") ||
		strings.HasPrefix(m, "addss") || strings.HasPrefix(m, "addsd") ||
		strings.HasPrefix(m, "subss") || strings.HasPrefix(m, "subsd") ||
		strings.HasPrefix(m, "mulss") || strings.HasPrefix(m, "mulsd") ||
		strings.HasPrefix(m, "divss") || strings.HasPrefix(m, "divsd") ||
		strings.HasPrefix(m, "xorps") || strings.HasPrefix(m, "xorpd") {
		if o1.Kind == ir.OpMem {
			eff.writesMem = true
		}
		return eff
	}

	// Conservative fallback for any unrecognized instruction.
	eff.regRead = regAll
	eff.flagRead = flagAll
	eff.readsMem = true
	eff.writesMem = true
	return eff
}

func parseALUName(m string) (alu int, width int, ok bool) {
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

func isShiftName(m string) bool {
	for _, nm := range []string{"rol", "ror", "rcl", "rcr", "shl", "sal", "shr", "sar"} {
		if strings.HasPrefix(m, nm) {
			suf := m[len(nm):]
			if suf == "" || suf == "b" || suf == "w" || suf == "l" {
				return true
			}
		}
	}
	return false
}

// Liveness holds per-instruction CFG liveness and label-target information.
type Liveness struct {
	IsLabelTarget []bool
	LiveFlagsOut  []FlagMask
	LiveRegsOut   []RegMask
	Effects       []insnEffect
}

// AnalyzeLiveness runs backward fixed-point dataflow analysis over prog.Insns.
func AnalyzeLiveness(prog *ir.Program) *Liveness {
	n := len(prog.Insns)
	lv := &Liveness{
		IsLabelTarget: make([]bool, n+1),
		LiveFlagsOut:  make([]FlagMask, n),
		LiveRegsOut:   make([]RegMask, n),
		Effects:       make([]insnEffect, n),
	}
	if n == 0 {
		return lv
	}

	// Collect all referenced symbols so unreferenced local labels don't
	// unnecessarily split basic blocks.
	referenced := make(map[string]bool)
	for i := range prog.Insns {
		for _, op := range prog.Insns[i].Ops {
			if op.Sym != "" {
				referenced[op.Sym] = true
			}
		}
	}
	for _, r := range prog.Relocs {
		if r.SymIdx >= 0 && r.SymIdx < len(prog.Syms) {
			referenced[prog.Syms[r.SymIdx].Name] = true
		}
	}

	symToInsn := make(map[string]int, len(prog.Syms))
	for _, s := range prog.Syms {
		if s.IsDefined && s.Section == ir.SecText && s.InsnIdx >= 0 && s.InsnIdx <= n {
			symToInsn[s.Name] = s.InsnIdx
			if s.IsGlobal || referenced[s.Name] {
				lv.IsLabelTarget[s.InsnIdx] = true
			}
		}
	}

	// Check if any call in the program is immediately followed by a flag-reading instruction.
	// If not, `ret` does not need to preserve flags.
	retReadsFlags := false
	for i := 0; i+1 < n; i++ {
		if prog.Insns[i].Mnemonic == "call" || prog.Insns[i].Mnemonic == "calll" {
			nxt := analyzeEffect(prog, &prog.Insns[i+1], true)
			if nxt.flagRead != flagNone {
				retReadsFlags = true
				break
			}
		}
	}

	succs := make([][]int, n)
	for i := 0; i < n; i++ {
		ins := &prog.Insns[i]
		lv.Effects[i] = analyzeEffect(prog, ins, retReadsFlags)
		m := ins.Mnemonic

		if m == "ret" || m == "retl" {
			continue
		}
		if (m == "jmp" || m == "jmpl") && len(ins.Ops) == 1 {
			o0 := ins.Ops[0]
			if o0.IsAbsMem() && o0.Sym != "" {
				if tidx, ok := symToInsn[o0.Sym]; ok && tidx < n {
					succs[i] = []int{tidx}
				}
			}
			continue
		}
		if len(ins.Ops) == 1 && ((strings.HasPrefix(m, "j") && isKnownCC(m[1:])) ||
			m == "loop" || m == "loope" || m == "loopz" || m == "loopne" || m == "loopnz" || m == "jecxz") {
			if i+1 < n {
				succs[i] = append(succs[i], i+1)
			}
			o0 := ins.Ops[0]
			if o0.IsAbsMem() && o0.Sym != "" {
				if tidx, ok := symToInsn[o0.Sym]; ok && tidx < n {
					succs[i] = append(succs[i], tidx)
				}
			}
			continue
		}
		if i+1 < n {
			succs[i] = []int{i + 1}
		}
	}

	liveFlagsIn := make([]FlagMask, n)
	liveRegsIn := make([]RegMask, n)

	for iter := 0; iter < 64; iter++ {
		changed := false
		for i := n - 1; i >= 0; i-- {
			var fOut FlagMask
			var rOut RegMask
			if len(succs[i]) == 0 {
				m := prog.Insns[i].Mnemonic
				if m == "jmp" || m == "jmpl" {
					// External or indirect jmp: conservatively assume all live.
					rOut = regAll
					if retReadsFlags {
						fOut = flagAll
					}
				} else if m == "int" {
					// Exit syscall at end of .text does not fall through.
					rOut = regNone
					fOut = flagNone
				} else if m != "ret" && m != "retl" {
					// Fall-off end of .text
					rOut = regAll
					fOut = flagAll
				}
			} else {
				for _, s := range succs[i] {
					fOut |= liveFlagsIn[s]
					rOut |= liveRegsIn[s]
				}
			}
			eff := lv.Effects[i]
			fIn := eff.flagRead | (fOut &^ eff.flagWrite)
			rIn := eff.regRead | (rOut &^ eff.regWrite)

			if fOut != lv.LiveFlagsOut[i] || rOut != lv.LiveRegsOut[i] ||
				fIn != liveFlagsIn[i] || rIn != liveRegsIn[i] {
				lv.LiveFlagsOut[i] = fOut
				lv.LiveRegsOut[i] = rOut
				liveFlagsIn[i] = fIn
				liveRegsIn[i] = rIn
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	return lv
}
