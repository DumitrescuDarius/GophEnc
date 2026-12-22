package opt

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"gophenc/internal/ir"
	"gophenc/internal/x86"
)

// Level controls how aggressively the optimizer rewrites assembly sequences
// to compress the emitted x86-32 machine code.
type Level int

const (
	// Level0 disables optimization (output matches GNU `as --32` byte-for-byte).
	Level0 Level = 0
	// Level1 enables safe local peephole and constant/identity simplifications.
	Level1 Level = 1
	// Level2 enables liveness-driven and multi-instruction sequence rewrites.
	Level2 Level = 2
	// LevelSize (-Os / -Oz) prioritizes minimum machine-code byte size over speed.
	LevelSize Level = 3
)

func (l Level) String() string {
	switch l {
	case Level0:
		return "O0"
	case Level1:
		return "O1"
	case Level2:
		return "O2"
	case LevelSize:
		return "Os"
	default:
		return fmt.Sprintf("O%d", int(l))
	}
}

// ParseLevel parses an optimization level flag such as "0", "1", "2", "s", "z",
// "-O0", "-O1", "-O2", "-Os", or "-Oz".
func ParseLevel(s string) (Level, error) {
	t := strings.TrimPrefix(strings.TrimSpace(s), "-")
	t = strings.TrimPrefix(t, "O")
	t = strings.ToLower(t)
	switch t {
	case "0", "none":
		return Level0, nil
	case "1":
		return Level1, nil
	case "2":
		return Level2, nil
	case "s", "z", "size", "3", "42", "smol":
		return LevelSize, nil
	default:
		return Level0, fmt.Errorf("invalid optimization level %q (expected 0, 1, 2, or s)", s)
	}
}

// Stats summarizes the transformations applied during optimization.
type Stats struct {
	Passes      int
	Rewrites    int
	RuleCounts  map[string]int
	BytesSaved  int
	InsnsBefore int
	InsnsAfter  int
}

type candidate struct {
	consume int // number of input instructions replaced (1, 2, or 3)
	insns   []ir.Instruction
	rule    string
}

type memRegPair struct {
	mem ir.Operand
	reg ir.RegID
}

// regState tracks known 32-bit register constants, non-negativity, symbol
// addresses, and memory-to-register equivalences within a single basic block.
type regState struct {
	known    [8]bool
	val      [8]int32
	nonNeg   [8]bool
	symKnown [8]bool
	symName  [8]string
	symDisp  [8]int64
	memVals  []memRegPair
}

func (rs *regState) reset() {
	rs.known = [8]bool{}
	rs.nonNeg = [8]bool{}
	rs.symKnown = [8]bool{}
	rs.memVals = rs.memVals[:0]
}

func (rs *regState) dropMemUsingReg(r ir.RegID) {
	if len(rs.memVals) == 0 {
		return
	}
	idx := gpIndex(r)
	if idx < 0 {
		return
	}
	n := 0
	for _, mv := range rs.memVals {
		if gpIndex(mv.reg) == idx || gpIndex(mv.mem.Base) == idx || gpIndex(mv.mem.Index) == idx {
			continue
		}
		rs.memVals[n] = mv
		n++
	}
	rs.memVals = rs.memVals[:n]
}

func (rs *regState) clearMem() {
	rs.memVals = rs.memVals[:0]
}

func (rs *regState) setMemReg(mem ir.Operand, r ir.RegID) {
	// Never record if mem itself depends on r (e.g. movl (%eax), %eax).
	ridx := gpIndex(r)
	if ridx < 0 || gpIndex(mem.Base) == ridx || gpIndex(mem.Index) == ridx {
		return
	}
	for i := range rs.memVals {
		if sameOperand(rs.memVals[i].mem, mem) {
			rs.memVals[i].reg = r
			return
		}
	}
	rs.memVals = append(rs.memVals, memRegPair{mem: mem, reg: r})
}

func (rs *regState) findMemReg(mem ir.Operand) ir.RegID {
	for _, mv := range rs.memVals {
		if sameOperand(mv.mem, mem) {
			return mv.reg
		}
	}
	return ir.RegNone
}

func (rs *regState) invalidate(r ir.RegID) {
	if idx := gpIndex(r); idx >= 0 {
		rs.known[idx] = false
		rs.nonNeg[idx] = false
		rs.symKnown[idx] = false
	}
	rs.dropMemUsingReg(r)
}

func (rs *regState) setConst(r ir.RegID, v int32) {
	if idx := gpIndex(r); idx >= 0 {
		rs.known[idx] = true
		rs.val[idx] = v
		rs.nonNeg[idx] = v >= 0
		rs.symKnown[idx] = false
	}
	rs.dropMemUsingReg(r)
}

func (rs *regState) setSym(r ir.RegID, sym string, disp int64) {
	if idx := gpIndex(r); idx >= 0 {
		rs.known[idx] = false
		rs.nonNeg[idx] = false
		rs.symKnown[idx] = true
		rs.symName[idx] = sym
		rs.symDisp[idx] = disp
	}
	rs.dropMemUsingReg(r)
}

func (rs *regState) findConstReg(v int32) ir.RegID {
	for r := 0; r < 8; r++ {
		if rs.known[r] && rs.val[r] == v {
			return ir.RegEAX + ir.RegID(r)
		}
	}
	return ir.RegNone
}

func (rs *regState) findSymReg(sym string, disp int64) ir.RegID {
	for r := 0; r < 8; r++ {
		if rs.symKnown[r] && rs.symName[r] == sym && rs.symDisp[r] == disp {
			return ir.RegEAX + ir.RegID(r)
		}
	}
	return ir.RegNone
}

func (rs *regState) update(prog *ir.Program, ins *ir.Instruction, eff insnEffect) {
	m := ins.Mnemonic
	n := len(ins.Ops)

	// Calls, syscalls, indirect branches, string ops: conservatively reset or invalidate.
	if m == "call" || m == "calll" {
		if n == 1 && ins.Ops[0].IsAbsMem() && ins.Ops[0].Sym != "" && cdeclExtFuncs[ins.Ops[0].Sym] {
			rs.invalidate(ir.RegEAX)
			rs.invalidate(ir.RegECX)
			rs.invalidate(ir.RegEDX)
			rs.clearMem()
			return
		}
		rs.reset()
		return
	}
	if m == "int" || m == "ret" || m == "retl" || m == "jmp" || m == "jmpl" || ins.Prefix != ir.PrefixNone {
		rs.reset()
		return
	}

	// Track exact constant, non-negativity, symbol address, and memory-value effects.
	if n == 2 && (m == "movl" || m == "mov") {
		if ins.Ops[1].Kind == ir.OpReg && ins.Ops[1].Reg.IsR32() {
			dst := ins.Ops[1].Reg
			if imm, ok := resolveConstImm(prog, ins.Ops[0]); ok {
				rs.setConst(dst, imm)
				return
			}
			if ins.Ops[0].Kind == ir.OpImm && ins.Ops[0].Sym != "" {
				rs.setSym(dst, ins.Ops[0].Sym, ins.Ops[0].Imm)
				return
			}
			if ins.Ops[0].Kind == ir.OpReg && ins.Ops[0].Reg.IsR32() {
				sidx := gpIndex(ins.Ops[0].Reg)
				if sidx >= 0 && rs.known[sidx] {
					rs.setConst(dst, rs.val[sidx])
					return
				}
				if sidx >= 0 && rs.symKnown[sidx] {
					rs.setSym(dst, rs.symName[sidx], rs.symDisp[sidx])
					return
				}
				nn := sidx >= 0 && rs.nonNeg[sidx]
				rs.invalidate(dst)
				if didx := gpIndex(dst); didx >= 0 {
					rs.nonNeg[didx] = nn
				}
				return
			}
			if ins.Ops[0].Kind == ir.OpMem {
				rs.invalidate(dst)
				rs.setMemReg(ins.Ops[0], dst)
				return
			}
			rs.invalidate(dst)
			return
		}
		if ins.Ops[0].Kind == ir.OpReg && ins.Ops[0].Reg.IsR32() && ins.Ops[1].Kind == ir.OpMem {
			// Store to memory: clear old memVals (conservative aliasing), record new one.
			rs.clearMem()
			rs.setMemReg(ins.Ops[1], ins.Ops[0].Reg)
			return
		}
	}
	if n == 2 && (m == "movzbl" || m == "movzwl") && ins.Ops[1].Kind == ir.OpReg && ins.Ops[1].Reg.IsR32() {
		dst := ins.Ops[1].Reg
		rs.invalidate(dst)
		if didx := gpIndex(dst); didx >= 0 {
			rs.nonNeg[didx] = true
		}
		return
	}
	if n == 2 && (m == "andl" || m == "and") && ins.Ops[1].Kind == ir.OpReg && ins.Ops[1].Reg.IsR32() {
		dst := ins.Ops[1].Reg
		imm, ok := resolveConstImm(prog, ins.Ops[0])
		rs.invalidate(dst)
		if ok && imm >= 0 {
			if didx := gpIndex(dst); didx >= 0 {
				rs.nonNeg[didx] = true
			}
		}
		return
	}
	if n == 2 && (m == "shrl" || m == "shr") && ins.Ops[1].Kind == ir.OpReg && ins.Ops[1].Reg.IsR32() {
		dst := ins.Ops[1].Reg
		imm, ok := resolveConstImm(prog, ins.Ops[0])
		rs.invalidate(dst)
		if ok && imm >= 1 && imm <= 31 {
			if didx := gpIndex(dst); didx >= 0 {
				rs.nonNeg[didx] = true
			}
		}
		return
	}
	if n == 2 && (m == "leal" || m == "lea") && ins.Ops[0].IsAbsMem() && ins.Ops[0].Sym != "" &&
		ins.Ops[1].Kind == ir.OpReg && ins.Ops[1].Reg.IsR32() {
		rs.setSym(ins.Ops[1].Reg, ins.Ops[0].Sym, ins.Ops[0].Imm)
		return
	}
	if n == 2 && (m == "xorl" || m == "xor" || m == "subl" || m == "sub") &&
		ins.Ops[0].Kind == ir.OpReg && ins.Ops[1].Kind == ir.OpReg &&
		ins.Ops[0].Reg == ins.Ops[1].Reg && ins.Ops[0].Reg.IsR32() {
		rs.setConst(ins.Ops[0].Reg, 0)
		return
	}
	if n == 1 && (m == "incl" || m == "inc" || m == "decl" || m == "dec") &&
		ins.Ops[0].Kind == ir.OpReg && ins.Ops[0].Reg.IsR32() {
		idx := gpIndex(ins.Ops[0].Reg)
		if idx >= 0 && rs.known[idx] {
			if strings.HasPrefix(m, "inc") {
				rs.setConst(ins.Ops[0].Reg, rs.val[idx]+1)
			} else {
				rs.setConst(ins.Ops[0].Reg, rs.val[idx]-1)
			}
			return
		}
	}
	if n == 2 && (m == "addl" || m == "add" || m == "subl" || m == "sub") &&
		ins.Ops[1].Kind == ir.OpReg && ins.Ops[1].Reg.IsR32() {
		if imm, ok := resolveConstImm(prog, ins.Ops[0]); ok {
			idx := gpIndex(ins.Ops[1].Reg)
			if idx >= 0 && rs.known[idx] {
				if strings.HasPrefix(m, "add") {
					rs.setConst(ins.Ops[1].Reg, rs.val[idx]+imm)
				} else {
					rs.setConst(ins.Ops[1].Reg, rs.val[idx]-imm)
				}
				return
			}
		}
	}
	if n == 0 && (m == "cltd" || m == "cdq") {
		if rs.known[0] {
			if rs.val[0] >= 0 {
				rs.setConst(ir.RegEDX, 0)
			} else {
				rs.setConst(ir.RegEDX, -1)
			}
			return
		}
		if rs.nonNeg[0] {
			rs.setConst(ir.RegEDX, 0)
			return
		}
		rs.invalidate(ir.RegEDX)
		return
	}
	if n == 2 && (m == "xchgl" || m == "xchg") &&
		ins.Ops[0].Kind == ir.OpReg && ins.Ops[1].Kind == ir.OpReg &&
		ins.Ops[0].Reg.IsR32() && ins.Ops[1].Reg.IsR32() {
		i0, i1 := gpIndex(ins.Ops[0].Reg), gpIndex(ins.Ops[1].Reg)
		if i0 >= 0 && i1 >= 0 {
			rs.known[i0], rs.known[i1] = rs.known[i1], rs.known[i0]
			rs.val[i0], rs.val[i1] = rs.val[i1], rs.val[i0]
			rs.nonNeg[i0], rs.nonNeg[i1] = rs.nonNeg[i1], rs.nonNeg[i0]
			rs.symKnown[i0], rs.symKnown[i1] = rs.symKnown[i1], rs.symKnown[i0]
			rs.symName[i0], rs.symName[i1] = rs.symName[i1], rs.symName[i0]
			rs.symDisp[i0], rs.symDisp[i1] = rs.symDisp[i1], rs.symDisp[i0]
			rs.dropMemUsingReg(ins.Ops[0].Reg)
			rs.dropMemUsingReg(ins.Ops[1].Reg)
			return
		}
	}

	// Default: invalidate any register written (full or partial).
	if eff.writesMem {
		// pushl writes below esp (stack frame) without aliasing global/ebp vars unless base==esp.
		if n == 1 && (m == "pushl" || m == "push") {
			rs.invalidate(ir.RegESP)
		} else {
			rs.clearMem()
		}
	}
	if n == 1 && (m == "popl" || m == "pop") {
		rs.invalidate(ir.RegESP)
	}
	for r := 0; r < 8; r++ {
		if eff.regWrite&(1<<uint(r)) != 0 {
			rs.invalidate(ir.RegEAX + ir.RegID(r))
		}
	}
	// Also invalidate any destination register of a partial write or RMW op.
	if n >= 1 {
		last := ins.Ops[n-1]
		if last.Kind == ir.OpReg && m != "cmpl" && m != "cmp" && m != "cmpb" && m != "cmpw" &&
			m != "testl" && m != "test" && m != "testb" && m != "testw" &&
			m != "pushl" && m != "push" {
			rs.invalidate(last.Reg)
		}
	}
	if m == "mull" || m == "mul" || m == "imull" || m == "imul" || m == "divl" || m == "div" || m == "idivl" || m == "idiv" {
		if n == 1 {
			rs.invalidate(ir.RegEAX)
			rs.invalidate(ir.RegEDX)
		}
	}
	if m == "leave" || m == "leavel" || m == "enter" {
		rs.invalidate(ir.RegESP)
		rs.invalidate(ir.RegEBP)
	}
}

// Optimize rewrites instruction sequences in prog.Insns to minimize emitted
// x86-32 machine-code size at the requested optimization level.
func Optimize(prog *ir.Program, level Level) (*Stats, error) {
	st := &Stats{
		RuleCounts:  make(map[string]int),
		InsnsBefore: len(prog.Insns),
		InsnsAfter:  len(prog.Insns),
	}
	if level == Level0 || len(prog.Insns) == 0 {
		return st, nil
	}

	// Eliminate unreachable instructions / dead local functions first.
	if removed := eliminateUnreachable(prog); removed > 0 {
		st.Rewrites += removed
		st.RuleCounts["dead-unreachable"] += removed
	}

	for pass := 0; pass < 16; pass++ {
		st.Passes++
		lv := AnalyzeLiveness(prog)
		changed := false

		var rs regState
		i := 0
		for i < len(prog.Insns) {
			if lv.IsLabelTarget[i] {
				rs.reset()
			}

			cands := generateCandidates(prog, lv, &rs, i, level)
			bestIdx := -1
			bestSavings := 0

			for ci, c := range cands {
				if i+c.consume > len(prog.Insns) {
					continue
				}
				origBytes, err1 := x86.MeasureInsns(prog, prog.Insns[i:i+c.consume])
				candBytes, err2 := x86.MeasureInsns(prog, c.insns)
				if err1 != nil || err2 != nil {
					continue
				}
				savings := origBytes - candBytes
				if savings > bestSavings {
					bestSavings = savings
					bestIdx = ci
				}
			}

			if bestIdx >= 0 {
				chosen := cands[bestIdx]
				applyRewrite(prog, i, chosen.consume, chosen.insns)
				st.Rewrites++
				st.BytesSaved += bestSavings
				st.RuleCounts[chosen.rule]++
				changed = true
				// Re-analyze liveness after mutating instruction indices.
				lv = AnalyzeLiveness(prog)
				// Advance conservatively: recompute regState from scratch if needed,
				// or update across the replacement instructions.
				for k := 0; k < len(chosen.insns); k++ {
					eff := lv.Effects[i+k]
					rs.update(prog, &prog.Insns[i+k], eff)
				}
				i += len(chosen.insns)
				continue
			}

			rs.update(prog, &prog.Insns[i], lv.Effects[i])
			i++
		}

		if !changed {
			break
		}
	}

	if level >= LevelSize {
		// Longer sequence passes: tail-merging and repeated-sequence call-outlining.
		outlineTails(prog, st)
		outlineRepeated(prog, st)
		if saved := compactRodata(prog); saved > 0 {
			st.BytesSaved += saved
			st.RuleCounts["rodata-merge"]++
		}
	}

	st.InsnsAfter = len(prog.Insns)
	return st, nil
}

// eliminateUnreachable removes instructions that cannot be reached from any
// entry point (global .text symbols or .text symbols referenced by data).
func eliminateUnreachable(prog *ir.Program) int {
	n := len(prog.Insns)
	if n == 0 {
		return 0
	}

	symToInsn := make(map[string]int, len(prog.Syms))
	for _, s := range prog.Syms {
		if s.IsDefined && s.Section == ir.SecText && s.InsnIdx >= 0 && s.InsnIdx <= n {
			symToInsn[s.Name] = s.InsnIdx
		}
	}

	// If any indirect jump/call exists, bail out conservatively.
	for i := range prog.Insns {
		ins := &prog.Insns[i]
		m := ins.Mnemonic
		if (m == "jmp" || m == "jmpl" || m == "call" || m == "calll") && len(ins.Ops) == 1 {
			if !ins.Ops[0].IsAbsMem() || ins.Ops[0].Sym == "" {
				return 0
			}
		}
	}

	reachable := make([]bool, n)
	var queue []int
	mark := func(idx int) {
		if idx >= 0 && idx < n && !reachable[idx] {
			reachable[idx] = true
			queue = append(queue, idx)
		}
	}

	hasGlobalText := false
	for _, s := range prog.Syms {
		if s.IsDefined && s.Section == ir.SecText && s.IsGlobal {
			hasGlobalText = true
			mark(s.InsnIdx)
		}
	}
	for _, r := range prog.Relocs {
		if r.SymIdx >= 0 && r.SymIdx < len(prog.Syms) {
			s := &prog.Syms[r.SymIdx]
			if s.IsDefined && s.Section == ir.SecText {
				mark(s.InsnIdx)
			}
		}
	}
	// Also mark any .text symbol whose address is taken as an immediate/mem operand.
	for i := range prog.Insns {
		ins := &prog.Insns[i]
		m := ins.Mnemonic
		isDirectBranchOrCall := (m == "jmp" || m == "jmpl" || m == "call" || m == "calll" ||
			(strings.HasPrefix(m, "j") && isKnownCC(m[1:])) ||
			m == "loop" || m == "loope" || m == "loopz" || m == "loopne" || m == "loopnz" || m == "jecxz")
		if isDirectBranchOrCall {
			continue
		}
		for _, op := range ins.Ops {
			if op.Sym != "" {
				if idx, ok := symToInsn[op.Sym]; ok {
					mark(idx)
				}
			}
		}
	}
	if !hasGlobalText {
		mark(0)
	}

	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		ins := &prog.Insns[i]
		m := ins.Mnemonic

		if m == "ret" || m == "retl" {
			continue
		}
		if (m == "jmp" || m == "jmpl") && len(ins.Ops) == 1 {
			if idx, ok := symToInsn[ins.Ops[0].Sym]; ok {
				mark(idx)
			}
			continue
		}
		if (m == "call" || m == "calll") && len(ins.Ops) == 1 {
			if idx, ok := symToInsn[ins.Ops[0].Sym]; ok {
				mark(idx)
			}
			mark(i + 1)
			continue
		}
		if len(ins.Ops) == 1 && ((strings.HasPrefix(m, "j") && isKnownCC(m[1:])) ||
			m == "loop" || m == "loope" || m == "loopz" || m == "loopne" || m == "loopnz" || m == "jecxz") {
			if idx, ok := symToInsn[ins.Ops[0].Sym]; ok {
				mark(idx)
			}
			mark(i + 1)
			continue
		}
		mark(i + 1)
	}

	removed := 0
	oldToNew := make([]int, n+1)
	var kept []ir.Instruction
	for i := 0; i < n; i++ {
		oldToNew[i] = len(kept)
		if reachable[i] {
			kept = append(kept, prog.Insns[i])
		} else {
			removed++
		}
	}
	oldToNew[n] = len(kept)
	if removed == 0 {
		return 0
	}

	prog.Insns = kept
	for s := range prog.Syms {
		sym := &prog.Syms[s]
		if sym.IsDefined && sym.Section == ir.SecText && sym.InsnIdx >= 0 && sym.InsnIdx <= n {
			sym.InsnIdx = oldToNew[sym.InsnIdx]
		}
	}
	return removed
}

// compactRodata deduplicates, tail-merges, and strips unreferenced local
// string/constant chunks in .rodata.
func compactRodata(prog *ir.Program) int {
	if len(prog.Rodata) == 0 {
		return 0
	}
	// Bail out if aligned SSE moves are used (they require 16-byte alignment).
	for i := range prog.Insns {
		switch prog.Insns[i].Mnemonic {
		case "movaps", "movapd", "movdqa":
			return 0
		}
	}

	type roSpan struct {
		symIdx int
		start  uint32
		end    uint32
		data   []byte
		used   bool
	}
	var spans []roSpan
	for i, s := range prog.Syms {
		if s.IsEqu || !s.IsDefined || s.Section != ir.SecRodata {
			continue
		}
		if s.IsGlobal {
			return 0 // preserve exact layout if any .rodata symbol is global
		}
		spans = append(spans, roSpan{symIdx: i, start: s.Value})
	}
	if len(spans) == 0 {
		return 0
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	if spans[0].start != 0 {
		return 0 // anonymous prefix data
	}
	for i := range spans {
		if i+1 < len(spans) {
			if spans[i+1].start == spans[i].start {
				return 0 // aliased labels at same offset
			}
			spans[i].end = spans[i+1].start
		} else {
			spans[i].end = uint32(len(prog.Rodata))
		}
		spans[i].data = prog.Rodata[spans[i].start:spans[i].end]
	}

	// Check all references to .rodata symbols; bail out if any uses a non-zero offset.
	symToSpan := make(map[string]int, len(spans))
	for i, sp := range spans {
		symToSpan[prog.Syms[sp.symIdx].Name] = i
	}
	for i := range prog.Insns {
		for _, op := range prog.Insns[i].Ops {
			if idx, ok := symToSpan[op.Sym]; ok {
				if op.Imm != 0 {
					return 0
				}
				spans[idx].used = true
			}
		}
	}
	for _, r := range prog.Relocs {
		if r.SymIdx >= 0 && r.SymIdx < len(prog.Syms) {
			if idx, ok := symToSpan[prog.Syms[r.SymIdx].Name]; ok {
				if r.Addend != 0 {
					return 0
				}
				spans[idx].used = true
			}
		}
	}

	// Order used spans longest-first so shorter strings can tail-merge into longer ones.
	var order []int
	for i, sp := range spans {
		if sp.used {
			order = append(order, i)
		}
	}
	sort.Slice(order, func(a, b int) bool {
		return len(spans[order[a]].data) > len(spans[order[b]].data)
	})

	var newRo []byte
	newOff := make([]uint32, len(spans))
	for _, idx := range order {
		chunk := spans[idx].data
		if pos := bytes.Index(newRo, chunk); pos >= 0 {
			newOff[idx] = uint32(pos)
		} else {
			newOff[idx] = uint32(len(newRo))
			newRo = append(newRo, chunk...)
		}
	}

	saved := len(prog.Rodata) - len(newRo)
	if saved <= 0 {
		return 0
	}
	prog.Rodata = newRo
	for i, sp := range spans {
		if sp.used {
			prog.Syms[sp.symIdx].Value = newOff[i]
		} else {
			prog.Syms[sp.symIdx].Value = 0
		}
	}
	return saved
}

// applyRewrite replaces prog.Insns[idx : idx+consume] with repl and updates
// all .text symbol InsnIdx offsets.
func applyRewrite(prog *ir.Program, idx, consume int, repl []ir.Instruction) {
	delta := len(repl) - consume
	oldEnd := idx + consume

	newInsns := make([]ir.Instruction, 0, len(prog.Insns)+delta)
	newInsns = append(newInsns, prog.Insns[:idx]...)
	newInsns = append(newInsns, repl...)
	newInsns = append(newInsns, prog.Insns[oldEnd:]...)
	prog.Insns = newInsns

	for s := range prog.Syms {
		sym := &prog.Syms[s]
		if sym.IsDefined && sym.Section == ir.SecText {
			if sym.InsnIdx >= oldEnd {
				sym.InsnIdx += delta
			} else if sym.InsnIdx > idx {
				// Passive unreferenced local label inside merged sequence.
				sym.InsnIdx = idx
			}
		}
	}
}

// ---------------- Operand & Instruction Constructors ----------------

func regOp(r ir.RegID) ir.Operand {
	return ir.Operand{Kind: ir.OpReg, Reg: r, Base: ir.RegNone, Index: ir.RegNone, Scale: 1}
}

func immOp(v int64) ir.Operand {
	return ir.Operand{Kind: ir.OpImm, Imm: v, Reg: ir.RegNone, Base: ir.RegNone, Index: ir.RegNone, Scale: 1}
}

func symImmOp(sym string, disp int64) ir.Operand {
	return ir.Operand{Kind: ir.OpImm, Sym: sym, Imm: disp, Reg: ir.RegNone, Base: ir.RegNone, Index: ir.RegNone, Scale: 1}
}

func makeInsn(line int, mnem string, ops ...ir.Operand) ir.Instruction {
	return ir.Instruction{Mnemonic: mnem, Ops: ops, Line: line}
}

func fitsI8(v int64) bool { return v >= -128 && v <= 127 }

// resolveConstImm returns (val, true) if op is an immediate with no non-.equ symbol.
func resolveConstImm(prog *ir.Program, op ir.Operand) (int32, bool) {
	if op.Kind != ir.OpImm {
		return 0, false
	}
	v := op.Imm
	if op.Sym != "" {
		idx := prog.FindSym(op.Sym)
		if idx < 0 || !prog.Syms[idx].IsEqu {
			return 0, false
		}
		v += int64(int32(prog.Syms[idx].Value))
	}
	return int32(v), true
}

func low8Reg(r ir.RegID) (ir.RegID, bool) {
	switch r {
	case ir.RegEAX:
		return ir.RegAL, true
	case ir.RegECX:
		return ir.RegCL, true
	case ir.RegEDX:
		return ir.RegDL, true
	case ir.RegEBX:
		return ir.RegBL, true
	default:
		return ir.RegNone, false
	}
}

func low16Reg(r ir.RegID) (ir.RegID, bool) {
	if r >= ir.RegEAX && r <= ir.RegEDI {
		return ir.RegAX + (r - ir.RegEAX), true
	}
	return ir.RegNone, false
}

func memBaseDispOp(base ir.RegID, disp int64) ir.Operand {
	return ir.Operand{Kind: ir.OpMem, Reg: ir.RegNone, Base: base, Index: ir.RegNone, Scale: 1, Imm: disp, HasParens: true}
}

func high8Reg(r ir.RegID) (ir.RegID, bool) {
	switch r {
	case ir.RegEAX:
		return ir.RegAH, true
	case ir.RegECX:
		return ir.RegCH, true
	case ir.RegEDX:
		return ir.RegDH, true
	case ir.RegEBX:
		return ir.RegBH, true
	default:
		return ir.RegNone, false
	}
}

func sameOperand(a, b ir.Operand) bool {
	return a.Kind == b.Kind && a.Reg == b.Reg && a.Imm == b.Imm &&
		a.Sym == b.Sym && a.Base == b.Base && a.Index == b.Index &&
		a.Scale == b.Scale && a.HasParens == b.HasParens
}

// findDeadGP32 returns a GP32 register (not ESP) that is dead at liveOut, or RegNone.
func findDeadGP32(liveOut RegMask) ir.RegID {
	// Prefer caller-saved regs first: EAX, ECX, EDX, then others (never ESP).
	order := []ir.RegID{ir.RegEAX, ir.RegECX, ir.RegEDX, ir.RegEBX, ir.RegESI, ir.RegEDI, ir.RegEBP}
	for _, r := range order {
		if liveOut&regBit(r) == 0 {
			return r
		}
	}
	return ir.RegNone
}

// ---------------- Candidate Generation (1-, 2-, and 3-insn Sequences) ----------------

func generateCandidates(prog *ir.Program, lv *Liveness, rs *regState, i int, level Level) []candidate {
	var out []candidate
	n := len(prog.Insns)
	in0 := &prog.Insns[i]
	if in0.Prefix != ir.PrefixNone {
		return nil
	}
	line := in0.Line
	flagsLive0 := lv.LiveFlagsOut[i]
	regsLive0 := lv.LiveRegsOut[i]

	// ==================== LONG SEQUENCES (3..9 INSNS) ====================
	if level >= Level2 {
		if c := foldSubEspStores(prog, lv, i); c != nil {
			out = append(out, *c)
		}
	}

	// ==================== 3-INSTRUCTION SEQUENCES ====================
	if i+2 < n && !lv.IsLabelTarget[i+1] && !lv.IsLabelTarget[i+2] {
		in1 := &prog.Insns[i+1]
		in2 := &prog.Insns[i+2]

		// (-Os) Function prologue + stack frame alloc:
		//   pushl %ebp; movl %esp, %ebp; subl $N, %esp  (6-9B) -> enter $N, $0 (4B)
		// Despised by CPU pipelines since the 80286, beloved by 4k intros.
		if level >= LevelSize && lv.LiveFlagsOut[i+2] == flagNone &&
			(in0.Mnemonic == "pushl" || in0.Mnemonic == "push") && len(in0.Ops) == 1 &&
			in0.Ops[0].Kind == ir.OpReg && in0.Ops[0].Reg == ir.RegEBP &&
			(in1.Mnemonic == "movl" || in1.Mnemonic == "mov") && len(in1.Ops) == 2 &&
			in1.Ops[0].Kind == ir.OpReg && in1.Ops[0].Reg == ir.RegESP &&
			in1.Ops[1].Kind == ir.OpReg && in1.Ops[1].Reg == ir.RegEBP &&
			(in2.Mnemonic == "subl" || in2.Mnemonic == "sub") && len(in2.Ops) == 2 &&
			in2.Ops[1].Kind == ir.OpReg && in2.Ops[1].Reg == ir.RegESP {
			if imm, ok := resolveConstImm(prog, in2.Ops[0]); ok && imm > 0 && imm <= 65535 {
				out = append(out, candidate{
					consume: 3,
					insns:   []ir.Instruction{makeInsn(line, "enter", immOp(int64(imm)), immOp(0))},
					rule:    "prologue-enter",
				})
			}
		}
	}

	// ==================== 2-INSTRUCTION SEQUENCES ====================
	if i+1 < n && !lv.IsLabelTarget[i+1] {
		in1 := &prog.Insns[i+1]
		flagsLive1 := lv.LiveFlagsOut[i+1]

		// (-O1) Epilogue: movl %ebp, %esp; popl %ebp (3B) -> leave (1B)
		if (in0.Mnemonic == "movl" || in0.Mnemonic == "mov") && len(in0.Ops) == 2 &&
			in0.Ops[0].Kind == ir.OpReg && in0.Ops[0].Reg == ir.RegEBP &&
			in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg == ir.RegESP &&
			(in1.Mnemonic == "popl" || in1.Mnemonic == "pop") && len(in1.Ops) == 1 &&
			in1.Ops[0].Kind == ir.OpReg && in1.Ops[0].Reg == ir.RegEBP {
			out = append(out, candidate{
				consume: 2,
				insns:   []ir.Instruction{makeInsn(line, "leave")},
				rule:    "epilogue-leave",
			})
		}

		// (-O1) Dead addl/subl $N, %esp right before `leave` (leave sets esp = ebp)
		if (in0.Mnemonic == "addl" || in0.Mnemonic == "add" || in0.Mnemonic == "subl" || in0.Mnemonic == "sub") &&
			len(in0.Ops) == 2 && in0.Ops[0].Kind == ir.OpImm &&
			in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg == ir.RegESP &&
			(in1.Mnemonic == "leave" || in1.Mnemonic == "leavel") && len(in1.Ops) == 0 &&
			flagsLive0 == flagNone {
			out = append(out, candidate{
				consume: 2,
				insns:   []ir.Instruction{*in1},
				rule:    "dead-esp-before-leave",
			})
		}

		// (-O1) pushl %r; popl %r (2B) -> eliminate
		if (in0.Mnemonic == "pushl" || in0.Mnemonic == "push") && len(in0.Ops) == 1 &&
			(in1.Mnemonic == "popl" || in1.Mnemonic == "pop") && len(in1.Ops) == 1 &&
			in0.Ops[0].Kind == ir.OpReg && in1.Ops[0].Kind == ir.OpReg &&
			in0.Ops[0].Reg == in1.Ops[0].Reg {
			out = append(out, candidate{
				consume: 2,
				insns:   nil,
				rule:    "push-pop-same",
			})
		}

		// (-O1) movl %r1, %r2; movl %r2, %r1 (4B) -> movl %r1, %r2 (2B)
		if (in0.Mnemonic == "movl" || in0.Mnemonic == "mov") && len(in0.Ops) == 2 &&
			(in1.Mnemonic == "movl" || in1.Mnemonic == "mov") && len(in1.Ops) == 2 &&
			in0.Ops[0].Kind == ir.OpReg && in0.Ops[1].Kind == ir.OpReg &&
			in1.Ops[0].Kind == ir.OpReg && in1.Ops[1].Kind == ir.OpReg &&
			in0.Ops[0].Reg.IsR32() && in0.Ops[1].Reg.IsR32() &&
			((in0.Ops[0].Reg == in1.Ops[1].Reg && in0.Ops[1].Reg == in1.Ops[0].Reg) ||
				(in0.Ops[0].Reg == in1.Ops[0].Reg && in0.Ops[1].Reg == in1.Ops[1].Reg)) {
			out = append(out, candidate{
				consume: 2,
				insns:   []ir.Instruction{*in0},
				rule:    "redundant-mov-pair",
			})
		}

		// (-O1) Combine adjacent addl/subl $imm, %r on the same register (flags dead on first)
		if (in0.Mnemonic == "addl" || in0.Mnemonic == "add" || in0.Mnemonic == "subl" || in0.Mnemonic == "sub") &&
			(in1.Mnemonic == "addl" || in1.Mnemonic == "add" || in1.Mnemonic == "subl" || in1.Mnemonic == "sub") &&
			len(in0.Ops) == 2 && len(in1.Ops) == 2 &&
			in0.Ops[1].Kind == ir.OpReg && in1.Ops[1].Kind == ir.OpReg &&
			in0.Ops[1].Reg == in1.Ops[1].Reg && in0.Ops[1].Reg.IsR32() &&
			flagsLive0 == flagNone {
			c0, ok0 := resolveConstImm(prog, in0.Ops[0])
			c1, ok1 := resolveConstImm(prog, in1.Ops[0])
			if ok0 && ok1 {
				if strings.HasPrefix(in0.Mnemonic, "sub") {
					c0 = -c0
				}
				if strings.HasPrefix(in1.Mnemonic, "sub") {
					c1 = -c1
				}
				sum := int64(c0) + int64(c1)
				dst := in0.Ops[1].Reg
				if sum == 0 && flagsLive1 == flagNone {
					out = append(out, candidate{
						consume: 2,
						insns:   nil,
						rule:    "combine-add-sub-zero",
					})
				} else if sum > 0 && sum <= 0x7FFFFFFF && flagsLive1 == flagNone {
					out = append(out, candidate{
						consume: 2,
						insns:   []ir.Instruction{makeInsn(line, "addl", immOp(sum), regOp(dst))},
						rule:    "combine-add-sub",
					})
				} else if sum < 0 && -sum <= 0x7FFFFFFF && flagsLive1 == flagNone {
					out = append(out, candidate{
						consume: 2,
						insns:   []ir.Instruction{makeInsn(line, "subl", immOp(-sum), regOp(dst))},
						rule:    "combine-add-sub",
					})
				}
			}
		}

		// (-O2) subl $N, %esp; movl src, (%esp) -> [subl $(N-4), %esp;] pushl src (saves 2-8B)
		if level >= Level2 && flagsLive0 == flagNone &&
			(in0.Mnemonic == "subl" || in0.Mnemonic == "sub") && len(in0.Ops) == 2 &&
			in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg == ir.RegESP &&
			(in1.Mnemonic == "movl" || in1.Mnemonic == "mov") && len(in1.Ops) == 2 &&
			in1.Ops[1].Kind == ir.OpMem && in1.Ops[1].Base == ir.RegESP &&
			in1.Ops[1].Index == ir.RegNone && in1.Ops[1].Imm == 0 && in1.Ops[1].Sym == "" {
			if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok && imm >= 4 {
				src := in1.Ops[0]
				// Don't fold if src uses %esp (since pushl evaluates src before decrementing esp).
				if !(src.Kind == ir.OpReg && src.Reg == ir.RegESP) &&
					!(src.Kind == ir.OpMem && (src.Base == ir.RegESP || src.Index == ir.RegESP)) {
					if imm == 4 {
						out = append(out, candidate{
							consume: 2,
							insns:   []ir.Instruction{makeInsn(line, "pushl", src)},
							rule:    "sub-esp-mov-to-push",
						})
					} else {
						out = append(out, candidate{
							consume: 2,
							insns: []ir.Instruction{
								makeInsn(line, "subl", immOp(int64(imm-4)), regOp(ir.RegESP)),
								makeInsn(in1.Line, "pushl", src),
							},
							rule: "sub-esp-mov-to-push",
						})
					}
				}
			}
		}

		// (-O2) Duplicate pushl of large imm/sym/mem -> load into dead reg once, push twice (saves 3-5B)
		if level >= Level2 &&
			(in0.Mnemonic == "pushl" || in0.Mnemonic == "push") && len(in0.Ops) == 1 &&
			(in1.Mnemonic == "pushl" || in1.Mnemonic == "push") && len(in1.Ops) == 1 &&
			in0.Ops[0].Kind != ir.OpReg && sameOperand(in0.Ops[0], in1.Ops[0]) {
			if dead := findDeadGP32(lv.LiveRegsOut[i+1]); dead != ir.RegNone {
				// Make sure operand doesn't read `dead` as base/index.
				if !(in0.Ops[0].Kind == ir.OpMem && (in0.Ops[0].Base == dead || in0.Ops[0].Index == dead)) {
					out = append(out, candidate{
						consume: 2,
						insns: []ir.Instruction{
							makeInsn(line, "movl", in0.Ops[0], regOp(dead)),
							makeInsn(line, "pushl", regOp(dead)),
							makeInsn(in1.Line, "pushl", regOp(dead)),
						},
						rule: "dup-push-via-reg",
					})
				}
			}
		}

		// (-O2) Redundant load after store: movl %r, mem; movl mem, %r -> movl %r, mem
		if level >= Level2 &&
			(in0.Mnemonic == "movl" || in0.Mnemonic == "mov") && len(in0.Ops) == 2 &&
			(in1.Mnemonic == "movl" || in1.Mnemonic == "mov") && len(in1.Ops) == 2 &&
			in0.Ops[0].Kind == ir.OpReg && in0.Ops[0].Reg.IsR32() && in0.Ops[1].Kind == ir.OpMem &&
			in1.Ops[1].Kind == ir.OpReg && in1.Ops[1].Reg == in0.Ops[0].Reg &&
			sameOperand(in0.Ops[1], in1.Ops[0]) {
			out = append(out, candidate{
				consume: 2,
				insns:   []ir.Instruction{*in0},
				rule:    "redundant-load-after-store",
			})
		}

		// (-O2) Tail call: call sym; ret (6B) -> jmp sym (2-5B)
		if level >= Level2 &&
			(in0.Mnemonic == "call" || in0.Mnemonic == "calll") && len(in0.Ops) == 1 &&
			in0.Ops[0].IsAbsMem() && in0.Ops[0].Sym != "" &&
			(in1.Mnemonic == "ret" || in1.Mnemonic == "retl") && len(in1.Ops) == 0 {
			sidx := prog.FindSym(in0.Ops[0].Sym)
			// Avoid PIC `call next_insn` idiom.
			if sidx < 0 || !prog.Syms[sidx].IsDefined || prog.Syms[sidx].InsnIdx != i+1 {
				out = append(out, candidate{
					consume: 2,
					insns:   []ir.Instruction{makeInsn(line, "jmp", in0.Ops[0])},
					rule:    "tail-call-jmp",
				})
			}
		}

		// (-O2) movl $imm/sym, %r1; movl $imm/sym, %r2 (10B) -> movl $imm/sym, %r1; movl %r1, %r2 (7B)
		if level >= Level2 &&
			(in0.Mnemonic == "movl" || in0.Mnemonic == "mov") && len(in0.Ops) == 2 &&
			(in1.Mnemonic == "movl" || in1.Mnemonic == "mov") && len(in1.Ops) == 2 &&
			in0.Ops[0].Kind == ir.OpImm && in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg.IsR32() &&
			in1.Ops[0].Kind == ir.OpImm && in1.Ops[1].Kind == ir.OpReg && in1.Ops[1].Reg.IsR32() &&
			in0.Ops[1].Reg != in1.Ops[1].Reg && sameOperand(in0.Ops[0], in1.Ops[0]) {
			out = append(out, candidate{
				consume: 2,
				insns: []ir.Instruction{
					*in0,
					makeInsn(in1.Line, "movl", regOp(in0.Ops[1].Reg), regOp(in1.Ops[1].Reg)),
				},
				rule: "dup-imm-load",
			})
		}
	}

	// ==================== 1-INSTRUCTION REWRITES ====================
	m := in0.Mnemonic
	nops := len(in0.Ops)

	// (-O1) Jump to immediately following instruction -> eliminate
	if nops == 1 && (m == "jmp" || m == "jmpl" || (strings.HasPrefix(m, "j") && isKnownCC(m[1:]))) &&
		in0.Ops[0].IsAbsMem() && in0.Ops[0].Sym != "" {
		if sidx := prog.FindSym(in0.Ops[0].Sym); sidx >= 0 && prog.Syms[sidx].IsDefined &&
			prog.Syms[sidx].Section == ir.SecText && prog.Syms[sidx].InsnIdx == i+1 {
			out = append(out, candidate{consume: 1, insns: nil, rule: "jump-to-next"})
		}
	}

	// (-O1) movl %r, %r -> eliminate
	if nops == 2 && (m == "movl" || m == "mov") &&
		in0.Ops[0].Kind == ir.OpReg && in0.Ops[1].Kind == ir.OpReg &&
		in0.Ops[0].Reg == in0.Ops[1].Reg {
		out = append(out, candidate{consume: 1, insns: nil, rule: "mov-self"})
	}

	// (-O2) movl %r, %eax -> xchgl %eax, %r (1B vs 2B) when %r is dead;
	//       movl %eax, %r -> xchgl %eax, %r (1B vs 2B) when %eax is dead.
	if level >= Level2 && nops == 2 && (m == "movl" || m == "mov") &&
		in0.Ops[0].Kind == ir.OpReg && in0.Ops[1].Kind == ir.OpReg &&
		in0.Ops[0].Reg.IsR32() && in0.Ops[1].Reg.IsR32() &&
		in0.Ops[0].Reg != in0.Ops[1].Reg {
		src, dst := in0.Ops[0].Reg, in0.Ops[1].Reg
		if dst == ir.RegEAX && src != ir.RegESP && regsLive0&regBit(src) == 0 {
			out = append(out, candidate{
				consume: 1,
				insns:   []ir.Instruction{makeInsn(line, "xchgl", regOp(ir.RegEAX), regOp(src))},
				rule:    "mov-to-xchg",
			})
		} else if src == ir.RegEAX && dst != ir.RegESP && regsLive0&regEAX == 0 {
			out = append(out, candidate{
				consume: 1,
				insns:   []ir.Instruction{makeInsn(line, "xchgl", regOp(ir.RegEAX), regOp(dst))},
				rule:    "mov-to-xchg",
			})
		}
	}

	// (-O1/-O2/-Os) movl $imm, %r32
	if nops == 2 && (m == "movl" || m == "mov") &&
		in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg.IsR32() {
		dst := in0.Ops[1].Reg
		if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok {
			didx := gpIndex(dst)

			// (-O1) Already holds exact constant -> eliminate (0B!)
			if didx >= 0 && rs.known[didx] && rs.val[didx] == imm {
				out = append(out, candidate{consume: 1, insns: nil, rule: "redundant-const-load"})
			}

			// (-O1) Relative to current value of dst: incl / decl / negl / notl / addl
			if didx >= 0 && rs.known[didx] {
				prev := rs.val[didx]
				if imm == prev+1 && flagsLive0&flagCF == 0 && (flagsLive0 == flagNone) {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "incl", regOp(dst))},
						rule:    "const-delta-inc",
					})
				}
				if imm == prev-1 && flagsLive0 == flagNone {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "decl", regOp(dst))},
						rule:    "const-delta-dec",
					})
				}
				if imm == ^prev {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "notl", regOp(dst))},
						rule:    "const-not",
					})
				}
				if imm == -prev && flagsLive0 == flagNone {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "negl", regOp(dst))},
						rule:    "const-neg",
					})
				}
				diff := int64(imm) - int64(prev)
				if fitsI8(diff) && diff != 0 && flagsLive0 == flagNone {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "addl", immOp(diff), regOp(dst))},
						rule:    "const-delta-add8",
					})
				}
				// (-O2) Partial byte update (preserves flags! 2B vs 5B)
				if level >= Level2 {
					if (uint32(prev)&0xFFFFFF00) == (uint32(imm)&0xFFFFFF00) && prev != imm {
						if r8, ok := low8Reg(dst); ok {
							out = append(out, candidate{
								consume: 1,
								insns:   []ir.Instruction{makeInsn(line, "movb", immOp(int64(uint8(imm))), regOp(r8))},
								rule:    "const-low8-update",
							})
						}
					}
					if (uint32(prev)&0xFFFF00FF) == (uint32(imm)&0xFFFF00FF) && prev != imm {
						if r8, ok := high8Reg(dst); ok {
							out = append(out, candidate{
								consume: 1,
								insns:   []ir.Instruction{makeInsn(line, "movb", immOp(int64(uint8(imm>>8))), regOp(r8))},
								rule:    "const-high8-update",
							})
						}
					}
				}
			}

			// (-O1) Another register already holds this exact constant -> movl %src, %dst (2B vs 5B)
			// (-O2) Or another register holds a nearby constant within ±127 -> leal diff(%src), %dst (3B vs 5B, preserves flags!)
			for r := 0; r < 8; r++ {
				if r != didx && rs.known[r] {
					srcReg := ir.RegEAX + ir.RegID(r)
					if rs.val[r] == imm {
						out = append(out, candidate{
							consume: 1,
							insns:   []ir.Instruction{makeInsn(line, "movl", regOp(srcReg), regOp(dst))},
							rule:    "const-from-reg",
						})
						break
					} else if level >= Level2 && srcReg != ir.RegESP {
						diff := int64(imm) - int64(rs.val[r])
						if fitsI8(diff) && diff != 0 {
							out = append(out, candidate{
								consume: 1,
								insns:   []ir.Instruction{makeInsn(line, "leal", memBaseDispOp(srcReg, diff), regOp(dst))},
								rule:    "const-lea-from-reg",
							})
						}
					}
				}
			}

			// (-O1) movl $0, %edx -> cltd (1B, preserves flags!) when %eax >= 0
			//       movl $-1, %edx -> cltd (1B, preserves flags!) when %eax < 0
			if dst == ir.RegEDX && rs.known[0] {
				if (imm == 0 && rs.val[0] >= 0) || (imm == -1 && rs.val[0] < 0) {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "cltd")},
						rule:    "const-edx-cltd",
					})
				}
			}

			// (-O1) movl $0, %r (5B) -> xorl %r, %r (2B) when flags dead
			if imm == 0 && flagsLive0 == flagNone {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "xorl", regOp(dst), regOp(dst))},
					rule:    "mov-zero-to-xor",
				})
			}

			// (-O2) movl $1/-1/$2/-2, %r (5B) -> xorl %r, %r; inc/dec (3-4B) when flags dead
			if level >= Level2 && flagsLive0 == flagNone {
				if imm == 1 {
					out = append(out, candidate{
						consume: 1,
						insns: []ir.Instruction{
							makeInsn(line, "xorl", regOp(dst), regOp(dst)),
							makeInsn(line, "incl", regOp(dst)),
						},
						rule: "mov-one-xor-inc",
					})
				} else if imm == -1 {
					out = append(out, candidate{
						consume: 1,
						insns: []ir.Instruction{
							makeInsn(line, "xorl", regOp(dst), regOp(dst)),
							makeInsn(line, "decl", regOp(dst)),
						},
						rule: "mov-neg1-xor-dec",
					})
				} else if imm == 2 {
					out = append(out, candidate{
						consume: 1,
						insns: []ir.Instruction{
							makeInsn(line, "xorl", regOp(dst), regOp(dst)),
							makeInsn(line, "incl", regOp(dst)),
							makeInsn(line, "incl", regOp(dst)),
						},
						rule: "mov-two-xor-inc2",
					})
				} else if imm == -2 {
					out = append(out, candidate{
						consume: 1,
						insns: []ir.Instruction{
							makeInsn(line, "xorl", regOp(dst), regOp(dst)),
							makeInsn(line, "decl", regOp(dst)),
							makeInsn(line, "decl", regOp(dst)),
						},
						rule: "mov-neg2-xor-dec2",
					})
				}
			}

			// (-O2) movl $imm, %r (5B) -> xorl %r, %r; movb $lo/$hi, %rl/%rh (4B) when flags dead
			if level >= Level2 && flagsLive0 == flagNone && imm != 0 {
				u := uint32(imm)
				if u <= 0xFF {
					if r8, ok := low8Reg(dst); ok {
						out = append(out, candidate{
							consume: 1,
							insns: []ir.Instruction{
								makeInsn(line, "xorl", regOp(dst), regOp(dst)),
								makeInsn(line, "movb", immOp(int64(u)), regOp(r8)),
							},
							rule: "mov-u8-xor-movb",
						})
					}
				} else if (u & 0xFFFF00FF) == 0 {
					if r8, ok := high8Reg(dst); ok {
						out = append(out, candidate{
							consume: 1,
							insns: []ir.Instruction{
								makeInsn(line, "xorl", regOp(dst), regOp(dst)),
								makeInsn(line, "movb", immOp(int64(u>>8)), regOp(r8)),
							},
							rule: "mov-hi8-xor-movb",
						})
					}
				}
			}

			// (-Os) movl $imm8, %r (5B) -> pushl $imm8; popl %r (3B, preserves ALL flags!)
			// Speed is temporary; 2 bytes saved is forever.
			if level >= LevelSize && dst != ir.RegESP && fitsI8(int64(imm)) {
				out = append(out, candidate{
					consume: 1,
					insns: []ir.Instruction{
						makeInsn(line, "pushl", immOp(int64(imm))),
						makeInsn(line, "popl", regOp(dst)),
					},
					rule: "mov-imm8-push-pop",
				})
			}
		} else if in0.Ops[0].Kind == ir.OpImm && in0.Ops[0].Sym != "" {
			// (-O1) movl $sym, %r2 (5B) -> movl %r1, %r2 (2B) if %r1 already holds $sym
			if srcReg := rs.findSymReg(in0.Ops[0].Sym, in0.Ops[0].Imm); srcReg != ir.RegNone {
				if srcReg == dst {
					out = append(out, candidate{consume: 1, insns: nil, rule: "redundant-sym-load"})
				} else {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "movl", regOp(srcReg), regOp(dst))},
						rule:    "sym-from-reg",
					})
				}
			} else if level >= Level2 {
				// (-O2) movl $sym+d1, %r2 (5B) -> leal (d1-d2)(%r1), %r2 (3B)
				for r := 0; r < 8; r++ {
					srcReg := ir.RegEAX + ir.RegID(r)
					if rs.symKnown[r] && rs.symName[r] == in0.Ops[0].Sym && srcReg != ir.RegESP {
						diff := in0.Ops[0].Imm - rs.symDisp[r]
						if fitsI8(diff) && diff != 0 {
							out = append(out, candidate{
								consume: 1,
								insns:   []ir.Instruction{makeInsn(line, "leal", memBaseDispOp(srcReg, diff), regOp(dst))},
								rule:    "sym-lea-from-reg",
							})
							break
						}
					}
				}
			}
		} else if in0.Ops[0].Kind == ir.OpMem {
			// (-O2) movl mem, %dst (5-6B) -> movl %r, %dst (2B) or eliminate if mem already in %r
			if level >= Level2 {
				if srcReg := rs.findMemReg(in0.Ops[0]); srcReg != ir.RegNone {
					if srcReg == dst {
						out = append(out, candidate{consume: 1, insns: nil, rule: "redundant-mem-load"})
					} else {
						out = append(out, candidate{
							consume: 1,
							insns:   []ir.Instruction{makeInsn(line, "movl", regOp(srcReg), regOp(dst))},
							rule:    "mem-load-from-reg",
						})
					}
				}
			}
		}
	}

	// (-O2) pushl mem (3-6B) -> pushl %r (1B) if mem is already cached in %r
	if level >= Level2 && nops == 1 && (m == "pushl" || m == "push") && in0.Ops[0].Kind == ir.OpMem {
		if srcReg := rs.findMemReg(in0.Ops[0]); srcReg != ir.RegNone {
			out = append(out, candidate{
				consume: 1,
				insns:   []ir.Instruction{makeInsn(line, "pushl", regOp(srcReg))},
				rule:    "push-mem-from-reg",
			})
		}
	}

	// (-O2) ALU mem, %r (6B) -> ALU %cached, %r (2B); cmpl $imm, mem (7-10B) -> cmpl $imm, %cached (3B)
	if level >= Level2 && nops == 2 {
		if _, w, ok := parseALUName(m); ok && w == 4 {
			if in0.Ops[0].Kind == ir.OpMem && in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg.IsR32() {
				if srcReg := rs.findMemReg(in0.Ops[0]); srcReg != ir.RegNone {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, m, regOp(srcReg), in0.Ops[1])},
						rule:    "alu-mem-from-reg",
					})
				}
			}
			if (m == "cmpl" || m == "cmp") && in0.Ops[0].Kind == ir.OpImm && in0.Ops[1].Kind == ir.OpMem {
				if srcReg := rs.findMemReg(in0.Ops[1]); srcReg != ir.RegNone {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "cmpl", in0.Ops[0], regOp(srcReg))},
						rule:    "cmp-mem-from-reg",
					})
				}
			}
		}
	}

	// (-O2) Reuse register holding constant/symbol for movl $imm/sym, mem (saves 4B)
	if level >= Level2 && nops == 2 && (m == "movl" || m == "mov") &&
		in0.Ops[0].Kind == ir.OpImm && in0.Ops[1].Kind == ir.OpMem {
		if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok {
			if srcReg := rs.findConstReg(imm); srcReg != ir.RegNone {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "movl", regOp(srcReg), in0.Ops[1])},
					rule:    "mov-imm-mem-from-reg",
				})
			}
		} else if in0.Ops[0].Sym != "" {
			if srcReg := rs.findSymReg(in0.Ops[0].Sym, in0.Ops[0].Imm); srcReg != ir.RegNone {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "movl", regOp(srcReg), in0.Ops[1])},
					rule:    "mov-sym-mem-from-reg",
				})
			}
		}
	}

	// (-O2) Reuse register holding constant/symbol for pushl $imm/sym (1B vs 2-5B)
	if level >= Level2 && nops == 1 && (m == "pushl" || m == "push") && in0.Ops[0].Kind == ir.OpImm {
		if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok {
			if srcReg := rs.findConstReg(imm); srcReg != ir.RegNone {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "pushl", regOp(srcReg))},
					rule:    "push-imm-from-reg",
				})
			}
		} else if in0.Ops[0].Sym != "" {
			if srcReg := rs.findSymReg(in0.Ops[0].Sym, in0.Ops[0].Imm); srcReg != ir.RegNone {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "pushl", regOp(srcReg))},
					rule:    "push-sym-from-reg",
				})
			}
		}
	}

	// (-O2) cmpl $1/-1/$2/-2, %r (3B) -> decl/incl %r (1-2B) when %r is dead!
	if level >= Level2 && nops == 2 && (m == "cmpl" || m == "cmp") &&
		in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg.IsR32() &&
		regsLive0&regBit(in0.Ops[1].Reg) == 0 {
		if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok {
			r := in0.Ops[1].Reg
			if imm == 1 && flagsLive0&flagCF == 0 {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "decl", regOp(r))},
					rule:    "cmp1-dead-to-dec",
				})
			} else if imm == -1 && flagsLive0&flagCF == 0 {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "incl", regOp(r))},
					rule:    "cmp-neg1-dead-to-inc",
				})
			} else if imm == 2 && flagsLive0&^flagZF == 0 {
				out = append(out, candidate{
					consume: 1,
					insns: []ir.Instruction{
						makeInsn(line, "decl", regOp(r)),
						makeInsn(line, "decl", regOp(r)),
					},
					rule: "cmp2-dead-to-dec2",
				})
			} else if imm == -2 && flagsLive0&^flagZF == 0 {
				out = append(out, candidate{
					consume: 1,
					insns: []ir.Instruction{
						makeInsn(line, "incl", regOp(r)),
						makeInsn(line, "incl", regOp(r)),
					},
					rule: "cmp-neg2-dead-to-inc2",
				})
			}
		}
	}

	// (-O2) testl $u8, %r (5-6B) -> testb $u8, %rl (2-3B) or testb %rl, %rl (2B)
	if level >= Level2 && nops == 2 && (m == "testl" || m == "test") &&
		in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg.IsR32() {
		if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok {
			u := uint32(imm)
			if r8, ok8 := low8Reg(in0.Ops[1].Reg); ok8 {
				if u == 0xFF && flagsLive0&^flagZF == 0 {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "testb", regOp(r8), regOp(r8))},
						rule:    "testl-ff-to-testb",
					})
				} else if u <= 0xFF && (u < 0x80 || flagsLive0&^flagZF == 0) {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "testb", immOp(int64(u)), regOp(r8))},
						rule:    "testl-u8-to-testb",
					})
				}
			}
		}
	}

	// (-O2) xorl %edx, %edx (2B) -> cltd (1B) when %eax is known non-negative and flags dead
	if level >= Level2 && nops == 2 && (m == "xorl" || m == "xor") &&
		in0.Ops[0].Kind == ir.OpReg && in0.Ops[1].Kind == ir.OpReg &&
		in0.Ops[0].Reg == ir.RegEDX && in0.Ops[1].Reg == ir.RegEDX &&
		rs.nonNeg[0] && flagsLive0 == flagNone {
		out = append(out, candidate{
			consume: 1,
			insns:   []ir.Instruction{makeInsn(line, "cltd")},
			rule:    "xor-edx-to-cltd",
		})
	}

	// (-O1) cmpl $0, %r -> testl %r, %r (2B vs 3B); cmpb $0, %r8 -> testb %r8, %r8 (2B vs 3B)
	if nops == 2 && (m == "cmpl" || m == "cmp" || m == "cmpb") && in0.Ops[1].Kind == ir.OpReg {
		if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok && imm == 0 {
			r := in0.Ops[1].Reg
			if (m == "cmpl" || m == "cmp") && r.IsR32() {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "testl", regOp(r), regOp(r))},
					rule:    "cmp-zero-to-test",
				})
			} else if m == "cmpb" && r.IsR8() {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "testb", regOp(r), regOp(r))},
					rule:    "cmp-zero-to-test",
				})
			}
		}
	}

	// (-O1/-O2/-Os) addl/subl $imm, %r32
	if nops == 2 && (m == "addl" || m == "add" || m == "subl" || m == "sub") &&
		in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg.IsR32() {
		dst := in0.Ops[1].Reg
		if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok {
			isSub := strings.HasPrefix(m, "sub")
			signedDelta := int64(imm)
			if isSub {
				signedDelta = -signedDelta
			}

			// (-O1) Dead addl/subl $N, %esp when %esp is overwritten (e.g. by `leave`) and flags dead
			if dst == ir.RegESP && regsLive0&regESP == 0 && flagsLive0 == flagNone {
				out = append(out, candidate{consume: 1, insns: nil, rule: "dead-esp-adjust"})
			}
			// (-O1) add/sub $0 -> eliminate when flags dead
			if signedDelta == 0 && flagsLive0 == flagNone {
				out = append(out, candidate{consume: 1, insns: nil, rule: "alu-noop"})
			}
			// (-O1) add $1 / sub $-1 -> incl (1B vs 3B) when CF dead
			if signedDelta == 1 && flagsLive0&flagCF == 0 {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "incl", regOp(dst))},
					rule:    "add1-to-inc",
				})
			}
			// (-O1) sub $1 / add $-1 -> decl (1B vs 3B) when CF dead
			if signedDelta == -1 && flagsLive0&flagCF == 0 {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "decl", regOp(dst))},
					rule:    "sub1-to-dec",
				})
			}
			// (-O2) add $2 -> incl; incl (2B vs 3B) when flags dead
			if level >= Level2 && signedDelta == 2 && flagsLive0 == flagNone {
				out = append(out, candidate{
					consume: 1,
					insns: []ir.Instruction{
						makeInsn(line, "incl", regOp(dst)),
						makeInsn(line, "incl", regOp(dst)),
					},
					rule: "add2-to-inc-inc",
				})
			}
			// (-O2) sub $2 -> decl; decl (2B vs 3B) when flags dead
			if level >= Level2 && signedDelta == -2 && flagsLive0 == flagNone {
				out = append(out, candidate{
					consume: 1,
					insns: []ir.Instruction{
						makeInsn(line, "decl", regOp(dst)),
						makeInsn(line, "decl", regOp(dst)),
					},
					rule: "sub2-to-dec-dec",
				})
			}
			// (-O2) addl $4/$8, %esp -> popl %dead / popl %dead; popl %dead (1-2B vs 3B)
			if level >= Level2 && dst == ir.RegESP && flagsLive0 == flagNone &&
				(signedDelta == 4 || signedDelta == 8) {
				if dead := findDeadGP32(regsLive0); dead != ir.RegNone {
					if signedDelta == 4 {
						out = append(out, candidate{
							consume: 1,
							insns:   []ir.Instruction{makeInsn(line, "popl", regOp(dead))},
							rule:    "add-esp4-to-pop",
						})
					} else {
						out = append(out, candidate{
							consume: 1,
							insns: []ir.Instruction{
								makeInsn(line, "popl", regOp(dead)),
								makeInsn(line, "popl", regOp(dead)),
							},
							rule: "add-esp8-to-pop2",
						})
					}
				}
			}
			// (-Os) subl $4/$8, %esp -> pushl %eax / pushl %eax; pushl %eax (1-2B vs 3B)
			if level >= LevelSize && dst == ir.RegESP && flagsLive0 == flagNone &&
				(signedDelta == -4 || signedDelta == -8) {
				if signedDelta == -4 {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "pushl", regOp(ir.RegEAX))},
						rule:    "sub-esp4-to-push",
					})
				} else {
					out = append(out, candidate{
						consume: 1,
						insns: []ir.Instruction{
							makeInsn(line, "pushl", regOp(ir.RegEAX)),
							makeInsn(line, "pushl", regOp(ir.RegEAX)),
						},
						rule: "sub-esp8-to-push2",
					})
				}
			}
		}
	}

	// (-O1) Bitwise identity / zeroing: andl $0, orl $0, xorl $0, andl $-1
	if nops == 2 && flagsLive0 == flagNone && in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg.IsR32() {
		dst := in0.Ops[1].Reg
		if imm, ok := resolveConstImm(prog, in0.Ops[0]); ok {
			switch m {
			case "andl", "and":
				if imm == 0 {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "xorl", regOp(dst), regOp(dst))},
						rule:    "and-zero-to-xor",
					})
				} else if imm == -1 {
					out = append(out, candidate{consume: 1, insns: nil, rule: "alu-noop"})
				} else if level >= Level2 && imm == 0xFF {
					if r8, ok8 := low8Reg(dst); ok8 {
						out = append(out, candidate{
							consume: 1,
							insns:   []ir.Instruction{makeInsn(line, "movzbl", regOp(r8), regOp(dst))},
							rule:    "and-ff-to-movzbl",
						})
					}
				} else if level >= Level2 && imm == 0xFFFF {
					if r16, ok16 := low16Reg(dst); ok16 {
						out = append(out, candidate{
							consume: 1,
							insns:   []ir.Instruction{makeInsn(line, "movzwl", regOp(r16), regOp(dst))},
							rule:    "and-ffff-to-movzwl",
						})
					}
				}
			case "orl", "or", "xorl", "xor":
				if imm == 0 {
					out = append(out, candidate{consume: 1, insns: nil, rule: "alu-noop"})
				}
			case "imull", "imul":
				if imm == 1 {
					out = append(out, candidate{consume: 1, insns: nil, rule: "imul-one"})
				} else if imm == 0 {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "xorl", regOp(dst), regOp(dst))},
						rule:    "imul-zero-to-xor",
					})
				} else if imm == 2 {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "addl", regOp(dst), regOp(dst))},
						rule:    "imul2-to-add",
					})
				} else if imm == -1 {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "negl", regOp(dst))},
						rule:    "imul-neg1-to-neg",
					})
				}
			}
		}
	}

	// (-O1) LEA simplifications:
	//   leal sym, %r (6B) -> movl $sym, %r (5B, preserves flags!)
	//   leal 0(%r1), %r2 (3B) -> movl %r1, %r2 (2B, preserves flags!)
	//   leal 1(%r), %r (3B) -> incl %r (1B, flags dead)
	//   leal -1(%r), %r (3B) -> decl %r (1B, flags dead)
	//   leal (%r,%r), %r (3B) -> addl %r, %r (2B, flags dead)
	if nops == 2 && (m == "leal" || m == "lea") &&
		in0.Ops[0].Kind == ir.OpMem && in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg.IsR32() {
		mem := in0.Ops[0]
		dst := in0.Ops[1].Reg
		if mem.IsAbsMem() && mem.Sym != "" {
			out = append(out, candidate{
				consume: 1,
				insns:   []ir.Instruction{makeInsn(line, "movl", symImmOp(mem.Sym, mem.Imm), regOp(dst))},
				rule:    "lea-abs-to-mov",
			})
		} else if mem.Base != ir.RegNone && mem.Index == ir.RegNone && mem.Sym == "" {
			if mem.Imm == 0 {
				out = append(out, candidate{
					consume: 1,
					insns:   []ir.Instruction{makeInsn(line, "movl", regOp(mem.Base), regOp(dst))},
					rule:    "lea-zero-to-mov",
				})
			} else if mem.Base == dst && flagsLive0 == flagNone {
				if mem.Imm == 1 {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "incl", regOp(dst))},
						rule:    "lea-inc",
					})
				} else if mem.Imm == -1 {
					out = append(out, candidate{
						consume: 1,
						insns:   []ir.Instruction{makeInsn(line, "decl", regOp(dst))},
						rule:    "lea-dec",
					})
				}
			}
		} else if mem.Base == dst && mem.Index == dst && (mem.Scale == 1 || mem.Scale == 0) &&
			mem.Imm == 0 && mem.Sym == "" && flagsLive0 == flagNone {
			out = append(out, candidate{
				consume: 1,
				insns:   []ir.Instruction{makeInsn(line, "addl", regOp(dst), regOp(dst))},
				rule:    "lea-double-to-add",
			})
		}
	}

	return out
}
