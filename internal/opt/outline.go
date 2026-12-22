package opt

import (
	"fmt"
	"strings"

	"gophenc/internal/ir"
	"gophenc/internal/x86"
)

func sameInsn(a, b *ir.Instruction) bool {
	if a.Mnemonic != b.Mnemonic || a.Prefix != b.Prefix || len(a.Ops) != len(b.Ops) {
		return false
	}
	for k := range a.Ops {
		if !sameOperand(a.Ops[k], b.Ops[k]) {
			return false
		}
	}
	return true
}

// isTailTerminator reports whether ins terminates control flow cleanly without
// falling through, making a suffix ending at ins eligible for tail-merging via jmp.
func isTailTerminator(ins *ir.Instruction) bool {
	m := ins.Mnemonic
	if m == "ret" || m == "retl" {
		return true
	}
	if (m == "jmp" || m == "jmpl") && len(ins.Ops) == 1 && ins.Ops[0].IsAbsMem() && ins.Ops[0].Sym != "" {
		return true
	}
	if m == "int" && len(ins.Ops) == 1 && ins.Ops[0].Kind == ir.OpImm && ins.Ops[0].Imm == 0x80 {
		return true
	}
	return false
}

// isSafeInTail reports whether ins can safely be part of a tail-merged suffix.
// Direct jumps/calls to named labels are fine (resolved by symbol), but indirect
// branches or prefix/fallthrough terminators mid-tail are excluded.
func isSafeInTail(ins *ir.Instruction) bool {
	m := ins.Mnemonic
	if m == "ret" || m == "retl" || m == "jmp" || m == "jmpl" {
		return false
	}
	if strings.HasPrefix(m, "j") && isKnownCC(m[1:]) {
		return false
	}
	if m == "loop" || m == "loope" || m == "loopz" || m == "loopne" || m == "loopnz" || m == "jecxz" {
		return false
	}
	return true
}

// outlineTails detects identical multi-instruction suffixes ending in `ret`,
// `jmp sym`, or `int $0x80`, keeps one copy in place, and replaces duplicate
// occurrences with a single `jmp` to that tail.
func outlineTails(prog *ir.Program, st *Stats) int {
	totalSaved := 0
	labelID := 0

	for iter := 0; iter < 32; iter++ {
		lv := AnalyzeLiveness(prog)
		n := len(prog.Insns)

		// Precompute approximate byte offsets for distance estimation (rel8 vs rel32).
		approxOff := make([]int, n+1)
		for i := 0; i < n; i++ {
			sz, err := x86.MeasureInsns(prog, prog.Insns[i:i+1])
			if err != nil {
				sz = 5
			}
			approxOff[i+1] = approxOff[i] + sz
		}

		var terms []int
		for i := 0; i < n; i++ {
			if isTailTerminator(&prog.Insns[i]) {
				terms = append(terms, i)
			}
		}
		if len(terms) < 2 {
			break
		}

		bestSave := 0
		bestKeepStart := -1
		bestReplStart := -1
		bestLen := 0

		for a := 0; a < len(terms); a++ {
			for b := a + 1; b < len(terms); b++ {
				ia, ib := terms[a], terms[b]
				if !sameInsn(&prog.Insns[ia], &prog.Insns[ib]) {
					continue
				}
				// Extend backwards while instructions match, don't overlap, and
				// neither interior crosses a label target on the replaced copy.
				k := 1
				for ia-k >= 0 && ib-k >= 0 && ib-k > ia {
					// If ib-(k-1) is a label target, we cannot replace across it!
					if lv.IsLabelTarget[ib-k+1] {
						break
					}
					if !isSafeInTail(&prog.Insns[ia-k]) || !sameInsn(&prog.Insns[ia-k], &prog.Insns[ib-k]) {
						break
					}
					k++
				}

				keepStart := ia - k + 1
				replStart := ib - k + 1
				if replStart <= ia {
					continue
				}
				seqBytes, err := x86.MeasureInsns(prog, prog.Insns[replStart:ib+1])
				if err != nil {
					continue
				}
				dist := approxOff[replStart] - approxOff[keepStart]
				if dist < 0 {
					dist = -dist
				}
				jmpCost := 5
				if dist < 110 {
					jmpCost = 2
				}
				save := seqBytes - jmpCost
				if save > bestSave {
					bestSave = save
					bestKeepStart = keepStart
					bestReplStart = replStart
					bestLen = k
				}
			}
		}

		if bestSave <= 0 {
			break
		}

		// Find or create a local .text label at bestKeepStart.
		lblName := ""
		for _, s := range prog.Syms {
			if s.IsDefined && s.Section == ir.SecText && !s.IsGlobal && s.InsnIdx == bestKeepStart {
				lblName = s.Name
				break
			}
		}
		if lblName == "" {
			for {
				cand := fmt.Sprintf("__tail_%d", labelID)
				labelID++
				if prog.FindSym(cand) < 0 {
					lblName = cand
					break
				}
			}
			sidx := prog.GetOrAddSym(lblName)
			prog.Syms[sidx].IsDefined = true
			prog.Syms[sidx].Section = ir.SecText
			prog.Syms[sidx].InsnIdx = bestKeepStart
		}

		// Replace prog.Insns[bestReplStart : bestReplStart+bestLen] with `jmp lblName`.
		jmpOp := ir.Operand{Kind: ir.OpMem, Sym: lblName, Reg: ir.RegNone, Base: ir.RegNone, Index: ir.RegNone, Scale: 1}
		jmpInsn := makeInsn(prog.Insns[bestReplStart].Line, "jmp", jmpOp)
		applyRewrite(prog, bestReplStart, bestLen, []ir.Instruction{jmpInsn})

		st.Rewrites++
		st.BytesSaved += bestSave
		st.RuleCounts["tail-merge"]++
		totalSaved += bestSave
	}

	return totalSaved
}

// isCallOutlineSafe reports whether prog.Insns[start : start+length] can be
// safely outlined into a `call __out_N` helper ending in `ret`.
// Requirements:
//   - No interior label targets (indices start+1 .. start+length-1).
//   - No control-flow instructions (`ret`, `leave`, `enter`, `jmp`, `jcc`, `loop`, `int`).
//   - Balanced stack usage: never accesses `(%esp)` or reads/writes `%esp` except
//     via `push`, `pop`, `add $imm, %esp`, `sub $imm, %esp` with running espDelta <= 0
//     at every step and espDelta == 0 at the end.
func isCallOutlineSafe(prog *ir.Program, lv *Liveness, start, length int) bool {
	espDelta := int64(0)
	for k := 0; k < length; k++ {
		idx := start + k
		if k > 0 && lv.IsLabelTarget[idx] {
			return false
		}
		ins := &prog.Insns[idx]
		m := ins.Mnemonic
		if m == "ret" || m == "retl" || m == "leave" || m == "leavel" || m == "enter" ||
			m == "jmp" || m == "jmpl" || m == "int" ||
			m == "loop" || m == "loope" || m == "loopz" || m == "loopne" || m == "loopnz" || m == "jecxz" ||
			(strings.HasPrefix(m, "j") && isKnownCC(m[1:])) {
			return false
		}
		// Reject any memory operand referencing %esp (caller stack slots shift by +4 under call).
		for _, op := range ins.Ops {
			if op.Kind == ir.OpMem && (op.Base == ir.RegESP || op.Index == ir.RegESP) {
				return false
			}
		}
		switch {
		case (m == "pushl" || m == "push") && len(ins.Ops) == 1:
			if ins.Ops[0].Kind == ir.OpReg && ins.Ops[0].Reg == ir.RegESP {
				return false
			}
			espDelta -= 4
		case (m == "popl" || m == "pop") && len(ins.Ops) == 1:
			if ins.Ops[0].Kind == ir.OpReg && ins.Ops[0].Reg == ir.RegESP {
				return false
			}
			espDelta += 4
		case (m == "subl" || m == "sub") && len(ins.Ops) == 2 &&
			ins.Ops[1].Kind == ir.OpReg && ins.Ops[1].Reg == ir.RegESP:
			imm, ok := resolveConstImm(prog, ins.Ops[0])
			if !ok {
				return false
			}
			espDelta -= int64(imm)
		case (m == "addl" || m == "add") && len(ins.Ops) == 2 &&
			ins.Ops[1].Kind == ir.OpReg && ins.Ops[1].Reg == ir.RegESP:
			imm, ok := resolveConstImm(prog, ins.Ops[0])
			if !ok {
				return false
			}
			espDelta += int64(imm)
		default:
			// Reject any other direct register use of %esp.
			for _, op := range ins.Ops {
				if op.Kind == ir.OpReg && (op.Reg == ir.RegESP || op.Reg == ir.RegSP) {
					return false
				}
			}
		}
		if espDelta > 0 {
			// Would pop/clobber our own return address!
			return false
		}
	}
	return espDelta == 0
}

// outlineRepeated detects repeated instruction sequences of length 2..32 across
// `.text` and outlines the most profitable ones into `__out_N: <seq>; ret`
// helpers called via `call __out_N` whenever `(C-1)*B - 5*C - 1 > 0`.
func outlineRepeated(prog *ir.Program, st *Stats) int {
	totalSaved := 0
	outID := 0

	for iter := 0; iter < 16; iter++ {
		lv := AnalyzeLiveness(prog)
		n := len(prog.Insns)
		if n < 6 {
			break
		}

		// Precompute per-instruction encoded byte sizes for fast window sizing.
		insnBytes := make([]int, n)
		for i := 0; i < n; i++ {
			sz, err := x86.MeasureInsns(prog, prog.Insns[i:i+1])
			if err != nil {
				insnBytes[i] = 0
			} else {
				insnBytes[i] = sz
			}
		}

		maxLen := 32
		if n/2 < maxLen {
			maxLen = n / 2
		}

		bestSave := 0
		bestLen := 0
		var bestSites []int

		for L := maxLen; L >= 2; L-- {
			visited := make([]bool, n)
			for i := 0; i+L <= n; i++ {
				if visited[i] {
					continue
				}
				if !isCallOutlineSafe(prog, lv, i, L) {
					continue
				}
				seqBytes := 0
				for k := 0; k < L; k++ {
					seqBytes += insnBytes[i+k]
				}
				if seqBytes < 7 {
					continue
				}

				// Find all non-overlapping matching occurrences of prog.Insns[i:i+L].
				sites := []int{i}
				for j := i + L; j+L <= n; {
					match := true
					for k := 0; k < L; k++ {
						if !sameInsn(&prog.Insns[i+k], &prog.Insns[j+k]) {
							match = false
							break
						}
					}
					if match && isCallOutlineSafe(prog, lv, j, L) {
						sites = append(sites, j)
						visited[j] = true
						j += L
					} else {
						j++
					}
				}
				if len(sites) < 2 {
					continue
				}
				c := len(sites)
				// Original: c * seqBytes
				// Outlined: c * 5 (call rel32) + seqBytes + 1 (ret)
				save := (c-1)*seqBytes - 5*c - 1
				if save > bestSave {
					bestSave = save
					bestLen = L
					bestSites = sites
				}
			}
		}

		if bestSave <= 0 {
			break
		}

		// Create helper label `__out_N` at the end of prog.Insns.
		lblName := ""
		for {
			cand := fmt.Sprintf("__out_%d", outID)
			outID++
			if prog.FindSym(cand) < 0 {
				lblName = cand
				break
			}
		}

		// Copy sequence before mutating prog.Insns.
		body := make([]ir.Instruction, bestLen+1)
		copy(body, prog.Insns[bestSites[0]:bestSites[0]+bestLen])
		body[bestLen] = makeInsn(body[bestLen-1].Line, "ret")

		// Replace sites from back to front so earlier indices remain valid.
		callOp := ir.Operand{Kind: ir.OpMem, Sym: lblName, Reg: ir.RegNone, Base: ir.RegNone, Index: ir.RegNone, Scale: 1}
		for s := len(bestSites) - 1; s >= 0; s-- {
			idx := bestSites[s]
			callInsn := makeInsn(prog.Insns[idx].Line, "call", callOp)
			applyRewrite(prog, idx, bestLen, []ir.Instruction{callInsn})
		}

		// Append helper body at the end of .text.
		helperStart := len(prog.Insns)
		prog.Insns = append(prog.Insns, body...)
		sidx := prog.GetOrAddSym(lblName)
		prog.Syms[sidx].IsDefined = true
		prog.Syms[sidx].Section = ir.SecText
		prog.Syms[sidx].InsnIdx = helperStart

		st.Rewrites += len(bestSites)
		st.BytesSaved += bestSave
		st.RuleCounts["call-outline"]++
		totalSaved += bestSave
	}

	return totalSaved
}

// foldSubEspStores detects longer argument-setup sequences of the form:
//
//	subl $N, %esp
//	movl src_0, d_0(%esp)
//	movl src_1, d_1(%esp)
//	...
//
// where the k stores fill contiguous stack slots 0(%esp), 4(%esp), ..., 4*(k-1)(%esp)
// (in any order, k >= 2, N >= 4*k) and folds the entire k+1 instruction sequence into:
//
//	[subl $(N-4*k), %esp]
//	pushl src_{k-1}
//	...
//	pushl src_0
func foldSubEspStores(prog *ir.Program, lv *Liveness, i int) *candidate {
	n := len(prog.Insns)
	in0 := &prog.Insns[i]
	if !((in0.Mnemonic == "subl" || in0.Mnemonic == "sub") && len(in0.Ops) == 2 &&
		in0.Ops[1].Kind == ir.OpReg && in0.Ops[1].Reg == ir.RegESP) {
		return nil
	}
	if lv.LiveFlagsOut[i] != flagNone {
		return nil
	}
	subN, ok := resolveConstImm(prog, in0.Ops[0])
	if !ok || subN < 8 {
		return nil
	}

	// Scan consecutive movl src, disp(%esp) instructions (up to 8 slots).
	const maxSlots = 8
	var slotSrc [maxSlots]ir.Operand
	var slotSet [maxSlots]bool
	count := 0

	for k := 1; k <= maxSlots && i+k < n; k++ {
		if lv.IsLabelTarget[i+k] {
			break
		}
		ins := &prog.Insns[i+k]
		if !((ins.Mnemonic == "movl" || ins.Mnemonic == "mov") && len(ins.Ops) == 2) {
			break
		}
		src, dst := ins.Ops[0], ins.Ops[1]
		if dst.Kind != ir.OpMem || dst.Base != ir.RegESP || dst.Index != ir.RegNone || dst.Sym != "" {
			break
		}
		if dst.Imm < 0 || dst.Imm%4 != 0 || dst.Imm >= maxSlots*4 {
			break
		}
		// Reject if src references %esp (since pushl changes %esp).
		if (src.Kind == ir.OpReg && src.Reg == ir.RegESP) ||
			(src.Kind == ir.OpMem && (src.Base == ir.RegESP || src.Index == ir.RegESP)) {
			break
		}
		slot := int(dst.Imm / 4)
		if slotSet[slot] {
			break
		}
		slotSet[slot] = true
		slotSrc[slot] = src
		count++
	}

	if count < 2 || int32(count*4) > subN {
		return nil
	}
	// Require contiguous slots 0 .. count-1.
	for s := 0; s < count; s++ {
		if !slotSet[s] {
			return nil
		}
	}

	var repl []ir.Instruction
	rem := subN - int32(count*4)
	if rem > 0 {
		repl = append(repl, makeInsn(in0.Line, "subl", immOp(int64(rem)), regOp(ir.RegESP)))
	}
	for s := count - 1; s >= 0; s-- {
		repl = append(repl, makeInsn(in0.Line, "pushl", slotSrc[s]))
	}
	return &candidate{
		consume: count + 1,
		insns:   repl,
		rule:    "sub-esp-multi-push",
	}
}
