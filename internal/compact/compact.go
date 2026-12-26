package compact

import (
	"encoding/binary"

	"gophenc/internal/ir"
)

// ---------------- Relocation & Symbol Map Helpers ----------------

type symMap struct {
	extProgIdx    []int
	globProgIdx   []int
	mainAt0       bool
	progToCompact []int
}

func buildSymMap(prog *ir.Program) symMap {
	sm := symMap{progToCompact: make([]int, len(prog.Syms))}
	for i := range sm.progToCompact {
		sm.progToCompact[i] = -1
	}
	for i, s := range prog.Syms {
		if s.IsEqu || s.IsDefined {
			continue
		}
		sm.progToCompact[i] = len(sm.extProgIdx)
		sm.extProgIdx = append(sm.extProgIdx, i)
	}
	mainIdx := -1
	for i, s := range prog.Syms {
		if s.IsEqu || !s.IsDefined || !s.IsGlobal {
			continue
		}
		if s.Name == "main" && s.Section == ir.SecText && s.InsnIdx == 0 && !s.IsHidden {
			mainIdx = i
			sm.mainAt0 = true
			break
		}
	}
	if mainIdx >= 0 {
		sm.progToCompact[mainIdx] = len(sm.extProgIdx) + len(sm.globProgIdx)
		sm.globProgIdx = append(sm.globProgIdx, mainIdx)
	}
	for i, s := range prog.Syms {
		if i == mainIdx || s.IsEqu || !s.IsDefined || !s.IsGlobal {
			continue
		}
		sm.progToCompact[i] = len(sm.extProgIdx) + len(sm.globProgIdx)
		sm.globProgIdx = append(sm.globProgIdx, i)
	}
	return sm
}

func fillRelocTarget(prog *ir.Program, sm *symMap, r *ir.Reloc) immOrReloc {
	s := &prog.Syms[r.SymIdx]
	if s.IsDefined && !s.IsGlobal && s.Section != ir.SecNone {
		var kind uint8
		switch s.Section {
		case ir.SecRodata:
			kind = 0
		case ir.SecData:
			kind = 1
		case ir.SecBss:
			kind = 2
		default:
			kind = 3
		}
		return immOrReloc{isReloc: true, kind: kind, addend: int32(s.Value) + r.Addend}
	}
	return immOrReloc{
		isReloc: true,
		kind:    4,
		symIdx:  uint32(sm.progToCompact[r.SymIdx]),
		addend:  r.Addend,
	}
}

func sectionBound(kind uint8, roLen, daLen, bssLen uint32) uint32 {
	switch kind {
	case 0:
		return roLen
	case 1:
		return daLen
	case 2:
		return bssLen
	default:
		return 0
	}
}

func buildRodataStarts(rodata []byte) []uint32 {
	if len(rodata) == 0 {
		return nil
	}
	starts := []uint32{0}
	for i := 1; i < len(rodata); i++ {
		if rodata[i-1] == 0 {
			starts = append(starts, uint32(i))
		}
	}
	return starts
}

func findInsnReloc(prog *ir.Program, i int) *ir.Reloc {
	start := prog.Insns[i].Offset
	end := start + uint32(len(prog.Insns[i].Bytes))
	for r := range prog.Relocs {
		rel := &prog.Relocs[r]
		if rel.Section == ir.SecText && rel.Offset >= start && rel.Offset < end {
			return rel
		}
	}
	return nil
}

func findInsnByOff(prog *ir.Program, targetOff uint32) int {
	for i := range prog.Insns {
		if prog.Insns[i].Offset == targetOff {
			return i
		}
	}
	if targetOff == uint32(len(prog.Text)) {
		return len(prog.Insns)
	}
	return -1
}

// ---------------- Public Encode, Stats & 2-Pass EM Training API ----------------

// Encode compresses an encoded ir.Program using the built-in trained Model.
func Encode(prog *ir.Program) []byte {
	return EncodeWithModel(prog, &DefaultModel)
}

// EncodeWithModel compresses prog using a caller-supplied Model (used for CV).
func EncodeWithModel(prog *ir.Program, m *Model) []byte {
	return encodeImpl(prog, m, nil, nil)
}

// CollectStats walks prog using DefaultModel and accumulates token frequencies into st.
func CollectStats(prog *ir.Program, st *Stats) {
	encodeImpl(prog, &DefaultModel, st, nil)
}

// CollectStatsWithModel walks prog using model m and accumulates token frequencies into st.
func CollectStatsWithModel(prog *ir.Program, m *Model, st *Stats) {
	encodeImpl(prog, m, st, nil)
}

// TrainModel trains a Model on progs using 2-pass EM from an uninformative prior
// (zero leakage from DefaultModel).
func TrainModel(progs []*ir.Program) *Model {
	base := (&Stats{}).BuildModel()
	var st1 Stats
	for _, p := range progs {
		encodeImpl(p, base, &st1, nil)
	}
	m1 := st1.BuildModel()
	var st2 Stats
	for _, p := range progs {
		encodeImpl(p, m1, &st2, nil)
	}
	return st2.BuildModel()
}

// TrainModelBlended trains a Model combining primary programs (weight 1.0) and
// auxiliary corpus programs (scaled by auxScale with per-file size capping).
func TrainModelBlended(primary []*ir.Program, aux []*ir.Program, auxScale float64) *Model {
	base := (&Stats{}).BuildModel()
	collectBlended := func(ref *Model) *Model {
		var st Stats
		for _, p := range primary {
			encodeImpl(p, ref, &st, nil)
		}
		if len(aux) > 0 && auxScale > 0 {
			for _, p := range aux {
				var fs Stats
				encodeImpl(p, ref, &fs, nil)
				secSz := float64(len(p.Text) + len(p.Data) + len(p.Rodata))
				w := auxScale
				if secSz > 300 {
					w *= 300.0 / secSz
				}
				st.AddWeighted(&fs, w)
			}
		}
		return st.BuildModel()
	}
	m1 := collectBlended(base)
	return collectBlended(m1)
}

func encodeProfile(prog *ir.Program, m *Model, prof map[string]float64) []byte {
	return encodeImpl(prog, m, nil, prof)
}

func encodeImpl(prog *ir.Program, m *Model, st *Stats, prof map[string]float64) []byte {
	enc := newACEncoder()
	enc.prof = prof
	sm := buildSymMap(prog)
	numExt := len(sm.extProgIdx)
	numCSyms := numExt + len(sm.globProgIdx)

	numDataRelocs := 0
	for _, r := range prog.Relocs {
		if r.Section != ir.SecText {
			numDataRelocs++
		}
	}
	extraGlobs := len(sm.globProgIdx)
	if sm.mainAt0 {
		extraGlobs--
	}

	// 1. Joint Header flags
	enc.setTag("header")
	putHdr := func(idx int, v bool) {
		if st != nil {
			st.HdrBitTotal[idx]++
			if v {
				st.HdrBitTrue[idx]++
			}
		}
		enc.putBit(v, m.HdrBitProb[idx])
	}
	hasExt := numExt > 0
	extOff := 0
	if hasExt {
		extOff = 1
	}
	putHdr(0, hasExt)
	putHdr(1+extOff, len(prog.Data) > 0)
	putHdr(3+extOff, len(prog.Rodata) > 0)
	putHdr(5, prog.BssSize > 0)
	putHdr(6, extraGlobs > 0)
	putHdr(7, numDataRelocs > 0)
	putHdr(8+extOff, sm.mainAt0)

	// 2. Non-text sections
	if prog.BssSize > 0 {
		enc.setTag("bss")
		aligned := prog.BssSize&3 == 0
		enc.putBit(aligned, 3400)
		if aligned {
			putU32Ctx(&enc, m, st, intCtxLen, prog.BssSize/4-1, 0x3FFFFFFF)
		} else {
			putU32Ctx(&enc, m, st, intCtxLen, prog.BssSize-1, 0xFFFFFFFF)
		}
	}
	if len(prog.Rodata) > 0 {
		putSectionBytes(&enc, m, st, prog.Rodata, true)
	}
	if len(prog.Data) > 0 {
		putSectionBytes(&enc, m, st, prog.Data, false)
	}

	// 3. External symbols (with duplicate StdSym exclusion)
	var extSymPrior []uint32
	if numExt > 0 {
		enc.setTag("extsym.cnt")
		putU32Ctx(&enc, m, st, intCtxSmall, uint32(numExt-1), 0xFFFFFFFF)
		extSymPrior = make([]uint32, numExt)
		var usedExt [stdSymCount]bool
		for k, pidx := range sm.extProgIdx {
			extSymPrior[k] = putSymNameExcl(&enc, m, st, prog.Syms[pidx].Name, &usedExt)
		}
	}

	// 4. Extra global symbols (names & non-.text values upfront; .text InsnIdx after visEOF)
	startG := 0
	if sm.mainAt0 {
		startG = 1
	}
	if extraGlobs > 0 {
		enc.setTag("globsym")
		putU32Ctx(&enc, m, st, intCtxSmall, uint32(extraGlobs-1), 0xFFFFFFFF)
		for _, pidx := range sm.globProgIdx[startG:] {
			s := &prog.Syms[pidx]
			putSymNameExcl(&enc, m, st, s.Name, nil)
			enc.setTag("globsym")
			enc.putUniform(uint32(s.Section-1), 4)
			enc.putBit(s.IsHidden, 200)
			if s.Section != ir.SecText {
				putU32Ctx(&enc, m, st, intCtxLen, s.Value, 0xFFFFFFFF)
			}
		}
	}

	nins := len(prog.Insns)
	isTarget := make([]bool, nins+2)
	for _, pidx := range sm.globProgIdx {
		s := &prog.Syms[pidx]
		if s.Section == ir.SecText {
			if idx := findInsnByOff(prog, s.Value); idx >= 0 && idx <= nins {
				isTarget[idx] = true
			}
		}
	}
	localBranchInfo := func(idx int) (decBrKind, uint8, int, bool) {
		if findInsnReloc(prog, idx) != nil {
			return decBrNone, 0, 0, false
		}
		ins := &prog.Insns[idx]
		b := ins.Bytes
		if len(b) == 2 && b[0] == 0xEB {
			toff := uint32(int32(ins.Offset+2) + int32(int8(b[1])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				return decBrJmp, 0, tidx, true
			}
		} else if len(b) == 5 && b[0] == 0xE9 {
			toff := uint32(int32(ins.Offset+5) + int32(binary.LittleEndian.Uint32(b[1:5])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				return decBrJmp, 0, tidx, true
			}
		} else if len(b) == 2 && b[0] >= 0x70 && b[0] <= 0x7F {
			toff := uint32(int32(ins.Offset+2) + int32(int8(b[1])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				return decBrJcc, b[0] - 0x70, tidx, true
			}
		} else if len(b) == 6 && b[0] == 0x0F && b[1] >= 0x80 && b[1] <= 0x8F {
			toff := uint32(int32(ins.Offset+6) + int32(binary.LittleEndian.Uint32(b[2:6])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				return decBrJcc, b[1] - 0x80, tidx, true
			}
		} else if len(b) == 2 && b[0] >= 0xE0 && b[0] <= 0xE3 {
			toff := uint32(int32(ins.Offset+2) + int32(int8(b[1])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				return decBrLoop, b[0] - 0xE0, tidx, true
			}
		} else if len(b) == 5 && b[0] == 0xE8 {
			toff := uint32(int32(ins.Offset+5) + int32(binary.LittleEndian.Uint32(b[1:5])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				return decBrCall, 0, tidx, true
			}
		}
		return decBrNone, 0, 0, false
	}

	for i := 0; i < nins; i++ {
		if _, _, tidx, ok := localBranchInfo(i); ok && tidx >= 0 && tidx <= nins {
			isTarget[tidx] = true
		}
	}

	cachedInsns := make([]cachedInsn, nins)
	isBranch := make([]bool, nins)
	brKinds := make([]decBrKind, nins)
	brSubs := make([]uint8, nins)
	brTgts := make([]int, nins)
	for i := 0; i < nins; i++ {
		bk, bs, bt, ok := localBranchInfo(i)
		if ok {
			isBranch[i] = true
			brKinds[i] = bk
			brSubs[i] = bs
			brTgts[i] = bt
			continue
		}
		ins := &prog.Insns[i]
		r := findInsnReloc(prog, i)
		cb := append([]byte(nil), ins.Bytes...)
		ci := cachedInsn{bytes: cb}
		if r != nil {
			roff := int(r.Offset - ins.Offset)
			for k := roff; k < roff+4 && k < len(cb); k++ {
				cb[k] = 0
			}
			ci.hasReloc = true
			ci.relocOff = roff
			ci.relocType = r.Type
			ci.relocIRV = fillRelocTarget(prog, &sm, r)
		}
		cachedInsns[i] = ci
	}

	cs := newCodecState(m, st, numExt, numCSyms, prog.Rodata, prog.Data, prog.BssSize, extSymPrior)

	recordRange := func(s *codecState, start, count int) {
		for k := start; k < start+count; k++ {
			if !isBranch[k] {
				s.recordCachedInsn(cachedInsns[k])
			}
		}
	}

	matchJcc := func(j int) (int, int, bool) {
		if isBranch[j] && brKinds[j] == decBrJcc {
			return int(brSubs[j]), brTgts[j], true
		}
		return 0, 0, false
	}

	sameEncodedInsn := func(a, b int) bool {
		if isBranch[a] != isBranch[b] {
			return false
		}
		if isBranch[a] {
			return brKinds[a] == brKinds[b] && brSubs[a] == brSubs[b] && (brTgts[a]-a) == (brTgts[b]-b)
		}
		return cachedInsns[a].equal(cachedInsns[b])
	}

	matchExtCall := func(idx int) (uint32, bool) {
		r := findInsnReloc(prog, idx)
		b := prog.Insns[idx].Bytes
		if len(b) == 5 && b[0] == 0xE8 && r != nil && r.Type == ir.RelocPC32 &&
			r.Offset == prog.Insns[idx].Offset+1 && r.Addend == -4 && sm.progToCompact[r.SymIdx] >= 0 {
			return uint32(sm.progToCompact[r.SymIdx]), true
		}
		return 0, false
	}

	matchPushI32 := func(idx int) (immOrReloc, bool) {
		r := findInsnReloc(prog, idx)
		b := prog.Insns[idx].Bytes
		if len(b) == 5 && b[0] == 0x68 && (r == nil || (r.Type == ir.Reloc32 && r.Offset == prog.Insns[idx].Offset+1)) {
			var irv immOrReloc
			if r != nil {
				irv = fillRelocTarget(prog, &sm, r)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b[1:5])
			}
			return irv, true
		}
		return immOrReloc{}, false
	}

	matchPushAbs := func(idx int) (immOrReloc, bool) {
		r := findInsnReloc(prog, idx)
		b := prog.Insns[idx].Bytes
		if len(b) == 6 && b[0] == 0xFF && b[1] == 0x35 && (r == nil || (r.Type == ir.Reloc32 && r.Offset == prog.Insns[idx].Offset+2)) {
			var irv immOrReloc
			if r != nil {
				irv = fillRelocTarget(prog, &sm, r)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b[2:6])
			}
			return irv, true
		}
		return immOrReloc{}, false
	}

	matchAddEsp := func(idx int) (int8, bool) {
		r := findInsnReloc(prog, idx)
		b := prog.Insns[idx].Bytes
		if r == nil && len(b) == 3 && b[0] == 0x83 && b[1] == 0xC4 {
			return int8(b[2]), true
		}
		return 0, false
	}

	// encodeStep encodes one token starting at instruction index i and returns the number of
	// instructions consumed. When allowCopy/allowRepeat are true, it evaluates exact bit costs
	// on cloned state so visCopy and visRepeat1 are ONLY emitted when strictly profitable!
	var encodeStep func(e *acEncoder, s *codecState, i int, allowCopy, allowRepeat bool) int
	encodeStep = func(e *acEncoder, s *codecState, i int, allowCopy, allowRepeat bool) int {
		in0 := &prog.Insns[i]
		r0 := findInsnReloc(prog, i)
		b0 := in0.Bytes

		// Cost-gated in-file instruction-stream LZ77 (visCopy, len >= 2)
		if allowCopy && i >= 2 && i+2 <= nins {
			bestLen, bestDist, bestRaw := 0, 0, 0
			maxL := nins - i
			if maxL > 24 {
				maxL = 24
			}
			win := i
			if win > 1024 {
				win = 1024
			}
			minJ := i - win
			for j := i - 1; j >= minJ; j-- {
				if !sameEncodedInsn(j, i) {
					continue
				}
				l := 1
				rawB := len(prog.Insns[i].Bytes)
				for l < maxL && j+l < i && !isTarget[i+l] && sameEncodedInsn(j+l, i+l) {
					rawB += len(prog.Insns[i+l].Bytes)
					l++
				}
				if l > bestLen || (l == bestLen && rawB > bestRaw) {
					bestLen = l
					bestDist = i - j
					bestRaw = rawB
				}
			}
			if bestLen >= 2 {
				dCopy := newACDryEncoder()
				sCopy := s.clone()
				sCopy.putOp(&dCopy, i, visCopy)
				putU32Bounded(&dCopy, uint32(bestDist-1), uint32(win-1), m.DeltaClassCDF[1][:], nil, nil)
				putU32Ctx(&dCopy, m, nil, intCtxSmall, uint32(bestLen-2), 22)

				dNorm := newACDryEncoder()
				sNorm := s.clone()
				for k := i; k < i+bestLen; {
					step := encodeStep(&dNorm, sNorm, k, false, true)
					k += step
					if k > i+bestLen {
						// Normal macro extended past bestLen; don't unfairly compare
						dNorm.dryBits = 0
						break
					}
				}
				if dNorm.dryBits > 0 && dCopy.dryBits+0.15 < dNorm.dryBits {
					s.putOp(e, i, visCopy)
					putU32Bounded(e, uint32(bestDist-1), uint32(win-1), m.DeltaClassCDF[1][:], nil, nil)
					putU32Ctx(e, m, s.st, intCtxSmall, uint32(bestLen-2), 22)
					s.callStack = 0
					recordRange(s, i, bestLen)
					return bestLen
				}
			}
		}

		// 4-instruction macros
		if i+3 < nins && !isTarget[i+1] && !isTarget[i+2] && !isTarget[i+3] {
			if r0 == nil && len(b0) == 1 && b0[0] >= 0x50 && b0[0] <= 0x57 {
				if irv1, ok1 := matchPushI32(i + 1); ok1 {
					if csym, ok2 := matchExtCall(i + 2); ok2 {
						if d8, ok3 := matchAddEsp(i + 3); ok3 {
							s.putOp(e, i, visPushRPushI32CallCleanup)
							s.putReg(e, regCtxPushPop, int(b0[0]-0x50))
							s.putImmOrReloc(e, irv1, 3900)
							s.putCallSym(e, csym)
							s.putCallCleanupAdj(e, d8, 8)
							recordRange(s, i, 4)
							return 4
						}
					}
				}
			}
			if irv0, ok0 := matchPushI32(i); ok0 {
				if irv1, ok1 := matchPushI32(i + 1); ok1 {
					if csym, ok2 := matchExtCall(i + 2); ok2 {
						if d8, ok3 := matchAddEsp(i + 3); ok3 {
							s.putOp(e, i, visPush2I32CallCleanup)
							s.putImmOrReloc(e, irv0, 3900)
							s.putImmOrReloc(e, irv1, 3900)
							s.putCallSym(e, csym)
							s.putCallCleanupAdj(e, d8, 8)
							recordRange(s, i, 4)
							return 4
						}
					}
				}
			}
			if irv0, ok0 := matchPushAbs(i); ok0 {
				if irv1, ok1 := matchPushI32(i + 1); ok1 {
					if csym, ok2 := matchExtCall(i + 2); ok2 {
						if d8, ok3 := matchAddEsp(i + 3); ok3 {
							s.putOp(e, i, visPushAbsPushI32CallCleanup)
							s.putImmOrReloc(e, irv0, 3950)
							s.putImmOrReloc(e, irv1, 3900)
							s.putCallSym(e, csym)
							s.putCallCleanupAdj(e, d8, 8)
							recordRange(s, i, 4)
							return 4
						}
					}
				}
			}
		}

		// 3-instruction macros
		if i+2 < nins && !isTarget[i+1] && !isTarget[i+2] {
			r1 := findInsnReloc(prog, i+1)
			r2 := findInsnReloc(prog, i+2)
			b1, b2 := prog.Insns[i+1].Bytes, prog.Insns[i+2].Bytes
			if r0 == nil && len(b0) == 1 && b0[0] >= 0x50 && b0[0] <= 0x57 {
				if irv1, ok1 := matchPushI32(i + 1); ok1 {
					if csym, ok2 := matchExtCall(i + 2); ok2 {
						s.putOp(e, i, visPushRPushI32Call)
						s.putReg(e, regCtxPushPop, int(b0[0]-0x50))
						s.putImmOrReloc(e, irv1, 3900)
						s.putCallSym(e, csym)
						s.addCallStack(8)
						recordRange(s, i, 3)
						return 3
					}
				}
			}
			if irv0, ok0 := matchPushI32(i); ok0 {
				if csym, ok1 := matchExtCall(i + 1); ok1 {
					if d8, ok2 := matchAddEsp(i + 2); ok2 {
						s.putOp(e, i, visPushI32CallCleanup)
						s.putImmOrReloc(e, irv0, 3900)
						s.putCallSym(e, csym)
						s.putCallCleanupAdj(e, d8, 4)
						recordRange(s, i, 3)
						return 3
					}
				}
			}
			if r0 == nil && r1 == nil && r2 == nil {
				if len(b0) == 2 && b0[0] == 0x31 && b0[1] == 0xC0 &&
					len(b1) == 1 && b1[0] == 0xC9 && len(b2) == 1 && b2[0] == 0xC3 {
					s.putOp(e, i, visLeaveRetZero)
					s.clearShadowStack()
					recordRange(s, i, 3)
					return 3
				}
				if len(b0) == 1 && b0[0] >= 0x58 && b0[0] <= 0x5F &&
					len(b1) == 2 && b1[0] == 0x31 && b1[1] == 0xC0 &&
					len(b2) == 1 && b2[0] == 0xC3 {
					s.putOp(e, i, visPopRetZero)
					s.putPopReg(e, int(b0[0]-0x58))
					s.clearShadowStack()
					recordRange(s, i, 3)
					return 3
				}
				if len(b0) == 1 && b0[0] == 0x53 && len(b1) == 1 && b1[0] == 0x56 && len(b2) == 1 && b2[0] == 0x57 {
					s.putOp(e, i, visPushCalleeSave)
					s.putSubBit(e, 0, true)
					s.pushShadowReg(3)
					s.pushShadowReg(6)
					s.pushShadowReg(7)
					recordRange(s, i, 3)
					return 3
				}
				if len(b0) == 5 && b0[0] == 0xB8 && binary.LittleEndian.Uint32(b0[1:5]) == 1 &&
					len(b2) == 2 && b2[0] == 0xCD && b2[1] == 0x80 {
					isXor := len(b1) == 2 && b1[0] == 0x31 && b1[1] == 0xDB
					isMov := len(b1) == 5 && b1[0] == 0xBB && binary.LittleEndian.Uint32(b1[1:5]) == 0
					if isXor || isMov {
						s.putOp(e, i, visExitSys)
						s.putSubBit(e, 1, isXor)
						s.clearShadowStack()
						recordRange(s, i, 3)
						return 3
					}
				}
				if len(b0) == 1 && b0[0] == 0x55 &&
					len(b1) == 2 && b1[0] == 0x89 && b1[1] == 0xE5 &&
					len(b2) == 3 && b2[0] == 0x83 && b2[1] == 0xEC {
					s.putOp(e, i, visPrologSub)
					s.putEspAdj(e, int8(b2[2]))
					s.callStack = 0
					recordRange(s, i, 3)
					return 3
				}
			}
		}

		// 2-instruction macros
		if i+1 < nins && !isTarget[i+1] {
			r1 := findInsnReloc(prog, i+1)
			b1 := prog.Insns[i+1].Bytes
			if r0 == nil && r1 == nil {
				if len(b0) == 1 && b0[0] == 0x55 && len(b1) == 2 && b1[0] == 0x89 && b1[1] == 0xE5 {
					s.putOp(e, i, visPrologue)
					s.callStack = 0
					recordRange(s, i, 2)
					return 2
				}
				if len(b0) == 1 && b0[0] == 0xC9 && len(b1) == 1 && b1[0] == 0xC3 {
					s.putOp(e, i, visEpilogue)
					s.clearShadowStack()
					recordRange(s, i, 2)
					return 2
				}
				if len(b0) == 2 && b0[0] == 0x31 && b0[1] == 0xC0 && len(b1) == 1 && b1[0] == 0xC3 {
					s.putOp(e, i, visRetZero)
					s.clearShadowStack()
					recordRange(s, i, 2)
					return 2
				}
				if len(b0) == 1 && b0[0] == 0x56 && len(b1) == 1 && b1[0] == 0x57 {
					s.putOp(e, i, visPushCalleeSave)
					s.putSubBit(e, 0, false)
					s.pushShadowReg(6)
					s.pushShadowReg(7)
					recordRange(s, i, 2)
					return 2
				}
			}
			if irv0, ok0 := matchPushI32(i); ok0 {
				if csym, ok1 := matchExtCall(i + 1); ok1 {
					s.putOp(e, i, visPushI32Call)
					s.putImmOrReloc(e, irv0, 3900)
					s.putCallSym(e, csym)
					s.addCallStack(4)
					recordRange(s, i, 2)
					return 2
				}
			}
			if d8, ok1 := matchAddEsp(i + 1); ok1 {
				if csym, ok0 := matchExtCall(i); ok0 {
					s.putOp(e, i, visCallCleanup)
					s.putSubBit(e, 2, true)
					s.putCallSym(e, csym)
					s.putCallCleanupAdj(e, d8, 0)
					recordRange(s, i, 2)
					return 2
				} else if isBranch[i] && brKinds[i] == decBrCall {
					s.putOp(e, i, visCallCleanup)
					s.putSubBit(e, 2, false)
					s.putBranchTarget(e, 3, i, brTgts[i])
					s.putCallCleanupAdj(e, d8, 0)
					recordRange(s, i, 2)
					return 2
				}
			}
			if r0 == nil && len(b0) == 3 && b0[0] == 0x83 && (b0[1]&0xF8) == 0xF8 {
				if cc, tidx, ok := matchJcc(i + 1); ok {
					s.putOp(e, i, visCmpI8RJcc)
					s.putReg(e, regCtxAluDst, int(b0[1]&7))
					s.putImm8(e, int8(b0[2]))
					s.putCC(e, 1, cc)
					s.putBranchTarget(e, 1, i+1, tidx)
					s.callStack = 0
					recordRange(s, i, 2)
					return 2
				}
			}
			if r0 == nil && len(b0) == 2 && b0[0] == 0x39 && (b0[1]&0xC0) == 0xC0 {
				if cc, tidx, ok := matchJcc(i + 1); ok {
					r1 := int((b0[1] >> 3) & 7)
					s.putOp(e, i, visCmpRRJcc)
					s.putReg(e, regCtxAluDst, r1)
					s.putRegPartnerDiff(e, regCtxPartner, int(b0[1]&7), r1)
					s.putCC(e, 1, cc)
					s.putBranchTarget(e, 1, i+1, tidx)
					s.callStack = 0
					recordRange(s, i, 2)
					return 2
				}
			}
			if len(b0) >= 2 && (b0[0] == 0x3B || b0[0] == 0x39) {
				if mo, okM := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); okM && 1+mo.byteLen == len(b0) {
					if cc, tidx, ok := matchJcc(i + 1); ok {
						s.putOp(e, i, visCmpMemRJcc)
						s.putSubBit(e, 4, b0[0] == 0x3B)
						s.putReg(e, regCtxAluDst, int((b0[1]>>3)&7))
						s.putMemOp(e, 1, mo)
						s.putCC(e, 1, cc)
						s.putBranchTarget(e, 1, i+1, tidx)
						s.callStack = 0
						recordRange(s, i, 2)
						return 2
					}
				}
			}
			if r0 == nil && len(b0) == 2 && b0[0] == 0x85 && (b0[1]&0xC0) == 0xC0 && ((b0[1]>>3)&7) == (b0[1]&7) {
				if cc, tidx, ok := matchJcc(i + 1); ok {
					s.putOp(e, i, visTestSelfJcc)
					s.putReg(e, regCtxZeroTest, int(b0[1]&7))
					s.putCC(e, 0, cc)
					s.putBranchTarget(e, 1, i+1, tidx)
					s.callStack = 0
					recordRange(s, i, 2)
					return 2
				}
			}
			if r0 == nil && len(b0) == 1 && b0[0] >= 0x40 && b0[0] <= 0x4F {
				if cc, tidx, ok := matchJcc(i + 1); ok {
					s.putOp(e, i, visIncDecJcc)
					s.putSubBit(e, 5, b0[0] >= 0x48)
					s.putReg(e, regCtxIncDec, int(b0[0]&7))
					s.putCC(e, 0, cc)
					s.putBranchTarget(e, 1, i+1, tidx)
					s.callStack = 0
					recordRange(s, i, 2)
					return 2
				}
			}
		}

		// Cost-gated exact 1-instruction MRU repeat (visRepeat1)
		if allowRepeat && !isBranch[i] && (len(b0) >= 2 || r0 != nil) {
			if mruIdx := s.findCachedInsn(cachedInsns[i]); mruIdx >= 0 {
				dRep := newACDryEncoder()
				sRep := s.clone()
				sRep.putOp(&dRep, i, visRepeat1)
				putMRUIndex(&dRep, mruIdx, len(sRep.insnMRU))

				dNorm := newACDryEncoder()
				sNorm := s.clone()
				encodeStep(&dNorm, sNorm, i, false, false)

				if dRep.dryBits+0.15 < dNorm.dryBits {
					s.putOp(e, i, visRepeat1)
					putMRUIndex(e, mruIdx, len(s.insnMRU))
					s.callStack = 0
					recordRange(s, i, 1)
					return 1
				}
			}
		}

		// Single-instruction VIS opcodes
		if r0 == nil && len(b0) == 1 && b0[0] == 0xC3 {
			s.putOp(e, i, visRet)
			s.clearShadowStack()
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0xCD && b0[1] == 0x80 {
			s.putOp(e, i, visInt80)
			s.callStack = 0
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 1 && b0[0] >= 0x50 && b0[0] <= 0x57 {
			r := int(b0[0] - 0x50)
			s.putOp(e, i, visPushR)
			s.putReg(e, regCtxPushPop, r)
			s.pushShadowReg(r)
			s.addCallStack(4)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 1 && b0[0] >= 0x58 && b0[0] <= 0x5F {
			s.putOp(e, i, visPopR)
			s.putPopReg(e, int(b0[0]-0x58))
			s.addCallStack(-4)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 1 && b0[0] >= 0x40 && b0[0] <= 0x4F {
			s.putOp(e, i, visIncDecR)
			s.putSubBit(e, 6, b0[0] >= 0x48)
			s.putReg(e, regCtxIncDec, int(b0[0]&7))
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0x6A {
			s.putOp(e, i, visPushI8)
			s.putImm8(e, int8(b0[1]))
			s.addCallStack(4)
			recordRange(s, i, 1)
			return 1
		}
		if irv, ok := matchPushI32(i); ok {
			s.putOp(e, i, visPushI32)
			s.putImmOrReloc(e, irv, 3800)
			s.addCallStack(4)
			recordRange(s, i, 1)
			return 1
		}
		if irv, ok := matchPushAbs(i); ok {
			s.putOp(e, i, visPushAbs)
			s.putImmOrReloc(e, irv, 3950)
			s.addCallStack(4)
			recordRange(s, i, 1)
			return 1
		}
		if len(b0) == 5 && b0[0] >= 0xB8 && b0[0] <= 0xBF && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1)) {
			s.putOp(e, i, visMovI32R)
			s.putReg(e, regCtxMovI32, int(b0[0]-0xB8))
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[1:5])
			}
			s.putImmOrReloc(e, irv, 1600)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0x89 && (b0[1]&0xC0) == 0xC0 {
			r1 := int((b0[1] >> 3) & 7)
			s.putOp(e, i, visMovRR)
			s.putReg(e, regCtxMovSrc, r1)
			s.putRegPartnerDiff(e, regCtxPartner, int(b0[1]&7), r1)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x8B && (b0[1]&0xC7) == 0x45 {
			s.putOp(e, i, visMovEbpR)
			s.putReg(e, regCtxMovDst, int((b0[1]>>3)&7))
			s.putEbpDisp(e, int8(b0[2]))
			recordRange(s, i, 1)
			return 1
		}
		if (len(b0) == 5 && b0[0] == 0xA1 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1))) ||
			(len(b0) == 6 && b0[0] == 0x8B && (b0[1]&0xC7) == 0x05 && ((b0[1]>>3)&7) != 0 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2))) {
			s.putOp(e, i, visMovAbsR)
			r := 0
			off := 1
			if b0[0] != 0xA1 {
				r = int((b0[1] >> 3) & 7)
				off = 2
			}
			s.putReg(e, regCtxMovDst, r)
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[off : off+4])
			}
			s.putImmOrReloc(e, irv, 3950)
			recordRange(s, i, 1)
			return 1
		}
		if (len(b0) == 5 && b0[0] == 0xA3 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1))) ||
			(len(b0) == 6 && b0[0] == 0x89 && (b0[1]&0xC7) == 0x05 && ((b0[1]>>3)&7) != 0 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2))) {
			s.putOp(e, i, visMovRAbs)
			r := 0
			off := 1
			if b0[0] != 0xA3 {
				r = int((b0[1] >> 3) & 7)
				off = 2
			}
			s.putReg(e, regCtxMovSrc, r)
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[off : off+4])
			}
			s.putImmOrReloc(e, irv, 3950)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0x31 && (b0[1]&0xC0) == 0xC0 && ((b0[1]>>3)&7) == (b0[1]&7) {
			s.putOp(e, i, visZeroReg)
			s.putReg(e, regCtxZeroTest, int(b0[1]&7))
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0x85 && (b0[1]&0xC0) == 0xC0 {
			s.putOp(e, i, visTestRR)
			s.putSubBit(e, 7, false)
			s.putReg(e, regCtxZeroTest, int((b0[1]>>3)&7))
			s.putRegPartner(e, regCtxPartner, int(b0[1]&7), -1)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && ((len(b0) == 5 && b0[0] == 0xA9) || (len(b0) == 6 && b0[0] == 0xF7 && (b0[1]&0xF8) == 0xC0 && (b0[1]&7) != 0)) {
			s.putOp(e, i, visTestRR)
			s.putSubBit(e, 7, true)
			r := 0
			off := 1
			if b0[0] == 0xF7 {
				r = int(b0[1] & 7)
				off = 2
			}
			s.putReg(e, regCtxAluDst, r)
			s.putImm32(e, int32(binary.LittleEndian.Uint32(b0[off:off+4])))
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x83 && b0[1] == 0xEC {
			d8 := int8(b0[2])
			s.putOp(e, i, visSubEspI8)
			s.putEspAdj(e, d8)
			if d8 > 0 {
				s.addCallStack(int(d8))
			}
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x83 && b0[1] == 0xC4 {
			s.putOp(e, i, visAddEspI8)
			s.putCallCleanupAdj(e, int8(b0[2]), 0)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x83 && (b0[1]&0xC0) == 0xC0 {
			s.putOp(e, i, visAluI8R)
			s.putAlu(e, 0, int((b0[1]>>3)&7))
			s.putReg(e, regCtxAluDst, int(b0[1]&7))
			s.putImm8(e, int8(b0[2]))
			recordRange(s, i, 1)
			return 1
		}
		if (len(b0) == 5 && (b0[0]&0xC7) == 0x05 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1))) ||
			(len(b0) == 6 && b0[0] == 0x81 && (b0[1]&0xC0) == 0xC0 && (b0[1]&7) != 0 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2))) {
			s.putOp(e, i, visAluI32R)
			alu := int((b0[0] >> 3) & 7)
			reg := 0
			off := 1
			if b0[0] == 0x81 {
				alu = int((b0[1] >> 3) & 7)
				reg = int(b0[1] & 7)
				off = 2
			}
			s.putAlu(e, 1, alu)
			s.putReg(e, regCtxAluDst, reg)
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[off : off+4])
			}
			s.putImmOrReloc(e, irv, 600)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 2 && (b0[0]&0xC7) == 0x01 && (b0[1]&0xC0) == 0xC0 {
			alu := int((b0[0] >> 3) & 7)
			r1 := int((b0[1] >> 3) & 7)
			r2 := int(b0[1] & 7)
			s.putOp(e, i, visAluRR)
			s.putAlu(e, 2, alu)
			s.putReg(e, regCtxAluDst, r1)
			excl := -1
			if alu == 6 {
				excl = r1
			}
			s.putRegPartner(e, regCtxPartner, r2, excl)
			recordRange(s, i, 1)
			return 1
		}
		if len(b0) == 6 && (b0[0]&0xC7) == 0x03 && (b0[1]&0xC7) == 0x05 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2)) {
			s.putOp(e, i, visAluAbsR)
			s.putAlu(e, 2, int((b0[0]>>3)&7))
			s.putReg(e, regCtxAluDst, int((b0[1]>>3)&7))
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[2:6])
			}
			s.putImmOrReloc(e, irv, 3950)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0xF7 && (b0[1]&0xC0) == 0xC0 && ((b0[1]>>3)&7) >= 2 {
			ext := int((b0[1]>>3)&7) - 2
			s.putOp(e, i, visUnaryShiftR)
			s.putSubBit(e, 8, false)
			if s.st != nil {
				s.st.UnaryReg[ext]++
			}
			e.putCDF(ext, m.UnaryRegCDF[:])
			s.putReg(e, regCtxAluDst, int(b0[1]&7))
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && ((len(b0) == 2 && (b0[0] == 0xD1 || b0[0] == 0xD3) && (b0[1]&0xC0) == 0xC0) ||
			(len(b0) == 3 && b0[0] == 0xC1 && (b0[1]&0xC0) == 0xC0)) {
			ext := int((b0[1] >> 3) & 7)
			s.putOp(e, i, visUnaryShiftR)
			s.putSubBit(e, 8, true)
			if s.st != nil {
				s.st.ShiftOp[ext]++
			}
			e.putCDF(ext, m.ShiftOpCDF[:])
			s.putReg(e, regCtxAluDst, int(b0[1]&7))
			isCL := b0[0] == 0xD3
			s.putSubBit(e, 9, isCL)
			if !isCL {
				cnt := uint32(1)
				if b0[0] == 0xC1 {
					cnt = uint32(b0[2])
				}
				putU32Ctx(e, m, s.st, intCtxSmall, cnt, 255)
			}
			recordRange(s, i, 1)
			return 1
		}
		// Calls & local branches
		if csym, ok := matchExtCall(i); ok {
			s.putOp(e, i, visCall)
			s.putSubBit(e, 3, true)
			s.putCallSym(e, csym)
			recordRange(s, i, 1)
			return 1
		}
		if isBranch[i] {
			switch brKinds[i] {
			case decBrCall:
				s.putOp(e, i, visCall)
				s.putSubBit(e, 3, false)
				s.putBranchTarget(e, 3, i, brTgts[i])
			case decBrJmp:
				s.putOp(e, i, visJmp)
				s.putBranchTarget(e, 0, i, brTgts[i])
				s.callStack = 0
			case decBrJcc:
				s.putOp(e, i, visJcc)
				s.putCC(e, 2, int(brSubs[i]))
				s.putBranchTarget(e, 1, i, brTgts[i])
				s.callStack = 0
			case decBrLoop:
				s.putOp(e, i, visLoop)
				e.putUniform(uint32(brSubs[i]), 4)
				s.putBranchTarget(e, 2, i, brTgts[i])
				s.callStack = 0
			}
			return 1
		}

		// Memory operand instructions
		if b0[0] == 0x8B {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				s.putOp(e, i, visMovMemR)
				s.putReg(e, regCtxMovDst, int((b0[1]>>3)&7))
				s.putMemOp(e, 0, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		if b0[0] == 0x89 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				s.putOp(e, i, visMovRMem)
				s.putReg(e, regCtxMovSrc, int((b0[1]>>3)&7))
				s.putMemOp(e, 0, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		if b0[0] == 0xC7 && len(b0) >= 6 && ((b0[1]>>3)&7) == 0 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen+4 == len(b0) {
				immPos := 1 + mo.byteLen
				relOnImm := r0 != nil && r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+uint32(immPos)
				if r0 == nil || relOnImm || mo.disp32.isReloc {
					s.putOp(e, i, visMovI32Mem)
					s.putMemOp(e, 0, mo)
					var irv immOrReloc
					if relOnImm {
						irv = fillRelocTarget(prog, &sm, r0)
					} else {
						irv.lit = binary.LittleEndian.Uint32(b0[immPos : immPos+4])
					}
					s.putImmOrReloc(e, irv, 600)
					recordRange(s, i, 1)
					return 1
				}
			}
		}
		if (b0[0] == 0x83 || b0[0] == 0x81) && len(b0) >= 3 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok {
				immSz := 4
				if b0[0] == 0x83 {
					immSz = 1
				}
				immPos := 1 + mo.byteLen
				if immPos+immSz == len(b0) {
					relOnImm := r0 != nil && immSz == 4 && r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+uint32(immPos)
					if r0 == nil || relOnImm || mo.disp32.isReloc {
						s.putOp(e, i, visAluIMem)
						s.putSubBit(e, 10, immSz == 1)
						if immSz == 1 {
							s.putAlu(e, 0, int((b0[1]>>3)&7))
						} else {
							s.putAlu(e, 1, int((b0[1]>>3)&7))
						}
						s.putMemOp(e, 1, mo)
						if immSz == 1 {
							s.putImm8(e, int8(b0[immPos]))
						} else {
							var irv immOrReloc
							if relOnImm {
								irv = fillRelocTarget(prog, &sm, r0)
							} else {
								irv.lit = binary.LittleEndian.Uint32(b0[immPos : immPos+4])
							}
							s.putImmOrReloc(e, irv, 600)
						}
						recordRange(s, i, 1)
						return 1
					}
				}
			}
		}
		if (b0[0]&0xC7) == 0x03 || (b0[0]&0xC7) == 0x01 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				s.putOp(e, i, visAluMem)
				s.putSubBit(e, 11, (b0[0]&2) != 0)
				s.putAlu(e, 2, int((b0[0]>>3)&7))
				s.putReg(e, regCtxAluDst, int((b0[1]>>3)&7))
				s.putMemOp(e, 1, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		if len(b0) >= 2 {
			uid := -1
			for k, row := range unaryMemTbl {
				if b0[0] == row[0] && ((b0[1]>>3)&7) == row[1] {
					uid = k
					break
				}
			}
			if uid >= 0 {
				if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
					s.putOp(e, i, visUnaryMem)
					if s.st != nil {
						s.st.UnaryMem[uid]++
					}
					e.putCDF(uid, m.UnaryMemCDF[:])
					s.putMemOp(e, 3, mo)
					if uid == 8 {
						s.addCallStack(4)
					} else if uid == 9 {
						s.addCallStack(-4)
					}
					recordRange(s, i, 1)
					return 1
				}
			}
		}
		if b0[0] == 0x8D {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				s.putOp(e, i, visLeaMemR)
				s.putReg(e, regCtxMovDst, int((b0[1]>>3)&7))
				s.putMemOp(e, 2, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		if len(b0) >= 2 {
			xid := -1
			for k, row := range x87Tbl {
				if b0[0] == row[0] && ((b0[1]>>3)&7) == row[1] {
					xid = k
					break
				}
			}
			if xid >= 0 {
				if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
					s.putOp(e, i, visX87Mem)
					if s.st != nil {
						s.st.X87[xid]++
					}
					e.putCDF(xid, m.X87CDF[:])
					s.putMemOp(e, 3, mo)
					recordRange(s, i, 1)
					return 1
				}
			}
		}
		if len(b0) >= 3 {
			sid, modrmP := -1, -1
			if b0[0] == 0x0F {
				for k, row := range sseTbl {
					if row[0] == 0 && row[1] == b0[1] {
						sid, modrmP = k, 2
						break
					}
				}
			} else if (b0[0] == 0xF2 || b0[0] == 0xF3 || b0[0] == 0x66) && len(b0) >= 4 && b0[1] == 0x0F {
				for k, row := range sseTbl {
					if row[0] == b0[0] && row[1] == b0[2] {
						sid, modrmP = k, 3
						break
					}
				}
			}
			if sid >= 0 {
				modrm := b0[modrmP]
				if r0 == nil && (modrm&0xC0) == 0xC0 && modrmP+1 == len(b0) {
					s.putOp(e, i, visSSEOp)
					if s.st != nil {
						s.st.SSE[sid]++
					}
					e.putCDF(sid, m.SSECDF[:])
					s.putSubBit(e, 12, true)
					s.putXmmReg(e, int((modrm>>3)&7))
					s.putXmmReg(e, int(modrm&7))
					recordRange(s, i, 1)
					return 1
				}
				if mo, ok := parseMemOp(b0[modrmP:], in0.Offset, modrmP, r0, prog, &sm); ok && modrmP+mo.byteLen == len(b0) {
					s.putOp(e, i, visSSEOp)
					if s.st != nil {
						s.st.SSE[sid]++
					}
					e.putCDF(sid, m.SSECDF[:])
					s.putSubBit(e, 12, false)
					s.putXmmReg(e, int((modrm>>3)&7))
					s.putMemOp(e, 3, mo)
					recordRange(s, i, 1)
					return 1
				}
			}
		}

		// movzbl / movzwl / movsbl / movswl
		if len(b0) >= 3 && b0[0] == 0x0F && (b0[1] == 0xB6 || b0[1] == 0xB7 || b0[1] == 0xBE || b0[1] == 0xBF) {
			kind := 0
			switch b0[1] {
			case 0xB7:
				kind = 1
			case 0xBE:
				kind = 2
			case 0xBF:
				kind = 3
			}
			if r0 == nil && len(b0) == 3 && (b0[2]&0xC0) == 0xC0 {
				s.putOp(e, i, visMovzxSx)
				if s.st != nil {
					s.st.Movzx[kind]++
				}
				e.putCDF(kind, m.MovzxCDF[:])
				s.putSubBit(e, 13, true)
				s.putReg(e, regCtxMovDst, int((b0[2]>>3)&7))
				s.putRegNoUpdate(e, regCtxPartner, int(b0[2]&7), -1)
				recordRange(s, i, 1)
				return 1
			}
			if mo, ok := parseMemOp(b0[2:], in0.Offset, 2, r0, prog, &sm); ok && 2+mo.byteLen == len(b0) {
				s.putOp(e, i, visMovzxSx)
				if s.st != nil {
					s.st.Movzx[kind]++
				}
				e.putCDF(kind, m.MovzxCDF[:])
				s.putSubBit(e, 13, false)
				s.putReg(e, regCtxMovDst, int((b0[2]>>3)&7))
				s.putMemOp(e, 2, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		// imull
		if len(b0) >= 3 && b0[0] == 0x0F && b0[1] == 0xAF {
			if r0 == nil && len(b0) == 3 && (b0[2]&0xC0) == 0xC0 {
				s.putOp(e, i, visImul)
				if s.st != nil {
					s.st.Imul[0]++
				}
				e.putCDF(0, m.ImulCDF[:])
				e.putBit(true, 2048)
				s.putReg(e, regCtxAluDst, int((b0[2]>>3)&7))
				s.putRegPartner(e, regCtxPartner, int(b0[2]&7), -1)
				recordRange(s, i, 1)
				return 1
			}
			if mo, ok := parseMemOp(b0[2:], in0.Offset, 2, r0, prog, &sm); ok && 2+mo.byteLen == len(b0) {
				s.putOp(e, i, visImul)
				if s.st != nil {
					s.st.Imul[0]++
				}
				e.putCDF(0, m.ImulCDF[:])
				e.putBit(false, 2048)
				s.putReg(e, regCtxAluDst, int((b0[2]>>3)&7))
				s.putMemOp(e, 3, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x6B && (b0[1]&0xC0) == 0xC0 {
			s.putOp(e, i, visImul)
			if s.st != nil {
				s.st.Imul[1]++
			}
			e.putCDF(1, m.ImulCDF[:])
			s.putReg(e, regCtxAluDst, int((b0[1]>>3)&7))
			s.putRegPartner(e, regCtxPartner, int(b0[1]&7), -1)
			s.putImm8(e, int8(b0[2]))
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 6 && b0[0] == 0x69 && (b0[1]&0xC0) == 0xC0 {
			s.putOp(e, i, visImul)
			if s.st != nil {
				s.st.Imul[2]++
			}
			e.putCDF(2, m.ImulCDF[:])
			s.putReg(e, regCtxAluDst, int((b0[1]>>3)&7))
			s.putRegPartner(e, regCtxPartner, int(b0[1]&7), -1)
			s.putImm32(e, int32(binary.LittleEndian.Uint32(b0[2:6])))
			recordRange(s, i, 1)
			return 1
		}
		// 8-bit movb / alub
		if r0 == nil && len(b0) == 2 && b0[0] >= 0xB0 && b0[0] <= 0xB7 {
			s.putOp(e, i, visByteOp)
			if s.st != nil {
				s.st.ByteOp[0]++
			}
			e.putCDF(0, m.ByteOpCDF[:])
			s.putReg(e, regCtxByte, int(b0[0]-0xB0))
			s.putImm8(e, int8(b0[1]))
			recordRange(s, i, 1)
			return 1
		}
		if len(b0) >= 2 && (b0[0] == 0x88 || b0[0] == 0x8A) {
			if r0 == nil && len(b0) == 2 && (b0[1]&0xC0) == 0xC0 && b0[0] == 0x88 {
				s.putOp(e, i, visByteOp)
				if s.st != nil {
					s.st.ByteOp[1]++
				}
				e.putCDF(1, m.ByteOpCDF[:])
				s.putReg(e, regCtxByte, int((b0[1]>>3)&7))
				s.putRegPartner(e, regCtxByte, int(b0[1]&7), -1)
				recordRange(s, i, 1)
				return 1
			}
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				s.putOp(e, i, visByteOp)
				kind := 2
				if b0[0] == 0x8A {
					kind = 3
				}
				if s.st != nil {
					s.st.ByteOp[kind]++
				}
				e.putCDF(kind, m.ByteOpCDF[:])
				s.putReg(e, regCtxByte, int((b0[1]>>3)&7))
				s.putMemOp(e, 2, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		if len(b0) >= 3 && b0[0] == 0xC6 && ((b0[1]>>3)&7) == 0 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen+1 == len(b0) {
				s.putOp(e, i, visByteOp)
				if s.st != nil {
					s.st.ByteOp[4]++
				}
				e.putCDF(4, m.ByteOpCDF[:])
				s.putMemOp(e, 2, mo)
				s.putImm8(e, int8(b0[1+mo.byteLen]))
				recordRange(s, i, 1)
				return 1
			}
		}
		if (r0 == nil && len(b0) == 2 && (b0[0]&0xC7) == 0x04) ||
			(len(b0) >= 3 && b0[0] == 0x80) {
			if r0 == nil && len(b0) == 2 && (b0[0]&0xC7) == 0x04 {
				s.putOp(e, i, visByteOp)
				if s.st != nil {
					s.st.ByteOp[5]++
				}
				e.putCDF(5, m.ByteOpCDF[:])
				s.putAlu(e, 0, int((b0[0]>>3)&7))
				e.putBit(true, 2048)
				s.putReg(e, regCtxByte, 0)
				s.putImm8(e, int8(b0[1]))
				recordRange(s, i, 1)
				return 1
			}
			if r0 == nil && len(b0) == 3 && b0[0] == 0x80 && (b0[1]&0xC0) == 0xC0 && (b0[1]&7) != 0 {
				s.putOp(e, i, visByteOp)
				if s.st != nil {
					s.st.ByteOp[5]++
				}
				e.putCDF(5, m.ByteOpCDF[:])
				s.putAlu(e, 0, int((b0[1]>>3)&7))
				e.putBit(true, 2048)
				s.putReg(e, regCtxByte, int(b0[1]&7))
				s.putImm8(e, int8(b0[2]))
				recordRange(s, i, 1)
				return 1
			}
			if b0[0] == 0x80 {
				if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen+1 == len(b0) {
					s.putOp(e, i, visByteOp)
					if s.st != nil {
						s.st.ByteOp[5]++
					}
					e.putCDF(5, m.ByteOpCDF[:])
					s.putAlu(e, 0, int((b0[1]>>3)&7))
					e.putBit(false, 2048)
					s.putMemOp(e, 2, mo)
					s.putImm8(e, int8(b0[1+mo.byteLen]))
					recordRange(s, i, 1)
					return 1
				}
			}
		}
		// MiscShort
		if r0 == nil && len(b0) == 1 && b0[0] >= 0x91 && b0[0] <= 0x97 {
			s.putOp(e, i, visMiscShort)
			if s.st != nil {
				s.st.Misc[0]++
			}
			e.putCDF(0, m.MiscCDF[:])
			s.putRegCore(e, regCtxMovDst, int(b0[0]-0x90), 0, true, true)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x0F && b0[1] >= 0x90 && b0[1] <= 0x9F && (b0[2]&0xF8) == 0xC0 {
			s.putOp(e, i, visMiscShort)
			if s.st != nil {
				s.st.Misc[1]++
			}
			e.putCDF(1, m.MiscCDF[:])
			s.putCC(e, 2, int(b0[1]-0x90))
			s.putReg(e, regCtxByte, int(b0[2]&7))
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 1 {
			mid := -1
			for k, mb := range misc1ByteTbl {
				if b0[0] == mb {
					mid = k
					break
				}
			}
			if mid >= 0 {
				s.putOp(e, i, visMiscShort)
				if s.st != nil {
					s.st.Misc[2]++
					s.st.Misc1Byte[mid]++
				}
				e.putCDF(2, m.MiscCDF[:])
				e.putCDF(mid, m.Misc1ByteCDF[:])
				if b0[0] == 0xC9 {
					s.clearShadowStack()
				}
				recordRange(s, i, 1)
				return 1
			}
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0xF3 {
			mid := -1
			for k := 0; k < 10; k++ {
				if b0[1] == misc1ByteTbl[k] {
					mid = k
					break
				}
			}
			if mid >= 0 {
				s.putOp(e, i, visMiscShort)
				if s.st != nil {
					s.st.Misc[3]++
					s.st.Misc1Byte[mid]++
				}
				e.putCDF(3, m.MiscCDF[:])
				var w [10]uint32
				for k := 0; k < 10; k++ {
					w[k] = uint32(m.Misc1ByteCDF[k+1] - m.Misc1ByteCDF[k])
				}
				e.putWeights(mid, w[:])
				recordRange(s, i, 1)
				return 1
			}
		}

		// visBitMisc
		if r0 == nil && len(b0) == 2 && b0[0] == 0x87 && (b0[1]&0xC0) == 0xC0 {
			r1 := int((b0[1] >> 3) & 7)
			s.putOp(e, i, visBitMisc)
			if s.st != nil {
				s.st.BitMisc[0]++
			}
			e.putCDF(0, m.BitMiscCDF[:])
			s.putReg(e, regCtxMovDst, r1)
			s.putRegPartnerDiff(e, regCtxPartner, int(b0[1]&7), r1)
			recordRange(s, i, 1)
			return 1
		}
		if len(b0) >= 3 && b0[0] == 0x0F && (b0[1] == 0xBC || b0[1] == 0xBD) {
			if r0 == nil && len(b0) == 3 && (b0[2]&0xC0) == 0xC0 {
				s.putOp(e, i, visBitMisc)
				if s.st != nil {
					s.st.BitMisc[1]++
				}
				e.putCDF(1, m.BitMiscCDF[:])
				e.putBit(b0[1] == 0xBD, 2048)
				e.putBit(true, 2800)
				s.putReg(e, regCtxAluDst, int((b0[2]>>3)&7))
				s.putRegPartner(e, regCtxPartner, int(b0[2]&7), -1)
				recordRange(s, i, 1)
				return 1
			}
			if mo, ok := parseMemOp(b0[2:], in0.Offset, 2, r0, prog, &sm); ok && 2+mo.byteLen == len(b0) {
				s.putOp(e, i, visBitMisc)
				if s.st != nil {
					s.st.BitMisc[1]++
				}
				e.putCDF(1, m.BitMiscCDF[:])
				e.putBit(b0[1] == 0xBD, 2048)
				e.putBit(false, 2800)
				s.putReg(e, regCtxAluDst, int((b0[2]>>3)&7))
				s.putMemOp(e, 3, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		if len(b0) >= 3 && b0[0] == 0x0F && b0[1] >= 0x40 && b0[1] <= 0x4F {
			if r0 == nil && len(b0) == 3 && (b0[2]&0xC0) == 0xC0 {
				s.putOp(e, i, visBitMisc)
				if s.st != nil {
					s.st.BitMisc[2]++
				}
				e.putCDF(2, m.BitMiscCDF[:])
				s.putCC(e, 2, int(b0[1]-0x40))
				e.putBit(true, 2400)
				s.putReg(e, regCtxMovDst, int((b0[2]>>3)&7))
				s.putRegPartner(e, regCtxPartner, int(b0[2]&7), -1)
				recordRange(s, i, 1)
				return 1
			}
			if mo, ok := parseMemOp(b0[2:], in0.Offset, 2, r0, prog, &sm); ok && 2+mo.byteLen == len(b0) {
				s.putOp(e, i, visBitMisc)
				if s.st != nil {
					s.st.BitMisc[2]++
				}
				e.putCDF(2, m.BitMiscCDF[:])
				s.putCC(e, 2, int(b0[1]-0x40))
				e.putBit(false, 2400)
				s.putReg(e, regCtxMovDst, int((b0[2]>>3)&7))
				s.putMemOp(e, 3, mo)
				recordRange(s, i, 1)
				return 1
			}
		}
		if r0 == nil && len(b0) == 2 && b0[0] >= 0xD8 && b0[0] <= 0xDF && b0[1] >= 0xC0 {
			s.putOp(e, i, visBitMisc)
			if s.st != nil {
				s.st.BitMisc[3]++
			}
			e.putCDF(3, m.BitMiscCDF[:])
			e.putUniform(uint32(b0[0]-0xD8), 8)
			e.putUniform(uint32(b0[1]-0xC0), 64)
			recordRange(s, i, 1)
			return 1
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x0F && (b0[1] == 0xA3 || b0[1] == 0xAB || b0[1] == 0xB3 || b0[1] == 0xBB) && (b0[2]&0xC0) == 0xC0 {
			s.putOp(e, i, visBitMisc)
			if s.st != nil {
				s.st.BitMisc[4]++
			}
			e.putCDF(4, m.BitMiscCDF[:])
			e.putUniform(uint32((b0[1]-0xA3)/8), 4)
			s.putReg(e, regCtxAluDst, int((b0[2]>>3)&7))
			s.putRegPartner(e, regCtxPartner, int(b0[2]&7), -1)
			recordRange(s, i, 1)
			return 1
		}

		// Universal lossless fallback: visRaw
		s.putOp(e, i, visRaw)
		e.setTag("raw")
		if s.st != nil {
			s.st.RawLen[len(b0)-1]++
		}
		e.putCDF(len(b0)-1, m.RawLenCDF[:])
		e.putBit(r0 != nil, 800)
		roff := -1
		if r0 != nil {
			roff = int(r0.Offset - in0.Offset)
			e.putUniform(uint32(roff), uint32(len(b0)))
			e.putBit(r0.Type == ir.RelocPC32, 400)
			s.putRelocOnly(e, fillRelocTarget(prog, &sm, r0))
		}
		for k, v := range b0 {
			if r0 != nil && k >= roff && k < roff+4 {
				continue
			}
			if s.st != nil {
				s.st.RawByte[v]++
			}
			e.putCDF(int(v), m.RawByteCDF[:])
		}
		recordRange(s, i, 1)
		return 1
	}

	for i := 0; i < nins; {
		i += encodeStep(&enc, cs, i, true, true)
	}

	// End of instruction stream
	cs.putOp(&enc, nins, visEOF)

	// 6. Extra global .text symbol instruction indices
	if extraGlobs > 0 {
		enc.setTag("globsym")
		for _, pidx := range sm.globProgIdx[startG:] {
			s := &prog.Syms[pidx]
			if s.Section == ir.SecText {
				idx := findInsnByOff(prog, s.Value)
				if idx < 0 {
					idx = 0
				}
				putUniformAny(&enc, uint32(idx), uint32(nins+1))
			}
		}
	}

	// 7. Non-.text relocations
	if numDataRelocs > 0 {
		enc.setTag("datareloc")
		putU32Ctx(&enc, m, st, intCtxSmall, uint32(numDataRelocs-1), 0xFFFFFFFF)
		for r := range prog.Relocs {
			rel := &prog.Relocs[r]
			if rel.Section == ir.SecText {
				continue
			}
			enc.putBit(rel.Section == ir.SecRodata, 1024)
			putU32Ctx(&enc, m, st, intCtxLen, rel.Offset, 0xFFFFFFFF)
			irv := fillRelocTarget(prog, &sm, rel)
			enc.putUniform(uint32(irv.kind), 5)
			if irv.kind == 4 && numCSyms > 1 {
				enc.putUniform(irv.symIdx, uint32(numCSyms))
			}
			putS32Ctx(&enc, m, st, intCtxImm32, irv.addend, 0xFFFFFFFF)
		}
	}

	if st != nil {
		return nil
	}
	return enc.finish()
}
