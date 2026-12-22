package compact

import (
	"encoding/binary"

	"gophenc/internal/ir"
)

// Virtual Instruction Set (VIS) opcodes (0..47).
const (
	visPrologue      = 0  // push %ebp; mov %esp, %ebp
	visEpilogue      = 1  // leave; ret
	visRetZero       = 2  // xor %eax, %eax; ret
	visLeaveRetZero  = 3  // xor %eax, %eax; leave; ret
	visExitSysXor    = 4  // mov $1, %eax; xor %ebx, %ebx; int $0x80
	visExitSysMov    = 5  // mov $1, %eax; mov $0, %ebx; int $0x80
	visCallCleanup   = 6  // call target; add $imm8, %esp
	visMovI32R       = 7  // B8+r imm32/reloc
	visMovRR         = 8  // 89 /r
	visMovEbpR       = 9  // 8B 45+8*r disp8
	visMovREbp       = 10 // 89 45+8*r disp8
	visMovEspR       = 11 // 8B 04 24 / 8B 44 24 disp8
	visMovREsp       = 12 // 89 04 24 / 89 44 24 disp8
	visMovAbsR       = 13 // A1 / 8B 05+8*r disp32/reloc
	visPushR         = 14 // 50+r
	visPushI8        = 15 // 6A imm8
	visPushI32       = 16 // 68 imm32/reloc
	visPushEbp       = 17 // FF 75 disp8
	visPushAbs       = 18 // FF 35 disp32/reloc
	visPopR          = 19 // 58+r
	visMovRAbs       = 20 // A3 / 89 05+8*r disp32/reloc
	visCall          = 21 // E8 rel32 / reloc
	visJmp           = 22 // EB / E9
	visJcc           = 23 // 7x / 0F 8x
	visLoop          = 24 // E0..E3
	visRet           = 25 // C3
	visLeave         = 26 // C9
	visInt80         = 27 // CD 80
	visCltd          = 28 // 99
	visZeroReg       = 29 // 31 /r (same reg)
	visTestSelf      = 30 // 85 /r (same reg)
	visSubEspI8      = 31 // 83 EC imm8
	visAddEspI8      = 32 // 83 C4 imm8
	visAluI8R        = 33 // 83 /alu r imm8
	visAluI32R       = 34 // 05+8*alu / 81 /alu r imm32
	visAluRR         = 35 // (8*alu+1) /r
	visAluAbsR       = 36 // (8*alu+3) 05+8*r disp32/reloc
	visIncDecR       = 37 // 40+r / 48+r
	visUnaryShiftR   = 38 // F7 /ext r  or  D1/C1 /ext r imm8
	visMovMemR       = 39 // 8B /r mem
	visMovRMem       = 40 // 89 /r mem
	visMovI32Mem     = 41 // C7 /0 mem imm32/reloc
	visAluIMem       = 42 // 83/81 /alu mem imm8/imm32
	visAluMemR       = 43 // (8*alu+3) /r mem
	visLeaMemR       = 44 // 8D /r mem
	visX87Mem             = 45 // flds/fldl/fildl/fstps/fstpl mem
	visSSEOp              = 46 // SSE/SSE2 ops
	visRaw                = 47 // universal lossless escape
	visPrologSub          = 48 // push %ebp; mov %esp, %ebp; sub $imm8, %esp
	visPushI32CallCleanup = 49 // push $imm32/reloc; call target; add $imm8, %esp
	visPushI32Call        = 50 // push $imm32/reloc; call target
	visCmpI8RJcc          = 51 // cmpl $imm8, %r; jcc target
	visTestSelfJcc        = 52 // testl %r, %r; jcc target
	visIncDecJcc          = 53 // incl/decl %r; jcc target
	visMovzxSx            = 54 // movzbl/movzwl/movsbl/movswl reg/mem -> reg
	visImul               = 55 // imull 2-op/3-op (0F AF / 6B / 69)
	visByteOp                  = 56 // 8-bit movb / alub reg/imm/mem
	visMiscShort               = 57 // xchg eax,r / setcc / string+flag 1-byte & rep ops
	visPushRPushI32CallCleanup = 58 // push %r; push $imm32/reloc; call ext; add $imm8, %esp
	visPushRPushI32Call        = 59 // push %r; push $imm32/reloc; call ext
	visCopy                    = 60 // in-file instruction-stream LZ77 copy
)

var misc1ByteTbl = [17]byte{
	0xA4, 0xA5, 0xA6, 0xA7, // movsb, movsl, cmpsb, cmpsl
	0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, // stosb, stosl, lodsb, lodsl, scasb, scasl
	0xF8, 0xF9, 0xFC, 0xFD, // clc, stc, cld, std
	0x60, 0x61, 0x98, // pusha, popa, cwtl
}

var x87Tbl = [5][2]byte{
	{0xD9, 0}, // flds
	{0xDD, 0}, // fldl
	{0xDB, 0}, // fildl
	{0xD9, 3}, // fstps
	{0xDD, 3}, // fstpl
}

var sseTbl = [22][2]byte{
	{0xF3, 0x10}, {0xF3, 0x11}, // movss
	{0xF2, 0x10}, {0xF2, 0x11}, // movsd
	{0xF3, 0x58}, {0xF2, 0x58}, // addss / addsd
	{0xF3, 0x5C}, {0xF2, 0x5C}, // subss / subsd
	{0xF3, 0x59}, {0xF2, 0x59}, // mulss / mulsd
	{0xF3, 0x5E}, {0xF2, 0x5E}, // divss / divsd
	{0xF3, 0x51},               // sqrtss
	{0xF3, 0x5D}, {0xF3, 0x5F}, // minss / maxss
	{0xF3, 0x5A}, {0xF2, 0x5A}, // cvtss2sd / cvtsd2ss
	{0xF3, 0x2A}, {0xF2, 0x2A}, // cvtsi2ss / cvtsi2sd
	{0x00, 0x2E}, {0x66, 0x2E}, // ucomiss / ucomisd
	{0x00, 0x57},               // xorps
}

// ---------------- Integer & Symbol Helpers ----------------

func zigzagEnc(v int32) uint32 { return (uint32(v) << 1) ^ uint32(v>>31) }

func u32Class(v uint32) int {
	if v <= 3 {
		return int(v)
	}
	if v >= (1 << 16) {
		return 18
	}
	bits := 0
	for t := v; t > 1; t >>= 1 {
		bits++
	}
	return bits + 2
}

func putBits(e *ransEncoder, v uint32, nbits int) {
	for nbits > 0 {
		k := nbits
		if k > 8 {
			k = 8
		}
		e.putUniform(v&((1<<k)-1), 1<<k)
		v >>= k
		nbits -= k
	}
}

func putClassed(e *ransEncoder, v uint32, cdf []uint16, statsArr []float64) {
	nclasses := len(cdf) - 1
	c := u32Class(v)
	if c >= nclasses {
		c = nclasses - 1
	}
	if statsArr != nil {
		statsArr[c]++
	}
	e.putCDF(c, cdf)
	if c <= 3 {
		return
	}
	if c == nclasses-1 {
		putBits(e, v, 32)
	} else {
		bits := c - 2
		putBits(e, v-(1<<bits), bits)
	}
}

func putS32(e *ransEncoder, m *Model, st *Stats, v int32) {
	u := zigzagEnc(v)
	c := u32Class(u)
	if c >= 18 {
		c = 17
	}
	if st != nil {
		st.IntClass[0][c]++
		st.IntClassGlob[c]++
	}
	putClassed(e, u, m.IntClassCDF[0][:], nil)
}

func putU32Small(e *ransEncoder, m *Model, st *Stats, v uint32) {
	c := u32Class(v)
	if c >= 18 {
		c = 17
	}
	if st != nil {
		st.IntClass[1][c]++
		st.IntClassGlob[c]++
	}
	putClassed(e, v, m.IntClassCDF[1][:], nil)
}

func putDelta(e *ransEncoder, m *Model, st *Stats, delta int32) {
	var arr []float64
	if st != nil {
		arr = st.DeltaClass[:]
	}
	putClassed(e, zigzagEnc(delta), m.DeltaClassCDF[:], arr)
}

func putStackDisp8(e *ransEncoder, m *Model, st *Stats, disp int8) {
	if disp&3 == 0 {
		e.putBit(true, 3600)
		putS32(e, m, st, int32(disp/4))
	} else {
		e.putBit(false, 3600)
		putBits(e, uint32(uint8(disp)), 8)
	}
}

func putSymName(e *ransEncoder, m *Model, st *Stats, name string) {
	id := stdSymCount
	for i, s := range stdSyms {
		if s == name {
			id = i
			break
		}
	}
	if st != nil {
		st.StdSym[id]++
	}
	e.putCDF(id, m.StdSymCDF[:])
	if id == stdSymCount {
		putU32Small(e, m, st, uint32(len(name)))
		for i := 0; i < len(name); i++ {
			c := name[i]
			if c >= 'a' && c <= 'z' {
				e.putBit(true, 3200)
				e.putUniform(uint32(c-'a'), 26)
			} else {
				e.putBit(false, 3200)
				putBits(e, uint32(c), 8)
			}
		}
	}
}

// ---------------- Section Payload Coder (Context-rANS + In-File LZ77) ----------------

func putSectionBytes(e *ransEncoder, m *Model, st *Stats, buf []byte, isRodata bool) {
	putU32Small(e, m, st, uint32(len(buf)))
	useLZ := len(buf) >= 16
	var prev byte
	for i := 0; i < len(buf); {
		if useLZ && i >= 4 && i+4 <= len(buf) {
			bestLen, bestDist := 0, 0
			maxL := len(buf) - i
			if maxL > 64 {
				maxL = 64
			}
			for j := 0; j < i; j++ {
				if buf[j] != buf[i] {
					continue
				}
				l := 1
				for l < maxL && buf[j+l] == buf[i+l] {
					l++
				}
				if l > bestLen {
					bestLen = l
					bestDist = i - j
				}
			}
			if bestLen >= 4 {
				e.putBit(true, 256)
				e.putUniform(uint32(bestDist-1), uint32(i))
				putU32Small(e, m, st, uint32(bestLen-4))
				i += bestLen
				prev = buf[i-1]
				continue
			}
			e.putBit(false, 256)
		}
		b := buf[i]
		if isRodata {
			ctx := rodataCtxBucket(prev)
			if st != nil {
				st.RodataCtx[ctx][b]++
				st.RodataGlob[b]++
			}
			e.putCDF(int(b), m.RodataCDF[ctx][:])
		} else {
			ctx := dataCtxBucket(prev, i)
			if st != nil {
				st.DataCtx[ctx][b]++
				st.DataGlob[b]++
			}
			e.putCDF(int(b), m.DataCDF[ctx][:])
		}
		prev = b
		i++
	}
}

// ---------------- Relocation & Symbol Map Helpers ----------------

type immOrReloc struct {
	isReloc bool
	kind    uint8 // 0=rodata, 1=data, 2=bss, 3=text, 4=csym
	symIdx  uint32
	addend  int32
	lit     uint32
}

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

func availRelocKinds(numCSyms int, roLen, daLen, bssLen uint32) []uint8 {
	var avail []uint8
	if roLen > 0 {
		avail = append(avail, 0)
	}
	if daLen > 0 {
		avail = append(avail, 1)
	}
	if bssLen > 0 {
		avail = append(avail, 2)
	}
	if numCSyms > 0 {
		avail = append(avail, 4)
	}
	return avail
}

func putRelocOnly(e *ransEncoder, m *Model, st *Stats, irv immOrReloc, numCSyms int, roLen, daLen, bssLen uint32, roStarts []uint32) {
	avail := availRelocKinds(numCSyms, roLen, daLen, bssLen)
	isText := irv.kind == 3
	if len(avail) > 0 {
		e.putBit(isText, 32)
	}
	if !isText {
		if len(avail) > 1 {
			pos := uint32(0)
			for idx, k := range avail {
				if k == irv.kind {
					pos = uint32(idx)
					break
				}
			}
			e.putUniform(pos, uint32(len(avail)))
		}
	}
	if irv.kind == 4 {
		if numCSyms > 1 {
			e.putUniform(irv.symIdx, uint32(numCSyms))
		}
		putS32(e, m, st, irv.addend)
		return
	}
	if irv.kind == 0 && len(roStarts) > 0 {
		sidx := -1
		if irv.addend >= 0 {
			for idx, off := range roStarts {
				if off == uint32(irv.addend) {
					sidx = idx
					break
				}
			}
		}
		if sidx >= 0 {
			e.putBit(true, 3900)
			if len(roStarts) > 1 {
				e.putUniform(uint32(sidx), uint32(len(roStarts)))
			}
			return
		}
		e.putBit(false, 3900)
	}
	bound := sectionBound(irv.kind, roLen, daLen, bssLen)
	if bound > 0 && bound <= 2048 {
		inB := irv.addend >= 0 && uint32(irv.addend) <= bound
		e.putBit(inB, 4000)
		if inB {
			if irv.kind == 1 || irv.kind == 2 {
				isZero := irv.addend == 0
				e.putBit(isZero, 2400)
				if isZero {
					return
				}
				if bound >= 4 {
					aligned := irv.addend&3 == 0
					e.putBit(aligned, 3600)
					if aligned {
						e.putUniform(uint32(irv.addend)/4, bound/4+1)
						return
					}
				}
			}
			e.putUniform(uint32(irv.addend), bound+1)
		} else {
			putS32(e, m, st, irv.addend)
		}
	} else {
		putS32(e, m, st, irv.addend)
	}
}

func putImmOrReloc(e *ransEncoder, m *Model, st *Stats, irv immOrReloc, relocProb uint16, numCSyms int, roLen, daLen, bssLen uint32, roStarts []uint32) {
	e.putBit(irv.isReloc, relocProb)
	if !irv.isReloc {
		putS32(e, m, st, int32(irv.lit))
		return
	}
	putRelocOnly(e, m, st, irv, numCSyms, roLen, daLen, bssLen, roStarts)
}

// ---------------- General Memory Operand (ModR/M + SIB + disp) ----------------

type memOp struct {
	mode    uint8 // 0..5
	reg     uint8
	ss      uint8
	disp8   int8
	disp32  immOrReloc
	byteLen int
}

func parseMemOp(p []byte, insnOff uint32, modrmPos int, rel *ir.Reloc, prog *ir.Program, sm *symMap) (memOp, bool) {
	if len(p) < 1 {
		return memOp{}, false
	}
	mod := (p[0] >> 6) & 3
	rm := p[0] & 7
	if mod == 3 {
		return memOp{}, false
	}
	relHere := false
	var relOff uint32
	if rel != nil && rel.Type == ir.Reloc32 && rel.Offset >= insnOff+uint32(modrmPos) {
		relOff = rel.Offset - (insnOff + uint32(modrmPos))
		relHere = true
	}
	if mod == 1 && rm == 5 && len(p) >= 2 && (!relHere || relOff >= 2) {
		return memOp{mode: 0, disp8: int8(p[1]), byteLen: 2}, true
	}
	if rm == 4 && len(p) >= 2 && p[1] == 0x24 {
		if mod == 0 && (!relHere || relOff >= 2) {
			return memOp{mode: 1, disp8: 0, byteLen: 2}, true
		}
		if mod == 1 && len(p) >= 3 && (!relHere || relOff >= 3) {
			return memOp{mode: 1, disp8: int8(p[2]), byteLen: 3}, true
		}
	}
	if mod == 0 && rm == 5 && len(p) >= 5 && (!relHere || relOff == 1 || relOff >= 5) {
		var d32 immOrReloc
		if relHere && relOff == 1 {
			d32 = fillRelocTarget(prog, sm, rel)
		} else {
			d32.lit = binary.LittleEndian.Uint32(p[1:5])
		}
		return memOp{mode: 2, disp32: d32, byteLen: 5}, true
	}
	if mod == 0 && rm != 4 && rm != 5 && (!relHere || relOff >= 1) {
		return memOp{mode: 3, reg: rm, byteLen: 1}, true
	}
	if mod == 1 && rm != 4 && rm != 5 && len(p) >= 2 && (!relHere || relOff >= 2) {
		return memOp{mode: 4, reg: rm, disp8: int8(p[1]), byteLen: 2}, true
	}
	if mod == 0 && rm == 4 && len(p) >= 6 && (p[1]&7) == 5 && ((p[1]>>3)&7) != 4 && (!relHere || relOff == 2 || relOff >= 6) {
		var d32 immOrReloc
		if relHere && relOff == 2 {
			d32 = fillRelocTarget(prog, sm, rel)
		} else {
			d32.lit = binary.LittleEndian.Uint32(p[2:6])
		}
		return memOp{mode: 5, ss: (p[1] >> 6) & 3, reg: (p[1] >> 3) & 7, disp32: d32, byteLen: 6}, true
	}
	return memOp{}, false
}

func putMemOp(e *ransEncoder, m *Model, st *Stats, mo memOp, numCSyms int, roLen, daLen, bssLen uint32, roStarts []uint32) {
	if st != nil {
		st.MemMode[mo.mode]++
	}
	e.putCDF(int(mo.mode), m.MemModeCDF[:])
	switch mo.mode {
	case 0, 1:
		putStackDisp8(e, m, st, mo.disp8)
	case 2:
		putImmOrReloc(e, m, st, mo.disp32, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
	case 3:
		if st != nil {
			st.RegCtx[3][mo.reg]++
			st.RegGlobal[mo.reg]++
		}
		e.putCDF(int(mo.reg), m.RegCDF[3][:])
	case 4:
		if st != nil {
			st.RegCtx[3][mo.reg]++
			st.RegGlobal[mo.reg]++
		}
		e.putCDF(int(mo.reg), m.RegCDF[3][:])
		putS32(e, m, st, int32(mo.disp8))
	case 5:
		e.putUniform(uint32(mo.ss), 4)
		if st != nil {
			st.RegCtx[3][mo.reg]++
			st.RegGlobal[mo.reg]++
		}
		e.putCDF(int(mo.reg), m.RegCDF[3][:])
		putImmOrReloc(e, m, st, mo.disp32, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
	}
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

// ---------------- Public Encode & Stats API ----------------

// Encode compresses an encoded ir.Program using the built-in trained Model.
func Encode(prog *ir.Program) []byte {
	return EncodeWithModel(prog, &DefaultModel)
}

// EncodeWithModel compresses prog using a caller-supplied Model (used for CV).
func EncodeWithModel(prog *ir.Program, m *Model) []byte {
	return encodeImpl(prog, m, nil)
}

// CollectStats walks prog and accumulates token frequencies into st.
func CollectStats(prog *ir.Program, st *Stats) {
	encodeImpl(prog, &DefaultModel, st)
}

func encodeImpl(prog *ir.Program, m *Model, st *Stats) []byte {
	var enc ransEncoder
	sm := buildSymMap(prog)
	numCSyms := len(sm.extProgIdx) + len(sm.globProgIdx)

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

	// 1. Header flags
	enc.putBit(len(prog.Data) > 0, 2048)
	enc.putBit(len(prog.Rodata) > 0, 2400)
	enc.putBit(prog.BssSize > 0, 1200)
	enc.putBit(extraGlobs > 0, 1000)
	enc.putBit(len(sm.extProgIdx) > 0, 3200)
	enc.putBit(numDataRelocs > 0, 200)
	enc.putBit(sm.mainAt0, 3600)

	// 2. Non-text sections
	if prog.BssSize > 0 {
		putU32Small(&enc, m, st, prog.BssSize)
	}
	if len(prog.Rodata) > 0 {
		putSectionBytes(&enc, m, st, prog.Rodata, true)
	}
	if len(prog.Data) > 0 {
		putSectionBytes(&enc, m, st, prog.Data, false)
	}

	// 3. External symbols
	if len(sm.extProgIdx) > 0 {
		putU32Small(&enc, m, st, uint32(len(sm.extProgIdx)))
		for _, pidx := range sm.extProgIdx {
			putSymName(&enc, m, st, prog.Syms[pidx].Name)
		}
	}

	// 4. Instruction count
	nins := len(prog.Insns)
	putU32Small(&enc, m, st, uint32(nins))

	// 5. Extra global symbols
	if extraGlobs > 0 {
		putU32Small(&enc, m, st, uint32(extraGlobs))
		startG := 0
		if sm.mainAt0 {
			startG = 1
		}
		for _, pidx := range sm.globProgIdx[startG:] {
			s := &prog.Syms[pidx]
			putSymName(&enc, m, st, s.Name)
			enc.putUniform(uint32(s.Section-1), 4)
			enc.putBit(s.IsHidden, 200)
			if s.Section == ir.SecText {
				idx := findInsnByOff(prog, s.Value)
				if idx < 0 {
					idx = 0
				}
				enc.putUniform(uint32(idx), uint32(nins+1))
			} else {
				putU32Small(&enc, m, st, s.Value)
			}
		}
	}

	// Mark branch targets and global labels so macros never split a target
	isTarget := make([]bool, nins+2)
	for _, pidx := range sm.globProgIdx {
		s := &prog.Syms[pidx]
		if s.Section == ir.SecText {
			if idx := findInsnByOff(prog, s.Value); idx >= 0 && idx <= nins {
				isTarget[idx] = true
			}
		}
	}
	for i := 0; i < nins; i++ {
		if findInsnReloc(prog, i) != nil {
			continue
		}
		ins := &prog.Insns[i]
		b := ins.Bytes
		var toff uint32
		hasTgt := false
		if len(b) == 2 && (b[0] == 0xEB || (b[0] >= 0x70 && b[0] <= 0x7F) || (b[0] >= 0xE0 && b[0] <= 0xE3)) {
			toff = uint32(int32(ins.Offset+2) + int32(int8(b[1])))
			hasTgt = true
		} else if len(b) == 5 && (b[0] == 0xE8 || b[0] == 0xE9) {
			toff = uint32(int32(ins.Offset+5) + int32(binary.LittleEndian.Uint32(b[1:5])))
			hasTgt = true
		} else if len(b) == 6 && b[0] == 0x0F && b[1] >= 0x80 && b[1] <= 0x8F {
			toff = uint32(int32(ins.Offset+6) + int32(binary.LittleEndian.Uint32(b[2:6])))
			hasTgt = true
		}
		if hasTgt {
			if tidx := findInsnByOff(prog, toff); tidx >= 0 && tidx <= nins {
				isTarget[tidx] = true
			}
		}
	}

	// 6. Instruction stream
	prevCtx := 0
	roLen, daLen, bssLen := uint32(len(prog.Rodata)), uint32(len(prog.Data)), prog.BssSize
	roStarts := buildRodataStarts(prog.Rodata)

	emitOp := func(op int) {
		if st != nil {
			st.OpCtx[prevCtx][op]++
			st.OpGlobal[op]++
		}
		enc.putCDF(op, m.OpCDF[prevCtx][:])
		prevCtx = visCtxBucket(op)
	}
	emitReg := func(ctx, r int) {
		if st != nil {
			st.RegCtx[ctx][r]++
			st.RegGlobal[r]++
		}
		enc.putCDF(r, m.RegCDF[ctx][:])
	}
	emitAlu := func(a int) {
		if st != nil {
			st.Alu[a]++
		}
		enc.putCDF(a, m.AluCDF[:])
	}
	emitCC := func(c int) {
		if st != nil {
			st.CC[c]++
		}
		enc.putCDF(c, m.CCCDF[:])
	}

	// Helper to check if instruction j is a local Jcc and return (cc, targetIdx, ok).
	matchJcc := func(j int) (int, int, bool) {
		if findInsnReloc(prog, j) != nil {
			return 0, 0, false
		}
		ins := &prog.Insns[j]
		b := ins.Bytes
		if len(b) == 2 && b[0] >= 0x70 && b[0] <= 0x7F {
			toff := uint32(int32(ins.Offset+2) + int32(int8(b[1])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				return int(b[0] - 0x70), tidx, true
			}
		} else if len(b) == 6 && b[0] == 0x0F && b[1] >= 0x80 && b[1] <= 0x8F {
			toff := uint32(int32(ins.Offset+6) + int32(binary.LittleEndian.Uint32(b[2:6])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				return int(b[1] - 0x80), tidx, true
			}
		}
		return 0, 0, false
	}

	// Helpers for in-file instruction-stream LZ77 (visCopy)
	isLocalBranch := func(idx int) bool {
		if findInsnReloc(prog, idx) != nil {
			return false
		}
		b := prog.Insns[idx].Bytes
		if len(b) == 2 && (b[0] == 0xEB || (b[0] >= 0x70 && b[0] <= 0x7F) || (b[0] >= 0xE0 && b[0] <= 0xE3)) {
			return true
		}
		if len(b) == 5 && (b[0] == 0xE8 || b[0] == 0xE9) {
			return true
		}
		if len(b) == 6 && b[0] == 0x0F && b[1] >= 0x80 && b[1] <= 0x8F {
			return true
		}
		return false
	}
	sameEncodedInsn := func(a, b int) bool {
		if isLocalBranch(a) || isLocalBranch(b) {
			return false
		}
		ba, bb := prog.Insns[a].Bytes, prog.Insns[b].Bytes
		if len(ba) != len(bb) {
			return false
		}
		for k := range ba {
			if ba[k] != bb[k] {
				return false
			}
		}
		ra, rb := findInsnReloc(prog, a), findInsnReloc(prog, b)
		if (ra == nil) != (rb == nil) {
			return false
		}
		if ra != nil {
			if ra.Type != rb.Type || (ra.Offset-prog.Insns[a].Offset) != (rb.Offset-prog.Insns[b].Offset) {
				return false
			}
			ta := fillRelocTarget(prog, &sm, ra)
			tb := fillRelocTarget(prog, &sm, rb)
			if ta != tb {
				return false
			}
		}
		return true
	}

	for i := 0; i < nins; {
		in0 := &prog.Insns[i]
		r0 := findInsnReloc(prog, i)
		b0 := in0.Bytes

		// In-file instruction-stream LZ77 (visCopy) for repeated sequences >= 3 insns
		// (or 2 insns totaling >= 9 raw bytes)
		if i >= 2 && i+2 <= nins {
			bestLen, bestDist, bestRaw := 0, 0, 0
			maxL := nins - i
			if maxL > 16 {
				maxL = 16
			}
			for j := 0; j < i; j++ {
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
			if bestLen >= 3 || (bestLen == 2 && bestRaw >= 9) {
				emitOp(visCopy)
				enc.putUniform(uint32(bestDist-1), uint32(i))
				putU32Small(&enc, m, st, uint32(bestLen-2))
				i += bestLen
				continue
			}
		}

		// 4-instruction macro: push %r; push $imm32/reloc; call ext; add $imm8, %esp
		if i+3 < nins && !isTarget[i+1] && !isTarget[i+2] && !isTarget[i+3] {
			r1 := findInsnReloc(prog, i+1)
			r2 := findInsnReloc(prog, i+2)
			r3 := findInsnReloc(prog, i+3)
			b1, b2, b3 := prog.Insns[i+1].Bytes, prog.Insns[i+2].Bytes, prog.Insns[i+3].Bytes
			if r0 == nil && len(b0) == 1 && b0[0] >= 0x50 && b0[0] <= 0x57 &&
				len(b1) == 5 && b1[0] == 0x68 && (r1 == nil || (r1.Type == ir.Reloc32 && r1.Offset == prog.Insns[i+1].Offset+1)) &&
				len(b2) == 5 && b2[0] == 0xE8 && r2 != nil && r2.Type == ir.RelocPC32 &&
				r2.Offset == prog.Insns[i+2].Offset+1 && r2.Addend == -4 && sm.progToCompact[r2.SymIdx] >= 0 &&
				r3 == nil && len(b3) == 3 && b3[0] == 0x83 && b3[1] == 0xC4 {
				emitOp(visPushRPushI32CallCleanup)
				emitReg(0, int(b0[0]-0x50))
				var irv immOrReloc
				if r1 != nil {
					irv = fillRelocTarget(prog, &sm, r1)
				} else {
					irv.lit = binary.LittleEndian.Uint32(b1[1:5])
				}
				putImmOrReloc(&enc, m, st, irv, 3900, numCSyms, roLen, daLen, bssLen, roStarts)
				if numCSyms > 1 {
					enc.putUniform(uint32(sm.progToCompact[r2.SymIdx]), uint32(numCSyms))
				}
				putStackDisp8(&enc, m, st, int8(b3[2]))
				i += 4
				continue
			}
		}

		// 3-instruction macros
		if i+2 < nins && !isTarget[i+1] && !isTarget[i+2] {
			r1 := findInsnReloc(prog, i+1)
			r2 := findInsnReloc(prog, i+2)
			b1, b2 := prog.Insns[i+1].Bytes, prog.Insns[i+2].Bytes
			// push %r; push $imm32/reloc; call ext
			if r0 == nil && len(b0) == 1 && b0[0] >= 0x50 && b0[0] <= 0x57 &&
				len(b1) == 5 && b1[0] == 0x68 && (r1 == nil || (r1.Type == ir.Reloc32 && r1.Offset == prog.Insns[i+1].Offset+1)) &&
				len(b2) == 5 && b2[0] == 0xE8 && r2 != nil && r2.Type == ir.RelocPC32 &&
				r2.Offset == prog.Insns[i+2].Offset+1 && r2.Addend == -4 && sm.progToCompact[r2.SymIdx] >= 0 {
				emitOp(visPushRPushI32Call)
				emitReg(0, int(b0[0]-0x50))
				var irv immOrReloc
				if r1 != nil {
					irv = fillRelocTarget(prog, &sm, r1)
				} else {
					irv.lit = binary.LittleEndian.Uint32(b1[1:5])
				}
				putImmOrReloc(&enc, m, st, irv, 3900, numCSyms, roLen, daLen, bssLen, roStarts)
				if numCSyms > 1 {
					enc.putUniform(uint32(sm.progToCompact[r2.SymIdx]), uint32(numCSyms))
				}
				i += 3
				continue
			}
			if r0 == nil && r1 == nil && r2 == nil {
				if len(b0) == 2 && b0[0] == 0x31 && b0[1] == 0xC0 &&
					len(b1) == 1 && b1[0] == 0xC9 && len(b2) == 1 && b2[0] == 0xC3 {
					emitOp(visLeaveRetZero)
					i += 3
					continue
				}
				if len(b0) == 5 && b0[0] == 0xB8 && binary.LittleEndian.Uint32(b0[1:5]) == 1 &&
					len(b1) == 2 && b1[0] == 0x31 && b1[1] == 0xDB &&
					len(b2) == 2 && b2[0] == 0xCD && b2[1] == 0x80 {
					emitOp(visExitSysXor)
					i += 3
					continue
				}
				if len(b0) == 5 && b0[0] == 0xB8 && binary.LittleEndian.Uint32(b0[1:5]) == 1 &&
					len(b1) == 5 && b1[0] == 0xBB && binary.LittleEndian.Uint32(b1[1:5]) == 0 &&
					len(b2) == 2 && b2[0] == 0xCD && b2[1] == 0x80 {
					emitOp(visExitSysMov)
					i += 3
					continue
				}
				// push %ebp; mov %esp, %ebp; sub $imm8, %esp
				if len(b0) == 1 && b0[0] == 0x55 &&
					len(b1) == 2 && b1[0] == 0x89 && b1[1] == 0xE5 &&
					len(b2) == 3 && b2[0] == 0x83 && b2[1] == 0xEC {
					emitOp(visPrologSub)
					putStackDisp8(&enc, m, st, int8(b2[2]))
					i += 3
					continue
				}
			}
			// push $imm32/reloc; call ext; add $imm8, %esp
			if len(b0) == 5 && b0[0] == 0x68 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1)) &&
				len(b1) == 5 && b1[0] == 0xE8 && r1 != nil && r1.Type == ir.RelocPC32 &&
				r1.Offset == prog.Insns[i+1].Offset+1 && r1.Addend == -4 && sm.progToCompact[r1.SymIdx] >= 0 &&
				r2 == nil && len(b2) == 3 && b2[0] == 0x83 && b2[1] == 0xC4 {
				emitOp(visPushI32CallCleanup)
				var irv immOrReloc
				if r0 != nil {
					irv = fillRelocTarget(prog, &sm, r0)
				} else {
					irv.lit = binary.LittleEndian.Uint32(b0[1:5])
				}
				putImmOrReloc(&enc, m, st, irv, 3900, numCSyms, roLen, daLen, bssLen, roStarts)
				if numCSyms > 1 {
					enc.putUniform(uint32(sm.progToCompact[r1.SymIdx]), uint32(numCSyms))
				}
				putStackDisp8(&enc, m, st, int8(b2[2]))
				i += 3
				continue
			}
		}

		// 2-instruction macros
		if i+1 < nins && !isTarget[i+1] {
			r1 := findInsnReloc(prog, i+1)
			b1 := prog.Insns[i+1].Bytes
			if r0 == nil && r1 == nil && len(b0) == 1 && b0[0] == 0x55 && len(b1) == 2 && b1[0] == 0x89 && b1[1] == 0xE5 {
				emitOp(visPrologue)
				i += 2
				continue
			}
			if r0 == nil && r1 == nil && len(b0) == 1 && b0[0] == 0xC9 && len(b1) == 1 && b1[0] == 0xC3 {
				emitOp(visEpilogue)
				i += 2
				continue
			}
			if r0 == nil && r1 == nil && len(b0) == 2 && b0[0] == 0x31 && b0[1] == 0xC0 && len(b1) == 1 && b1[0] == 0xC3 {
				emitOp(visRetZero)
				i += 2
				continue
			}
			// push $imm32/reloc; call ext
			if len(b0) == 5 && b0[0] == 0x68 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1)) &&
				len(b1) == 5 && b1[0] == 0xE8 && r1 != nil && r1.Type == ir.RelocPC32 &&
				r1.Offset == prog.Insns[i+1].Offset+1 && r1.Addend == -4 && sm.progToCompact[r1.SymIdx] >= 0 {
				emitOp(visPushI32Call)
				var irv immOrReloc
				if r0 != nil {
					irv = fillRelocTarget(prog, &sm, r0)
				} else {
					irv.lit = binary.LittleEndian.Uint32(b0[1:5])
				}
				putImmOrReloc(&enc, m, st, irv, 3900, numCSyms, roLen, daLen, bssLen, roStarts)
				if numCSyms > 1 {
					enc.putUniform(uint32(sm.progToCompact[r1.SymIdx]), uint32(numCSyms))
				}
				i += 2
				continue
			}
			if r1 == nil && len(b0) == 5 && b0[0] == 0xE8 && len(b1) == 3 && b1[0] == 0x83 && b1[1] == 0xC4 {
				if r0 != nil && r0.Type == ir.RelocPC32 && r0.Offset == in0.Offset+1 && r0.Addend == -4 && sm.progToCompact[r0.SymIdx] >= 0 {
					emitOp(visCallCleanup)
					enc.putBit(true, 3600)
					if numCSyms > 1 {
						enc.putUniform(uint32(sm.progToCompact[r0.SymIdx]), uint32(numCSyms))
					}
					putStackDisp8(&enc, m, st, int8(b1[2]))
					i += 2
					continue
				} else if r0 == nil {
					toff := uint32(int32(in0.Offset+5) + int32(binary.LittleEndian.Uint32(b0[1:5])))
					if tidx := findInsnByOff(prog, toff); tidx >= 0 {
						emitOp(visCallCleanup)
						enc.putBit(false, 3600)
						putDelta(&enc, m, st, int32(tidx-i))
						putStackDisp8(&enc, m, st, int8(b1[2]))
						i += 2
						continue
					}
				}
			}
			// cmpl $imm8, %r; jcc target
			if r0 == nil && len(b0) == 3 && b0[0] == 0x83 && (b0[1]&0xF8) == 0xF8 {
				if cc, tidx, ok := matchJcc(i + 1); ok {
					emitOp(visCmpI8RJcc)
					emitReg(2, int(b0[1]&7))
					putS32(&enc, m, st, int32(int8(b0[2])))
					emitCC(cc)
					putDelta(&enc, m, st, int32(tidx-(i+1)))
					i += 2
					continue
				}
			}
			// testl %r, %r; jcc target
			if r0 == nil && len(b0) == 2 && b0[0] == 0x85 && (b0[1]&0xC0) == 0xC0 && ((b0[1]>>3)&7) == (b0[1]&7) {
				if cc, tidx, ok := matchJcc(i + 1); ok {
					emitOp(visTestSelfJcc)
					emitReg(2, int(b0[1]&7))
					emitCC(cc)
					putDelta(&enc, m, st, int32(tidx-(i+1)))
					i += 2
					continue
				}
			}
			// incl/decl %r; jcc target
			if r0 == nil && len(b0) == 1 && b0[0] >= 0x40 && b0[0] <= 0x4F {
				if cc, tidx, ok := matchJcc(i + 1); ok {
					emitOp(visIncDecJcc)
					enc.putBit(b0[0] >= 0x48, 2800)
					emitReg(0, int(b0[0]&7))
					emitCC(cc)
					putDelta(&enc, m, st, int32(tidx-(i+1)))
					i += 2
					continue
				}
			}
		}

		// Single-instruction VIS opcodes
		if r0 == nil && len(b0) == 1 && b0[0] == 0xC3 {
			emitOp(visRet)
			i++
			continue
		}
		if r0 == nil && len(b0) == 1 && b0[0] == 0xC9 {
			emitOp(visLeave)
			i++
			continue
		}
		if r0 == nil && len(b0) == 1 && b0[0] == 0x99 {
			emitOp(visCltd)
			i++
			continue
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0xCD && b0[1] == 0x80 {
			emitOp(visInt80)
			i++
			continue
		}
		if r0 == nil && len(b0) == 1 && b0[0] >= 0x50 && b0[0] <= 0x57 {
			emitOp(visPushR)
			emitReg(0, int(b0[0]-0x50))
			i++
			continue
		}
		if r0 == nil && len(b0) == 1 && b0[0] >= 0x58 && b0[0] <= 0x5F {
			emitOp(visPopR)
			emitReg(0, int(b0[0]-0x58))
			i++
			continue
		}
		if r0 == nil && len(b0) == 1 && b0[0] >= 0x40 && b0[0] <= 0x4F {
			emitOp(visIncDecR)
			enc.putBit(b0[0] >= 0x48, 1400)
			emitReg(0, int(b0[0]&7))
			i++
			continue
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0x6A {
			emitOp(visPushI8)
			putS32(&enc, m, st, int32(int8(b0[1])))
			i++
			continue
		}
		if len(b0) == 5 && b0[0] == 0x68 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1)) {
			emitOp(visPushI32)
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[1:5])
			}
			putImmOrReloc(&enc, m, st, irv, 3800, numCSyms, roLen, daLen, bssLen, roStarts)
			i++
			continue
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0xFF && b0[1] == 0x75 {
			emitOp(visPushEbp)
			putStackDisp8(&enc, m, st, int8(b0[2]))
			i++
			continue
		}
		if len(b0) == 6 && b0[0] == 0xFF && b0[1] == 0x35 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2)) {
			emitOp(visPushAbs)
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[2:6])
			}
			putImmOrReloc(&enc, m, st, irv, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
			i++
			continue
		}
		if len(b0) == 5 && b0[0] >= 0xB8 && b0[0] <= 0xBF && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1)) {
			emitOp(visMovI32R)
			emitReg(1, int(b0[0]-0xB8))
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[1:5])
			}
			putImmOrReloc(&enc, m, st, irv, 1600, numCSyms, roLen, daLen, bssLen, roStarts)
			i++
			continue
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0x89 && (b0[1]&0xC0) == 0xC0 {
			emitOp(visMovRR)
			emitReg(1, int((b0[1]>>3)&7))
			emitReg(3, int(b0[1]&7))
			i++
			continue
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x8B && (b0[1]&0xC7) == 0x45 {
			emitOp(visMovEbpR)
			emitReg(1, int((b0[1]>>3)&7))
			putStackDisp8(&enc, m, st, int8(b0[2]))
			i++
			continue
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x89 && (b0[1]&0xC7) == 0x45 {
			emitOp(visMovREbp)
			emitReg(1, int((b0[1]>>3)&7))
			putStackDisp8(&enc, m, st, int8(b0[2]))
			i++
			continue
		}
		if r0 == nil && ((len(b0) == 3 && b0[0] == 0x8B && (b0[1]&0xC7) == 0x04 && b0[2] == 0x24) ||
			(len(b0) == 4 && b0[0] == 0x8B && (b0[1]&0xC7) == 0x44 && b0[2] == 0x24)) {
			emitOp(visMovEspR)
			emitReg(1, int((b0[1]>>3)&7))
			var d8 int8
			if len(b0) == 4 {
				d8 = int8(b0[3])
			}
			putStackDisp8(&enc, m, st, d8)
			i++
			continue
		}
		if r0 == nil && ((len(b0) == 3 && b0[0] == 0x89 && (b0[1]&0xC7) == 0x04 && b0[2] == 0x24) ||
			(len(b0) == 4 && b0[0] == 0x89 && (b0[1]&0xC7) == 0x44 && b0[2] == 0x24)) {
			emitOp(visMovREsp)
			emitReg(1, int((b0[1]>>3)&7))
			var d8 int8
			if len(b0) == 4 {
				d8 = int8(b0[3])
			}
			putStackDisp8(&enc, m, st, d8)
			i++
			continue
		}
		if (len(b0) == 5 && b0[0] == 0xA1 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1))) ||
			(len(b0) == 6 && b0[0] == 0x8B && (b0[1]&0xC7) == 0x05 && ((b0[1]>>3)&7) != 0 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2))) {
			emitOp(visMovAbsR)
			r := 0
			off := 1
			if b0[0] != 0xA1 {
				r = int((b0[1] >> 3) & 7)
				off = 2
			}
			emitReg(1, r)
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[off : off+4])
			}
			putImmOrReloc(&enc, m, st, irv, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
			i++
			continue
		}
		if (len(b0) == 5 && b0[0] == 0xA3 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1))) ||
			(len(b0) == 6 && b0[0] == 0x89 && (b0[1]&0xC7) == 0x05 && ((b0[1]>>3)&7) != 0 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2))) {
			emitOp(visMovRAbs)
			r := 0
			off := 1
			if b0[0] != 0xA3 {
				r = int((b0[1] >> 3) & 7)
				off = 2
			}
			emitReg(1, r)
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[off : off+4])
			}
			putImmOrReloc(&enc, m, st, irv, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
			i++
			continue
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0x31 && (b0[1]&0xC0) == 0xC0 && ((b0[1]>>3)&7) == (b0[1]&7) {
			emitOp(visZeroReg)
			emitReg(2, int(b0[1]&7))
			i++
			continue
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0x85 && (b0[1]&0xC0) == 0xC0 && ((b0[1]>>3)&7) == (b0[1]&7) {
			emitOp(visTestSelf)
			emitReg(2, int(b0[1]&7))
			i++
			continue
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x83 && b0[1] == 0xEC {
			emitOp(visSubEspI8)
			putStackDisp8(&enc, m, st, int8(b0[2]))
			i++
			continue
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x83 && b0[1] == 0xC4 {
			emitOp(visAddEspI8)
			putStackDisp8(&enc, m, st, int8(b0[2]))
			i++
			continue
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x83 && (b0[1]&0xC0) == 0xC0 {
			emitOp(visAluI8R)
			emitAlu(int((b0[1] >> 3) & 7))
			emitReg(2, int(b0[1]&7))
			putS32(&enc, m, st, int32(int8(b0[2])))
			i++
			continue
		}
		if (len(b0) == 5 && (b0[0]&0xC7) == 0x05 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+1))) ||
			(len(b0) == 6 && b0[0] == 0x81 && (b0[1]&0xC0) == 0xC0 && (b0[1]&7) != 0 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2))) {
			emitOp(visAluI32R)
			alu := int((b0[0] >> 3) & 7)
			reg := 0
			off := 1
			if b0[0] == 0x81 {
				alu = int((b0[1] >> 3) & 7)
				reg = int(b0[1] & 7)
				off = 2
			}
			emitAlu(alu)
			emitReg(2, reg)
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[off : off+4])
			}
			putImmOrReloc(&enc, m, st, irv, 600, numCSyms, roLen, daLen, bssLen, roStarts)
			i++
			continue
		}
		if r0 == nil && len(b0) == 2 && (b0[0]&0xC7) == 0x01 && (b0[1]&0xC0) == 0xC0 {
			emitOp(visAluRR)
			emitAlu(int((b0[0] >> 3) & 7))
			emitReg(2, int((b0[1]>>3)&7))
			emitReg(3, int(b0[1]&7))
			i++
			continue
		}
		if len(b0) == 6 && (b0[0]&0xC7) == 0x03 && (b0[1]&0xC7) == 0x05 && (r0 == nil || (r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+2)) {
			emitOp(visAluAbsR)
			emitAlu(int((b0[0] >> 3) & 7))
			emitReg(2, int((b0[1]>>3)&7))
			var irv immOrReloc
			if r0 != nil {
				irv = fillRelocTarget(prog, &sm, r0)
			} else {
				irv.lit = binary.LittleEndian.Uint32(b0[2:6])
			}
			putImmOrReloc(&enc, m, st, irv, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
			i++
			continue
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0xF7 && (b0[1]&0xC0) == 0xC0 && ((b0[1]>>3)&7) >= 2 {
			emitOp(visUnaryShiftR)
			enc.putBit(false, 2048)
			enc.putUniform(uint32(((b0[1]>>3)&7)-2), 6)
			emitReg(2, int(b0[1]&7))
			i++
			continue
		}
		if r0 == nil && ((len(b0) == 2 && b0[0] == 0xD1 && (b0[1]&0xC0) == 0xC0) ||
			(len(b0) == 3 && b0[0] == 0xC1 && (b0[1]&0xC0) == 0xC0)) {
			emitOp(visUnaryShiftR)
			enc.putBit(true, 2048)
			enc.putUniform(uint32((b0[1]>>3)&7), 8)
			emitReg(2, int(b0[1]&7))
			cnt := uint32(1)
			if b0[0] == 0xC1 {
				cnt = uint32(b0[2])
			}
			putU32Small(&enc, m, st, cnt)
			i++
			continue
		}
		if len(b0) == 5 && b0[0] == 0xE8 {
			if r0 != nil && r0.Type == ir.RelocPC32 && r0.Offset == in0.Offset+1 && r0.Addend == -4 && sm.progToCompact[r0.SymIdx] >= 0 {
				emitOp(visCall)
				enc.putBit(true, 3600)
				if numCSyms > 1 {
					enc.putUniform(uint32(sm.progToCompact[r0.SymIdx]), uint32(numCSyms))
				}
				i++
				continue
			} else if r0 == nil {
				toff := uint32(int32(in0.Offset+5) + int32(binary.LittleEndian.Uint32(b0[1:5])))
				if tidx := findInsnByOff(prog, toff); tidx >= 0 {
					emitOp(visCall)
					enc.putBit(false, 3600)
					putDelta(&enc, m, st, int32(tidx-i))
					i++
					continue
				}
			}
		}
		if r0 == nil && ((len(b0) == 2 && b0[0] == 0xEB) || (len(b0) == 5 && b0[0] == 0xE9)) {
			var toff uint32
			if len(b0) == 2 {
				toff = uint32(int32(in0.Offset+2) + int32(int8(b0[1])))
			} else {
				toff = uint32(int32(in0.Offset+5) + int32(binary.LittleEndian.Uint32(b0[1:5])))
			}
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				emitOp(visJmp)
				putDelta(&enc, m, st, int32(tidx-i))
				i++
				continue
			}
		}
		if r0 == nil && ((len(b0) == 2 && b0[0] >= 0x70 && b0[0] <= 0x7F) ||
			(len(b0) == 6 && b0[0] == 0x0F && b0[1] >= 0x80 && b0[1] <= 0x8F)) {
			cc := int(b0[0] - 0x70)
			var toff uint32
			if len(b0) == 2 {
				toff = uint32(int32(in0.Offset+2) + int32(int8(b0[1])))
			} else {
				cc = int(b0[1] - 0x80)
				toff = uint32(int32(in0.Offset+6) + int32(binary.LittleEndian.Uint32(b0[2:6])))
			}
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				emitOp(visJcc)
				emitCC(cc)
				putDelta(&enc, m, st, int32(tidx-i))
				i++
				continue
			}
		}
		if r0 == nil && len(b0) == 2 && b0[0] >= 0xE0 && b0[0] <= 0xE3 {
			toff := uint32(int32(in0.Offset+2) + int32(int8(b0[1])))
			if tidx := findInsnByOff(prog, toff); tidx >= 0 {
				emitOp(visLoop)
				enc.putUniform(uint32(b0[0]-0xE0), 4)
				putDelta(&enc, m, st, int32(tidx-i))
				i++
				continue
			}
		}

		// Expanded VIS opcodes (39..46)
		if b0[0] == 0x8B {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				emitOp(visMovMemR)
				emitReg(1, int((b0[1]>>3)&7))
				putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
				i++
				continue
			}
		}
		if b0[0] == 0x89 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				emitOp(visMovRMem)
				emitReg(1, int((b0[1]>>3)&7))
				putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
				i++
				continue
			}
		}
		if b0[0] == 0xC7 && len(b0) >= 6 && ((b0[1]>>3)&7) == 0 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen+4 == len(b0) {
				immPos := 1 + mo.byteLen
				relOnImm := r0 != nil && r0.Type == ir.Reloc32 && r0.Offset == in0.Offset+uint32(immPos)
				if r0 == nil || relOnImm || mo.disp32.isReloc {
					emitOp(visMovI32Mem)
					putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
					var irv immOrReloc
					if relOnImm {
						irv = fillRelocTarget(prog, &sm, r0)
					} else {
						irv.lit = binary.LittleEndian.Uint32(b0[immPos : immPos+4])
					}
					putImmOrReloc(&enc, m, st, irv, 600, numCSyms, roLen, daLen, bssLen, roStarts)
					i++
					continue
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
						emitOp(visAluIMem)
						emitAlu(int((b0[1] >> 3) & 7))
						enc.putBit(immSz == 1, 2048)
						putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
						if immSz == 1 {
							putS32(&enc, m, st, int32(int8(b0[immPos])))
						} else {
							var irv immOrReloc
							if relOnImm {
								irv = fillRelocTarget(prog, &sm, r0)
							} else {
								irv.lit = binary.LittleEndian.Uint32(b0[immPos : immPos+4])
							}
							putImmOrReloc(&enc, m, st, irv, 600, numCSyms, roLen, daLen, bssLen, roStarts)
						}
						i++
						continue
					}
				}
			}
		}
		if (b0[0] & 0xC7) == 0x03 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				emitOp(visAluMemR)
				emitAlu(int((b0[0] >> 3) & 7))
				emitReg(2, int((b0[1]>>3)&7))
				putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
				i++
				continue
			}
		}
		if b0[0] == 0x8D {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				emitOp(visLeaMemR)
				emitReg(1, int((b0[1]>>3)&7))
				putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
				i++
				continue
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
					emitOp(visX87Mem)
					enc.putUniform(uint32(xid), 5)
					putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
					i++
					continue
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
					emitOp(visSSEOp)
					enc.putUniform(uint32(sid), uint32(len(sseTbl)))
					enc.putBit(true, 2048)
					enc.putUniform(uint32((modrm>>3)&7), 8)
					enc.putUniform(uint32(modrm&7), 8)
					i++
					continue
				}
				if mo, ok := parseMemOp(b0[modrmP:], in0.Offset, modrmP, r0, prog, &sm); ok && modrmP+mo.byteLen == len(b0) {
					emitOp(visSSEOp)
					enc.putUniform(uint32(sid), uint32(len(sseTbl)))
					enc.putBit(false, 2048)
					enc.putUniform(uint32((modrm>>3)&7), 8)
					putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
					i++
					continue
				}
			}
		}

		// Extended VIS opcodes (54..57) covering frequent former visRaw instructions
		// 54: movzbl / movzwl / movsbl / movswl (0F B6 / B7 / BE / BF)
		if len(b0) >= 3 && b0[0] == 0x0F && (b0[1] == 0xB6 || b0[1] == 0xB7 || b0[1] == 0xBE || b0[1] == 0xBF) {
			kind := uint32(0)
			switch b0[1] {
			case 0xB7:
				kind = 1
			case 0xBE:
				kind = 2
			case 0xBF:
				kind = 3
			}
			if r0 == nil && len(b0) == 3 && (b0[2]&0xC0) == 0xC0 {
				emitOp(visMovzxSx)
				enc.putUniform(kind, 4)
				enc.putBit(true, 1600)
				emitReg(1, int((b0[2]>>3)&7))
				emitReg(3, int(b0[2]&7))
				i++
				continue
			}
			if mo, ok := parseMemOp(b0[2:], in0.Offset, 2, r0, prog, &sm); ok && 2+mo.byteLen == len(b0) {
				emitOp(visMovzxSx)
				enc.putUniform(kind, 4)
				enc.putBit(false, 1600)
				emitReg(1, int((b0[2]>>3)&7))
				putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
				i++
				continue
			}
		}
		// 55: imull (0F AF / 6B / 69)
		if len(b0) >= 3 && b0[0] == 0x0F && b0[1] == 0xAF {
			if r0 == nil && len(b0) == 3 && (b0[2]&0xC0) == 0xC0 {
				emitOp(visImul)
				enc.putUniform(0, 3) // 0F AF
				enc.putBit(true, 2048)
				emitReg(2, int((b0[2]>>3)&7))
				emitReg(3, int(b0[2]&7))
				i++
				continue
			}
			if mo, ok := parseMemOp(b0[2:], in0.Offset, 2, r0, prog, &sm); ok && 2+mo.byteLen == len(b0) {
				emitOp(visImul)
				enc.putUniform(0, 3)
				enc.putBit(false, 2048)
				emitReg(2, int((b0[2]>>3)&7))
				putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
				i++
				continue
			}
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x6B && (b0[1]&0xC0) == 0xC0 {
			emitOp(visImul)
			enc.putUniform(1, 3) // 6B reg, reg, imm8
			emitReg(2, int((b0[1]>>3)&7))
			emitReg(3, int(b0[1]&7))
			putS32(&enc, m, st, int32(int8(b0[2])))
			i++
			continue
		}
		if r0 == nil && len(b0) == 6 && b0[0] == 0x69 && (b0[1]&0xC0) == 0xC0 {
			emitOp(visImul)
			enc.putUniform(2, 3) // 69 reg, reg, imm32
			emitReg(2, int((b0[1]>>3)&7))
			emitReg(3, int(b0[1]&7))
			putS32(&enc, m, st, int32(binary.LittleEndian.Uint32(b0[2:6])))
			i++
			continue
		}
		// 56: 8-bit movb / alub reg/imm/mem
		if r0 == nil && len(b0) == 2 && b0[0] >= 0xB0 && b0[0] <= 0xB7 {
			emitOp(visByteOp)
			enc.putUniform(0, 6) // movb $imm8, %r8
			emitReg(1, int(b0[0]-0xB0))
			putS32(&enc, m, st, int32(int8(b0[1])))
			i++
			continue
		}
		if len(b0) >= 2 && (b0[0] == 0x88 || b0[0] == 0x8A) {
			if r0 == nil && len(b0) == 2 && (b0[1]&0xC0) == 0xC0 && b0[0] == 0x88 {
				emitOp(visByteOp)
				enc.putUniform(1, 6) // movb %r8, %r8
				emitReg(1, int((b0[1]>>3)&7))
				emitReg(3, int(b0[1]&7))
				i++
				continue
			}
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen == len(b0) {
				emitOp(visByteOp)
				if b0[0] == 0x88 {
					enc.putUniform(2, 6) // movb %r8, mem
				} else {
					enc.putUniform(3, 6) // movb mem, %r8
				}
				emitReg(1, int((b0[1]>>3)&7))
				putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
				i++
				continue
			}
		}
		if len(b0) >= 3 && b0[0] == 0xC6 && ((b0[1]>>3)&7) == 0 {
			if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen+1 == len(b0) {
				emitOp(visByteOp)
				enc.putUniform(4, 6) // movb $imm8, mem
				putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
				putS32(&enc, m, st, int32(int8(b0[1+mo.byteLen])))
				i++
				continue
			}
		}
		if (r0 == nil && len(b0) == 2 && (b0[0]&0xC7) == 0x04) ||
			(len(b0) >= 3 && b0[0] == 0x80) {
			if r0 == nil && len(b0) == 2 && (b0[0]&0xC7) == 0x04 {
				emitOp(visByteOp)
				enc.putUniform(5, 6) // alub $imm8, %al/r8/mem
				emitAlu(int((b0[0] >> 3) & 7))
				enc.putBit(true, 2048) // reg
				emitReg(2, 0)
				putS32(&enc, m, st, int32(int8(b0[1])))
				i++
				continue
			}
			if r0 == nil && len(b0) == 3 && b0[0] == 0x80 && (b0[1]&0xC0) == 0xC0 && (b0[1]&7) != 0 {
				emitOp(visByteOp)
				enc.putUniform(5, 6)
				emitAlu(int((b0[1] >> 3) & 7))
				enc.putBit(true, 2048)
				emitReg(2, int(b0[1]&7))
				putS32(&enc, m, st, int32(int8(b0[2])))
				i++
				continue
			}
			if b0[0] == 0x80 {
				if mo, ok := parseMemOp(b0[1:], in0.Offset, 1, r0, prog, &sm); ok && 1+mo.byteLen+1 == len(b0) {
					emitOp(visByteOp)
					enc.putUniform(5, 6)
					emitAlu(int((b0[1] >> 3) & 7))
					enc.putBit(false, 2048)
					putMemOp(&enc, m, st, mo, numCSyms, roLen, daLen, bssLen, roStarts)
					putS32(&enc, m, st, int32(int8(b0[1+mo.byteLen])))
					i++
					continue
				}
			}
		}
		// 57: xchg eax,r (91..97) / setcc (0F 9x) / 1-byte string+flag / rep string
		if r0 == nil && len(b0) == 1 && b0[0] >= 0x91 && b0[0] <= 0x97 {
			emitOp(visMiscShort)
			enc.putUniform(0, 4)
			emitReg(1, int(b0[0]-0x90))
			i++
			continue
		}
		if r0 == nil && len(b0) == 3 && b0[0] == 0x0F && b0[1] >= 0x90 && b0[1] <= 0x9F && (b0[2]&0xF8) == 0xC0 {
			emitOp(visMiscShort)
			enc.putUniform(1, 4)
			emitCC(int(b0[1] - 0x90))
			emitReg(1, int(b0[2]&7))
			i++
			continue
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
				emitOp(visMiscShort)
				enc.putUniform(2, 4)
				enc.putUniform(uint32(mid), uint32(len(misc1ByteTbl)))
				i++
				continue
			}
		}
		if r0 == nil && len(b0) == 2 && b0[0] == 0xF3 {
			mid := -1
			for k := 0; k < 10; k++ { // string ops in misc1ByteTbl[0..9]
				if b0[1] == misc1ByteTbl[k] {
					mid = k
					break
				}
			}
			if mid >= 0 {
				emitOp(visMiscShort)
				enc.putUniform(3, 4)
				enc.putUniform(uint32(mid), 10)
				i++
				continue
			}
		}

		// Universal lossless fallback: visRaw
		emitOp(visRaw)
		enc.putUniform(uint32(len(b0)-1), 15)
		enc.putBit(r0 != nil, 1200)
		roff := -1
		if r0 != nil {
			roff = int(r0.Offset - in0.Offset)
			enc.putUniform(uint32(roff), uint32(len(b0)))
			enc.putBit(r0.Type == ir.RelocPC32, 400)
			putRelocOnly(&enc, m, st, fillRelocTarget(prog, &sm, r0), numCSyms, roLen, daLen, bssLen, roStarts)
		}
		for k, v := range b0 {
			if r0 != nil && k >= roff && k < roff+4 {
				continue
			}
			if st != nil {
				st.RawByte[v]++
			}
			enc.putCDF(int(v), m.RawByteCDF[:])
		}
		i++
	}

	// 7. Non-.text relocations
	if numDataRelocs > 0 {
		putU32Small(&enc, m, st, uint32(numDataRelocs))
		for r := range prog.Relocs {
			rel := &prog.Relocs[r]
			if rel.Section == ir.SecText {
				continue
			}
			enc.putBit(rel.Section == ir.SecRodata, 1024)
			putU32Small(&enc, m, st, rel.Offset)
			irv := fillRelocTarget(prog, &sm, rel)
			enc.putUniform(uint32(irv.kind), 5)
			if irv.kind == 4 && numCSyms > 1 {
				enc.putUniform(irv.symIdx, uint32(numCSyms))
			}
			putS32(&enc, m, st, irv.addend)
		}
	}

	if st != nil {
		return nil
	}
	return enc.finish()
}
