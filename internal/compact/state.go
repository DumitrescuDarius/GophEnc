package compact

import (
	"bytes"
	"encoding/binary"

	"gophenc/internal/ir"
)

// Shared VIS opcode constants (0..63).
const (
	visPrologue                = 0  // push %ebp; mov %esp, %ebp
	visEpilogue                = 1  // leave; ret
	visRetZero                 = 2  // xor %eax, %eax; ret
	visLeaveRetZero            = 3  // xor %eax, %eax; leave; ret
	visExitSys                 = 4  // mov $1, %eax; (xor %ebx,%ebx | mov $0,%ebx); int $0x80
	visCallCleanup             = 5  // call target; add $imm8, %esp
	visMovI32R                 = 6  // B8+r imm32/reloc
	visMovRR                   = 7  // 89 /r
	visMovEbpR                 = 8  // 8B 45+8*r disp8
	visMovAbsR                 = 9  // A1 / 8B 05+8*r disp32/reloc
	visPushR                   = 10 // 50+r
	visPushI8                  = 11 // 6A imm8
	visPushI32                 = 12 // 68 imm32/reloc
	visPushAbs                 = 13 // FF 35 disp32/reloc
	visPopR                    = 14 // 58+r
	visMovRAbs                 = 15 // A3 / 89 05+8*r disp32/reloc
	visCall                    = 16 // E8 rel32 / reloc
	visJmp                     = 17 // EB / E9
	visJcc                     = 18 // 7x / 0F 8x
	visLoop                    = 19 // E0..E3
	visRet                     = 20 // C3
	visInt80                   = 21 // CD 80
	visZeroReg                 = 22 // 31 /r (same reg)
	visSubEspI8                = 23 // 83 EC imm8
	visAddEspI8                = 24 // 83 C4 imm8
	visAluI8R                  = 25 // 83 /alu r imm8
	visAluI32R                 = 26 // 05+8*alu / 81 /alu r imm32
	visAluRR                   = 27 // (8*alu+1) /r
	visAluAbsR                 = 28 // (8*alu+3) 05+8*r disp32/reloc
	visIncDecR                 = 29 // 40+r / 48+r
	visUnaryShiftR             = 30 // F7 /ext r  or  D1/C1/D3 /ext r
	visMovMemR                 = 31 // 8B /r mem
	visMovRMem                 = 32 // 89 /r mem
	visMovI32Mem               = 33 // C7 /0 mem imm32/reloc
	visAluIMem                 = 34 // 83/81 /alu mem imm8/imm32
	visAluMem                  = 35 // (8*alu+3 | 8*alu+1) /r mem
	visLeaMemR                 = 36 // 8D /r mem
	visX87Mem                  = 37 // flds/fldl/fildl/fstps/fstpl mem
	visSSEOp                   = 38 // SSE/SSE2 ops
	visRaw                     = 39 // universal lossless escape
	visPrologSub               = 40 // push %ebp; mov %esp, %ebp; sub $imm8, %esp
	visPushI32CallCleanup      = 41 // push $imm32/reloc; call ext; add $imm8, %esp
	visPushI32Call             = 42 // push $imm32/reloc; call ext
	visCmpI8RJcc               = 43 // cmpl $imm8, %r; jcc target
	visTestSelfJcc             = 44 // testl %r, %r; jcc target
	visIncDecJcc               = 45 // incl/decl %r; jcc target
	visMovzxSx                 = 46 // movzbl/movzwl/movsbl/movswl reg/mem -> reg
	visImul                    = 47 // imull 2-op/3-op (0F AF / 6B / 69)
	visByteOp                  = 48 // 8-bit movb / alub reg/imm/mem
	visMiscShort               = 49 // xchg eax,r / setcc / 1-byte ops (incl leave, cltd) & rep ops
	visPushRPushI32CallCleanup = 50 // push %r; push $imm32/reloc; call ext; add $imm8, %esp
	visPushRPushI32Call        = 51 // push %r; push $imm32/reloc; call ext
	visCopy                    = 52 // in-file instruction-stream LZ77 copy (len >= 2)
	visUnaryMem                = 53 // F7 /2..7 mem, FF /0 /1 /6 mem, 8F /0 mem
	visTestRR                  = 54 // 85 /r (any r1, r2) or A9/F7 /0 imm32
	visBitMisc                 = 55 // xchg r,r (87) / bsf/bsr (0F BC/BD) / cmovcc (0F 4x) / x87 stack 2B / bt
	visPush2I32CallCleanup     = 56 // push $imm/rel; push $imm/rel; call ext; add $imm8, %esp
	visPushAbsPushI32CallCleanup = 57 // push abs; push $imm/rel; call ext; add $imm8, %esp
	visCmpRRJcc                = 58 // cmpl %r1, %r2; jcc target
	visCmpMemRJcc              = 59 // cmpl mem, %r (3B) or cmpl %r, mem (39); jcc target
	visPopRetZero              = 60 // popl %r; xor %eax, %eax; ret
	visRepeat1                 = 61 // exact 1-instruction repeat from MRU cache
	visPushCalleeSave          = 62 // push %ebx; push %esi; push %edi  (or push %esi; push %edi)
	visEOF                     = 63 // end of .text instruction stream (eliminates nins prefix!)
)

var misc1ByteTbl = [misc1ByteCount]byte{
	0xA4, 0xA5, 0xA6, 0xA7, // movsb, movsl, cmpsb, cmpsl
	0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, // stosb, stosl, lodsb, lodsl, scasb, scasl
	0xF8, 0xF9, 0xFC, 0xFD, // clc, stc, cld, std
	0x60, 0x61, 0x98, // pusha, popa, cwtl
	0xC9, 0x99, // leave, cltd
}

var x87Tbl = [x87TblCount][2]byte{
	{0xD9, 0}, // flds
	{0xDD, 0}, // fldl
	{0xDB, 0}, // fildl
	{0xD9, 3}, // fstps
	{0xDD, 3}, // fstpl
}

var sseTbl = [sseTblCount][2]byte{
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
	{0x66, 0x57},               // xorpd
	{0x66, 0x7E},               // movd xmm -> r/m32
	{0x66, 0x6E},               // movd r/m32 -> xmm
	{0xF3, 0x2C},               // cvttss2si
	{0xF2, 0x2C},               // cvttsd2si
}

var unaryMemTbl = [unaryMemCount][2]byte{
	{0xF7, 2}, {0xF7, 3}, {0xF7, 4}, {0xF7, 5}, {0xF7, 6}, {0xF7, 7},
	{0xFF, 0}, {0xFF, 1}, {0xFF, 6}, {0x8F, 0},
}

// ---------------- Relocation & Memory Operand Types ----------------

type immOrReloc struct {
	isReloc bool
	kind    uint8 // 0=rodata, 1=data, 2=bss, 3=text, 4=csym
	symIdx  uint32
	addend  int32
	lit     uint32
}

type memOp struct {
	mode    uint8
	reg     uint8
	idxReg  uint8
	ss      uint8
	disp8   int8
	disp32  immOrReloc
	byteLen int
}

type cachedInsn struct {
	bytes     []byte
	hasReloc  bool
	relocOff  int
	relocType ir.RelocType
	relocIRV  immOrReloc
}

func (a cachedInsn) equal(b cachedInsn) bool {
	if a.hasReloc != b.hasReloc || !bytes.Equal(a.bytes, b.bytes) {
		return false
	}
	if a.hasReloc {
		return a.relocOff == b.relocOff && a.relocType == b.relocType && a.relocIRV == b.relocIRV
	}
	return true
}

// codecState holds all online adaptive state maintained in lockstep by both
// encoder and decoder.
type codecState struct {
	m  *Model
	st *Stats

	numExt        int
	numCSyms      int
	roLen         uint32
	daLen         uint32
	bssLen        uint32
	roStarts      []uint32
	dataStrStarts []uint32

	// Opcode online adaptation
	prevOp  int
	opFile0 [visNumOps]uint32
	opFile1 map[int][]uint32

	// Register adaptation, primary-dst recency, shadow push stack, and cdecl call-stack tracker
	lastDstReg int
	regFile    [8]uint32
	xmmFile    [8]uint32
	pushStack  []int
	pSameReg   [regCtxCount]uint16
	pPopTop    uint16
	callStack  int
	pMatchEsp  uint16

	// Relocation MRU & sequential rodata & call target freq
	relocMRU     []immOrReloc
	pRelocMRU    uint16
	nextRoIdx    int
	pNextRo      uint16
	extCallPrior []uint32
	callCount    []uint32

	// Branch target cache & directional adaptation
	knownTargets []int
	pKnownTgt    [4]uint16 // 0=jmp, 1=jcc, 2=loop, 3=call
	pFwd         [4]uint16

	// Immediate & EBP displacement MRU caches
	imm32MRU  []int32
	pImm32MRU uint16
	imm8MRU   []int8
	pImm8MRU  uint16
	ebpMRU    []int8
	pEbpMRU   uint16

	// Exact single-instruction MRU cache (for visRepeat1)
	insnMRU []cachedInsn
}

func buildDataStrStarts(data []byte) []uint32 {
	if len(data) < 2 {
		return nil
	}
	var starts []uint32
	for i := 1; i < len(data); i++ {
		if data[i-1] == 0 && data[i] >= 0x20 && data[i] <= 0x7E {
			starts = append(starts, uint32(i))
		}
	}
	return starts
}

func newCodecState(m *Model, st *Stats, numExt, numCSyms int, rodata, data []byte, bssLen uint32, extSymPrior []uint32) *codecState {
	cs := &codecState{
		m:             m,
		st:            st,
		numExt:        numExt,
		numCSyms:      numCSyms,
		roLen:         uint32(len(rodata)),
		daLen:         uint32(len(data)),
		bssLen:        bssLen,
		roStarts:      buildRodataStarts(rodata),
		dataStrStarts: buildDataStrStarts(data),
		prevOp:        visEOF, // START-of-text shares the AFTER_RET/START context
		opFile1:       make(map[int][]uint32, 32),
		lastDstReg:    -1,
		pSameReg:      [regCtxCount]uint16{1400, 1200, 800, 1024, 1400, 1600, 1024, 1400, 512, 1400},
		pPopTop:       3400,
		pMatchEsp:     3500,
		pRelocMRU:     1600,
		pNextRo:       2800,
		extCallPrior:  extSymPrior,
		callCount:     make([]uint32, numCSyms),
		pKnownTgt:     [4]uint16{1400, 1400, 600, 2200},
		pFwd:          [4]uint16{2048, 3000, 200, 1600},
		pImm32MRU:     900,
		pImm8MRU:      1200,
		pEbpMRU:       1800,
	}
	return cs
}

// ---------------- Shared Symbol Name Codec (with External Symbol Exclusion) ----------------

func charToSym(c byte) int {
	switch {
	case c >= 'a' && c <= 'z':
		return int(c - 'a')
	case c >= '0' && c <= '9':
		return 26 + int(c-'0')
	case c == '_':
		return 36
	case c == '.':
		return 37
	default:
		return 38
	}
}

func symToChar(s int) byte {
	switch {
	case s < 26:
		return byte('a' + s)
	case s < 36:
		return byte('0' + (s - 26))
	case s == 36:
		return '_'
	case s == 37:
		return '.'
	default:
		return 0
	}
}

func putSymNameExcl(e *acEncoder, m *Model, st *Stats, name string, used *[stdSymCount]bool) uint32 {
	prev := e.tag
	e.setTag("symname")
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
	if used != nil {
		var w [stdSymCount + 1]uint32
		for k := 0; k < stdSymCount; k++ {
			if used[k] {
				w[k] = 0
			} else {
				w[k] = uint32(m.StdSymCDF[k+1] - m.StdSymCDF[k])
			}
		}
		w[stdSymCount] = uint32(m.StdSymCDF[stdSymCount+1] - m.StdSymCDF[stdSymCount])
		e.putWeights(id, w[:])
		if id < stdSymCount {
			used[id] = true
		}
	} else {
		e.putCDF(id, m.StdSymCDF[:])
	}
	prior := uint32(m.StdSymCDF[id+1] - m.StdSymCDF[id])
	if id == stdSymCount {
		e.setTag("symname.custom")
		for i := 0; i < len(name); i++ {
			c := name[i]
			sym := charToSym(c)
			if st != nil {
				st.CharSym[sym]++
			}
			e.putCDF(sym, m.CharSymCDF[:])
			if sym == 38 {
				putBits(e, uint32(c), 8)
			}
		}
		if st != nil {
			st.CharSym[39]++
		}
		e.putCDF(39, m.CharSymCDF[:])
		prior = 16
	}
	e.tag = prev
	return prior
}

func getSymNameExcl(d *acDecoder, m *Model, used *[stdSymCount]bool) (string, uint32) {
	var id int
	if used != nil {
		var w [stdSymCount + 1]uint32
		for k := 0; k < stdSymCount; k++ {
			if used[k] {
				w[k] = 0
			} else {
				w[k] = uint32(m.StdSymCDF[k+1] - m.StdSymCDF[k])
			}
		}
		w[stdSymCount] = uint32(m.StdSymCDF[stdSymCount+1] - m.StdSymCDF[stdSymCount])
		id = d.getWeights(w[:])
		if id < stdSymCount {
			used[id] = true
		}
	} else {
		id = d.getCDF(m.StdSymCDF[:])
	}
	prior := uint32(m.StdSymCDF[id+1] - m.StdSymCDF[id])
	if id < stdSymCount {
		return stdSyms[id], prior
	}
	var buf []byte
	for {
		sym := d.getCDF(m.CharSymCDF[:])
		if sym == 39 {
			break
		}
		if sym == 38 {
			buf = append(buf, byte(getBits(d, 8)))
		} else {
			buf = append(buf, symToChar(sym))
		}
	}
	return string(buf), 16
}

// ---------------- Shared Opcode Codec (3-Level Hierarchical Exact prevOp + Online Adaptation) ----------------

func (cs *codecState) opWeights(i int, out *[visNumOps]uint32) {
	cdf := cs.m.OpCDF[cs.prevOp][:]
	r1 := cs.opFile1[cs.prevOp]
	for o := 0; o < visNumOps; o++ {
		w := uint32(cdf[o+1]-cdf[o]) + hpOpW0*cs.opFile0[o]
		if r1 != nil {
			w += hpOpW1 * r1[o]
		}
		out[o] = w
	}
	if i < 2 {
		out[visCopy] = 0
	}
	if len(cs.insnMRU) == 0 {
		out[visRepeat1] = 0
	}
}

func isCallStackPreservingOp(op int) bool {
	switch op {
	case visSubEspI8, visAddEspI8, visPushR, visPushI8, visPushI32, visPushAbs,
		visPopR, visUnaryMem, visCall, visCallCleanup,
		visPushI32Call, visPushI32CallCleanup,
		visPushRPushI32Call, visPushRPushI32CallCleanup,
		visPush2I32CallCleanup, visPushAbsPushI32CallCleanup:
		return true
	}
	return false
}

func (cs *codecState) updateOp(op int) {
	cs.opFile0[op]++
	r1 := cs.opFile1[cs.prevOp]
	if r1 == nil {
		r1 = make([]uint32, visNumOps)
		cs.opFile1[cs.prevOp] = r1
	}
	r1[op]++
	cs.prevOp = op
	if !isCallStackPreservingOp(op) {
		cs.callStack = 0
	}
}

func (cs *codecState) putOp(e *acEncoder, i, op int) {
	e.setTag("op")
	if cs.st != nil {
		cs.st.OpPair[cs.prevOp][op]++
		cs.st.OpBucket[visCtxBucket(cs.prevOp)][op]++
		cs.st.OpGlobal[op]++
	}
	var w [visNumOps]uint32
	cs.opWeights(i, &w)
	e.putWeights(op, w[:])
	cs.updateOp(op)
	e.setTag("op.arg")
}

func (cs *codecState) getOp(d *acDecoder, i int) int {
	var w [visNumOps]uint32
	cs.opWeights(i, &w)
	op := d.getWeights(w[:])
	cs.updateOp(op)
	return op
}

// ---------------- Shared Register Codec (10-ctx + Primary-Dst Recency + Shadow Push Stack) ----------------

func (cs *codecState) regWeights(ctx, excl1, excl2 int, out *[8]uint32) {
	cdf := cs.m.RegCDF[ctx][:]
	for r := 0; r < 8; r++ {
		if r == excl1 || r == excl2 {
			out[r] = 0
			continue
		}
		out[r] = uint32(cdf[r+1]-cdf[r]) + 32*cs.regFile[r]
	}
}

// putRegCore encodes register r in context ctx.
// If trySame is true and lastDstReg is valid & != excl, tests adaptive P(r == lastDstReg).
// If setDst is true, updates lastDstReg = r.
func (cs *codecState) putRegCore(e *acEncoder, ctx, r, excl int, trySame, setDst bool) {
	prev := e.tag
	e.setTag("reg")
	if cs.st != nil {
		cs.st.RegCtx[ctx][r]++
		cs.st.RegGlobal[r]++
	}
	lr := cs.lastDstReg
	if trySame && lr >= 0 && lr != excl {
		same := r == lr
		e.putAdaptBit(same, &cs.pSameReg[ctx], 4)
		if same {
			cs.regFile[r]++
			if setDst {
				cs.lastDstReg = r
			}
			e.tag = prev
			return
		}
		var w [8]uint32
		cs.regWeights(ctx, excl, lr, &w)
		e.putWeights(r, w[:])
	} else {
		var w [8]uint32
		cs.regWeights(ctx, excl, -1, &w)
		e.putWeights(r, w[:])
	}
	cs.regFile[r]++
	if setDst {
		cs.lastDstReg = r
	}
	e.tag = prev
}

func (cs *codecState) getRegCore(d *acDecoder, ctx, excl int, trySame, setDst bool) int {
	lr := cs.lastDstReg
	var r int
	if trySame && lr >= 0 && lr != excl {
		if d.getAdaptBit(&cs.pSameReg[ctx], 4) {
			r = lr
			cs.regFile[r]++
			if setDst {
				cs.lastDstReg = r
			}
			return r
		}
		var w [8]uint32
		cs.regWeights(ctx, excl, lr, &w)
		r = d.getWeights(w[:])
	} else {
		var w [8]uint32
		cs.regWeights(ctx, excl, -1, &w)
		r = d.getWeights(w[:])
	}
	cs.regFile[r]++
	if setDst {
		cs.lastDstReg = r
	}
	return r
}

func (cs *codecState) putReg(e *acEncoder, ctx, r int) {
	cs.putRegCore(e, ctx, r, -1, true, true)
}
func (cs *codecState) getReg(d *acDecoder, ctx int) int {
	return cs.getRegCore(d, ctx, -1, true, true)
}
func (cs *codecState) putRegNoUpdate(e *acEncoder, ctx, r, excl int) {
	cs.putRegCore(e, ctx, r, excl, false, false)
}
func (cs *codecState) getRegNoUpdate(d *acDecoder, ctx, excl int) int {
	return cs.getRegCore(d, ctx, excl, false, false)
}
func (cs *codecState) putRegPartner(e *acEncoder, ctx, r, excl int) {
	cs.putRegCore(e, ctx, r, excl, false, true)
}
func (cs *codecState) getRegPartner(d *acDecoder, ctx, excl int) int {
	return cs.getRegCore(d, ctx, excl, false, true)
}

func (cs *codecState) putRegPartnerDiff(e *acEncoder, ctx, r, unlikely int) {
	prev := e.tag
	e.setTag("reg")
	if cs.st != nil {
		cs.st.RegCtx[ctx][r]++
		cs.st.RegGlobal[r]++
	}
	var w [8]uint32
	cs.regWeights(ctx, -1, -1, &w)
	if unlikely >= 0 && unlikely < 8 {
		w[unlikely] = 2
	}
	e.putWeights(r, w[:])
	cs.regFile[r]++
	cs.lastDstReg = r
	e.tag = prev
}

func (cs *codecState) getRegPartnerDiff(d *acDecoder, ctx, unlikely int) int {
	var w [8]uint32
	cs.regWeights(ctx, -1, -1, &w)
	if unlikely >= 0 && unlikely < 8 {
		w[unlikely] = 2
	}
	r := d.getWeights(w[:])
	cs.regFile[r]++
	cs.lastDstReg = r
	return r
}

func (cs *codecState) clone() *codecState {
	cp := *cs
	cp.st = nil // never accumulate stats during dry-run clones
	cp.opFile1 = make(map[int][]uint32, len(cs.opFile1))
	for k, v := range cs.opFile1 {
		row := make([]uint32, len(v))
		copy(row, v)
		cp.opFile1[k] = row
	}
	if len(cs.pushStack) > 0 {
		cp.pushStack = append([]int(nil), cs.pushStack...)
	}
	if len(cs.relocMRU) > 0 {
		cp.relocMRU = append([]immOrReloc(nil), cs.relocMRU...)
	}
	if len(cs.callCount) > 0 {
		cp.callCount = append([]uint32(nil), cs.callCount...)
	}
	if len(cs.knownTargets) > 0 {
		cp.knownTargets = append([]int(nil), cs.knownTargets...)
	}
	if len(cs.imm32MRU) > 0 {
		cp.imm32MRU = append([]int32(nil), cs.imm32MRU...)
	}
	if len(cs.imm8MRU) > 0 {
		cp.imm8MRU = append([]int8(nil), cs.imm8MRU...)
	}
	if len(cs.ebpMRU) > 0 {
		cp.ebpMRU = append([]int8(nil), cs.ebpMRU...)
	}
	if len(cs.insnMRU) > 0 {
		cp.insnMRU = append([]cachedInsn(nil), cs.insnMRU...)
	}
	return &cp
}

func (cs *codecState) putSubBit(e *acEncoder, idx int, v bool) {
	if cs.st != nil {
		cs.st.SubBitTotal[idx]++
		if v {
			cs.st.SubBitTrue[idx]++
		}
	}
	e.putBit(v, cs.m.SubBitProb[idx])
}

func (cs *codecState) getSubBit(d *acDecoder, idx int) bool {
	return d.getBit(cs.m.SubBitProb[idx])
}

func (cs *codecState) putXmmReg(e *acEncoder, r int) {
	prev := e.tag
	e.setTag("xmmreg")
	if cs.st != nil {
		cs.st.XmmReg[r]++
	}
	var w [8]uint32
	for k := 0; k < 8; k++ {
		w[k] = uint32(cs.m.XmmRegCDF[k+1]-cs.m.XmmRegCDF[k]) + 32*cs.xmmFile[k]
	}
	e.putWeights(r, w[:])
	cs.xmmFile[r]++
	e.tag = prev
}

func (cs *codecState) getXmmReg(d *acDecoder) int {
	var w [8]uint32
	for k := 0; k < 8; k++ {
		w[k] = uint32(cs.m.XmmRegCDF[k+1]-cs.m.XmmRegCDF[k]) + 32*cs.xmmFile[k]
	}
	r := d.getWeights(w[:])
	cs.xmmFile[r]++
	return r
}

func (cs *codecState) pushShadowReg(r int) {
	if len(cs.pushStack) < 16 {
		cs.pushStack = append(cs.pushStack, r)
	}
}

func (cs *codecState) clearShadowStack() {
	cs.pushStack = cs.pushStack[:0]
	cs.callStack = 0
}

func (cs *codecState) addCallStack(delta int) {
	cs.callStack += delta
	if cs.callStack < 0 {
		cs.callStack = 0
	}
}

func (cs *codecState) putPopReg(e *acEncoder, r int) {
	prev := e.tag
	e.setTag("reg")
	if len(cs.pushStack) > 0 {
		top := cs.pushStack[len(cs.pushStack)-1]
		match := r == top
		e.putAdaptBit(match, &cs.pPopTop, 3)
		if match {
			cs.pushStack = cs.pushStack[:len(cs.pushStack)-1]
			cs.regFile[r]++
			cs.lastDstReg = r
			e.tag = prev
			return
		}
		if cs.st != nil {
			cs.st.RegCtx[regCtxPushPop][r]++
			cs.st.RegGlobal[r]++
		}
		var w [8]uint32
		cs.regWeights(regCtxPushPop, top, -1, &w)
		e.putWeights(r, w[:])
		cs.regFile[r]++
		cs.lastDstReg = r
		e.tag = prev
		return
	}
	cs.putReg(e, regCtxPushPop, r)
	e.tag = prev
}

func (cs *codecState) getPopReg(d *acDecoder) int {
	if len(cs.pushStack) > 0 {
		top := cs.pushStack[len(cs.pushStack)-1]
		if d.getAdaptBit(&cs.pPopTop, 3) {
			cs.pushStack = cs.pushStack[:len(cs.pushStack)-1]
			cs.regFile[top]++
			cs.lastDstReg = top
			return top
		}
		var w [8]uint32
		cs.regWeights(regCtxPushPop, top, -1, &w)
		r := d.getWeights(w[:])
		cs.regFile[r]++
		cs.lastDstReg = r
		return r
	}
	return cs.getReg(d, regCtxPushPop)
}

// ---------------- Shared ALU & CC Codecs (Context-Conditioned) ----------------

func (cs *codecState) putAlu(e *acEncoder, ctx, a int) {
	prev := e.tag
	e.setTag("alu")
	if cs.st != nil {
		cs.st.AluCtx[ctx][a]++
		cs.st.AluGlobal[a]++
	}
	e.putCDF(a, cs.m.AluCDF[ctx][:])
	e.tag = prev
}

func (cs *codecState) getAlu(d *acDecoder, ctx int) int { return d.getCDF(cs.m.AluCDF[ctx][:]) }

func (cs *codecState) putCC(e *acEncoder, ctx, c int) {
	prev := e.tag
	e.setTag("cc")
	if cs.st != nil {
		cs.st.CCCtx[ctx][c]++
		cs.st.CCGlobal[c]++
	}
	e.putCDF(c, cs.m.CCCDF[ctx][:])
	e.tag = prev
}

func (cs *codecState) getCC(d *acDecoder, ctx int) int { return d.getCDF(cs.m.CCCDF[ctx][:]) }

// ---------------- Shared Stack Displacement & Immediate Codecs ----------------

func (cs *codecState) putEspAdj(e *acEncoder, disp int8) {
	prev := e.tag
	e.setTag("stackdisp")
	if disp > 0 && disp&3 == 0 {
		e.putBit(true, 3960)
		putU32Ctx(e, cs.m, cs.st, intCtxEspAdj, uint32(disp/4-1), 31)
	} else {
		e.putBit(false, 3960)
		putBits(e, uint32(uint8(disp)), 8)
	}
	e.tag = prev
}

func (cs *codecState) getEspAdj(d *acDecoder) int8 {
	if d.getBit(3960) {
		return int8((getU32Ctx(d, cs.m, intCtxEspAdj, 31) + 1) * 4)
	}
	return int8(getBits(d, 8))
}

// putCallCleanupAdj exploits cdecl ABI: addl $d8, %esp after a call almost always equals
// accumulated pre-call stack setup (subl $N, %esp + pushes before call + pushes inside macro).
func (cs *codecState) putCallCleanupAdj(e *acEncoder, disp int8, macroPushBytes int) {
	prev := e.tag
	e.setTag("stackdisp")
	expected := cs.callStack + macroPushBytes
	if expected > 0 && expected <= 124 && expected&3 == 0 {
		match := int(disp) == expected
		e.putAdaptBit(match, &cs.pMatchEsp, 3)
		cs.callStack = 0
		if match {
			e.tag = prev
			return
		}
	} else {
		cs.callStack = 0
	}
	cs.putEspAdj(e, disp)
	e.tag = prev
}

func (cs *codecState) getCallCleanupAdj(d *acDecoder, macroPushBytes int) int8 {
	expected := cs.callStack + macroPushBytes
	if expected > 0 && expected <= 124 && expected&3 == 0 {
		match := d.getAdaptBit(&cs.pMatchEsp, 3)
		cs.callStack = 0
		if match {
			return int8(expected)
		}
	} else {
		cs.callStack = 0
	}
	return cs.getEspAdj(d)
}

func (cs *codecState) putEspDisp(e *acEncoder, disp int8) {
	prev := e.tag
	e.setTag("stackdisp")
	if disp >= 0 && disp&3 == 0 {
		e.putBit(true, 3900)
		putU32Ctx(e, cs.m, cs.st, intCtxEspDisp, uint32(disp/4), 31)
	} else {
		e.putBit(false, 3900)
		putBits(e, uint32(uint8(disp)), 8)
	}
	e.tag = prev
}

func (cs *codecState) getEspDisp(d *acDecoder) int8 {
	if d.getBit(3900) {
		return int8(getU32Ctx(d, cs.m, intCtxEspDisp, 31) * 4)
	}
	return int8(getBits(d, 8))
}

func (cs *codecState) putEbpDisp(e *acEncoder, disp int8) {
	prev := e.tag
	e.setTag("stackdisp")
	if len(cs.ebpMRU) > 0 {
		found := -1
		for i, v := range cs.ebpMRU {
			if v == disp {
				found = i
				break
			}
		}
		e.putAdaptBit(found >= 0, &cs.pEbpMRU, 3)
		if found >= 0 {
			putMRUIndex(e, found, len(cs.ebpMRU))
			copy(cs.ebpMRU[1:found+1], cs.ebpMRU[0:found])
			cs.ebpMRU[0] = disp
			e.tag = prev
			return
		}
	}
	if disp&3 == 0 {
		e.putBit(true, 3850)
		putS32Ctx(e, cs.m, cs.st, intCtxEbpDisp, int32(disp/4), 63)
	} else {
		e.putBit(false, 3850)
		putBits(e, uint32(uint8(disp)), 8)
	}
	if len(cs.ebpMRU) < 16 {
		cs.ebpMRU = append(cs.ebpMRU, 0)
	}
	copy(cs.ebpMRU[1:], cs.ebpMRU[0:len(cs.ebpMRU)-1])
	cs.ebpMRU[0] = disp
	e.tag = prev
}

func (cs *codecState) getEbpDisp(d *acDecoder) int8 {
	if len(cs.ebpMRU) > 0 && d.getAdaptBit(&cs.pEbpMRU, 3) {
		idx := getMRUIndex(d, len(cs.ebpMRU))
		disp := cs.ebpMRU[idx]
		copy(cs.ebpMRU[1:idx+1], cs.ebpMRU[0:idx])
		cs.ebpMRU[0] = disp
		return disp
	}
	var disp int8
	if d.getBit(3850) {
		disp = int8(getS32Ctx(d, cs.m, intCtxEbpDisp, 63) * 4)
	} else {
		disp = int8(getBits(d, 8))
	}
	if len(cs.ebpMRU) < 16 {
		cs.ebpMRU = append(cs.ebpMRU, 0)
	}
	copy(cs.ebpMRU[1:], cs.ebpMRU[0:len(cs.ebpMRU)-1])
	cs.ebpMRU[0] = disp
	return disp
}

// putImm8 encodes a signed 8-bit immediate with per-file MRU cache for non-trivial constants.
func (cs *codecState) putImm8(e *acEncoder, v int8) {
	prev := e.tag
	e.setTag("imm8")
	if len(cs.imm8MRU) > 0 {
		found := -1
		for i, mv := range cs.imm8MRU {
			if mv == v {
				found = i
				break
			}
		}
		e.putAdaptBit(found >= 0, &cs.pImm8MRU, 3)
		if found >= 0 {
			putMRUIndex(e, found, len(cs.imm8MRU))
			copy(cs.imm8MRU[1:found+1], cs.imm8MRU[0:found])
			cs.imm8MRU[0] = v
			e.tag = prev
			return
		}
	}
	putS32Ctx(e, cs.m, cs.st, intCtxImm8, int32(v), 255)
	if v < -1 || v > 1 {
		if len(cs.imm8MRU) < 16 {
			cs.imm8MRU = append(cs.imm8MRU, 0)
		}
		copy(cs.imm8MRU[1:], cs.imm8MRU[0:len(cs.imm8MRU)-1])
		cs.imm8MRU[0] = v
	}
	e.tag = prev
}

func (cs *codecState) getImm8(d *acDecoder) int8 {
	if len(cs.imm8MRU) > 0 && d.getAdaptBit(&cs.pImm8MRU, 3) {
		idx := getMRUIndex(d, len(cs.imm8MRU))
		v := cs.imm8MRU[idx]
		copy(cs.imm8MRU[1:idx+1], cs.imm8MRU[0:idx])
		cs.imm8MRU[0] = v
		return v
	}
	v := int8(getS32Ctx(d, cs.m, intCtxImm8, 255))
	if v < -1 || v > 1 {
		if len(cs.imm8MRU) < 16 {
			cs.imm8MRU = append(cs.imm8MRU, 0)
		}
		copy(cs.imm8MRU[1:], cs.imm8MRU[0:len(cs.imm8MRU)-1])
		cs.imm8MRU[0] = v
	}
	return v
}

func (cs *codecState) putImm32(e *acEncoder, v int32) {
	prev := e.tag
	e.setTag("imm32")
	if len(cs.imm32MRU) > 0 {
		found := -1
		for i, mv := range cs.imm32MRU {
			if mv == v {
				found = i
				break
			}
		}
		e.putAdaptBit(found >= 0, &cs.pImm32MRU, 3)
		if found >= 0 {
			putMRUIndex(e, found, len(cs.imm32MRU))
			copy(cs.imm32MRU[1:found+1], cs.imm32MRU[0:found])
			cs.imm32MRU[0] = v
			e.tag = prev
			return
		}
	}
	isHi16 := v != 0 && (v&0xFFFF) == 0
	e.putBit(isHi16, 128)
	if isHi16 {
		putS32Ctx(e, cs.m, cs.st, intCtxImm32, v>>16, 0xFFFF)
	} else {
		putS32Ctx(e, cs.m, cs.st, intCtxImm32, v, 0xFFFFFFFF)
	}
	if v < -1 || v > 1 {
		if len(cs.imm32MRU) < 16 {
			cs.imm32MRU = append(cs.imm32MRU, 0)
		}
		copy(cs.imm32MRU[1:], cs.imm32MRU[0:len(cs.imm32MRU)-1])
		cs.imm32MRU[0] = v
	}
	e.tag = prev
}

func (cs *codecState) getImm32(d *acDecoder) int32 {
	if len(cs.imm32MRU) > 0 && d.getAdaptBit(&cs.pImm32MRU, 3) {
		idx := getMRUIndex(d, len(cs.imm32MRU))
		v := cs.imm32MRU[idx]
		copy(cs.imm32MRU[1:idx+1], cs.imm32MRU[0:idx])
		cs.imm32MRU[0] = v
		return v
	}
	var v int32
	if d.getBit(128) {
		v = getS32Ctx(d, cs.m, intCtxImm32, 0xFFFF) << 16
	} else {
		v = getS32Ctx(d, cs.m, intCtxImm32, 0xFFFFFFFF)
	}
	if v < -1 || v > 1 {
		if len(cs.imm32MRU) < 16 {
			cs.imm32MRU = append(cs.imm32MRU, 0)
		}
		copy(cs.imm32MRU[1:], cs.imm32MRU[0:len(cs.imm32MRU)-1])
		cs.imm32MRU[0] = v
	}
	return v
}

// ---------------- Shared Call Target & Relocation Codec ----------------

func (cs *codecState) callSymWeights(isExtOnly bool) []uint32 {
	if isExtOnly {
		w := make([]uint32, cs.numExt)
		for k := 0; k < cs.numExt; k++ {
			base := uint32(16)
			if k < len(cs.extCallPrior) && cs.extCallPrior[k] > 0 {
				base = cs.extCallPrior[k]
			}
			w[k] = base + 256*cs.callCount[k]
		}
		return w
	}
	nGlob := cs.numCSyms - cs.numExt
	w := make([]uint32, nGlob)
	for k := 0; k < nGlob; k++ {
		w[k] = 16 + 128*cs.callCount[cs.numExt+k]
	}
	return w
}

func (cs *codecState) putCallSym(e *acEncoder, csym uint32) {
	prev := e.tag
	e.setTag("callsym")
	isExt := int(csym) < cs.numExt
	if cs.numExt > 0 && cs.numCSyms > cs.numExt {
		e.putBit(isExt, 4000)
	}
	if isExt {
		if cs.numExt > 1 {
			w := cs.callSymWeights(true)
			e.putWeights(int(csym), w)
		}
	} else {
		nGlob := cs.numCSyms - cs.numExt
		if nGlob > 1 {
			w := cs.callSymWeights(false)
			e.putWeights(int(csym)-cs.numExt, w)
		}
	}
	if int(csym) < len(cs.callCount) {
		cs.callCount[csym]++
	}
	cs.lastDstReg = 0 // cdecl return value is in %eax
	e.tag = prev
}

func (cs *codecState) getCallSym(d *acDecoder) uint32 {
	isExt := cs.numExt > 0
	if cs.numExt > 0 && cs.numCSyms > cs.numExt {
		isExt = d.getBit(4000)
	}
	var csym uint32
	if isExt {
		if cs.numExt > 1 {
			w := cs.callSymWeights(true)
			csym = uint32(d.getWeights(w))
		}
	} else {
		nGlob := cs.numCSyms - cs.numExt
		if nGlob > 1 {
			w := cs.callSymWeights(false)
			csym = uint32(cs.numExt + d.getWeights(w))
		} else {
			csym = uint32(cs.numExt)
		}
	}
	if int(csym) < len(cs.callCount) {
		cs.callCount[csym]++
	}
	cs.lastDstReg = 0 // cdecl return value is in %eax
	return csym
}

func (cs *codecState) relocKindWeights() [5]uint32 {
	var w [5]uint32
	cdf := cs.m.RelocKindCDF[:]
	for k := 0; k < 5; k++ {
		w[k] = uint32(cdf[k+1] - cdf[k])
	}
	if cs.roLen == 0 {
		w[0] = 0
	}
	if cs.daLen == 0 {
		w[1] = 0
	}
	if cs.bssLen == 0 {
		w[2] = 0
	}
	if cs.numCSyms == 0 {
		w[4] = 0
	}
	return w
}

func (cs *codecState) roStartUsed(off uint32) bool {
	for _, r := range cs.relocMRU {
		if r.kind == 0 && r.addend == int32(off) {
			return true
		}
	}
	return false
}

func (cs *codecState) recordRelocMRU(irv immOrReloc) {
	if irv.kind == 0 && irv.addend >= 0 {
		for idx, off := range cs.roStarts {
			if off == uint32(irv.addend) {
				cs.nextRoIdx = idx + 1
				break
			}
		}
	}
	for i, r := range cs.relocMRU {
		if r == irv {
			copy(cs.relocMRU[1:i+1], cs.relocMRU[0:i])
			cs.relocMRU[0] = irv
			return
		}
	}
	if len(cs.relocMRU) < 32 {
		cs.relocMRU = append(cs.relocMRU, immOrReloc{})
	}
	copy(cs.relocMRU[1:], cs.relocMRU[0:len(cs.relocMRU)-1])
	cs.relocMRU[0] = irv
}

func (cs *codecState) putRelocOnly(e *acEncoder, irv immOrReloc) {
	prev := e.tag
	e.setTag("reloc")
	if len(cs.relocMRU) > 0 {
		found := -1
		for i, r := range cs.relocMRU {
			if r == irv {
				found = i
				break
			}
		}
		e.putAdaptBit(found >= 0, &cs.pRelocMRU, 3)
		if found >= 0 {
			putMRUIndex(e, found, len(cs.relocMRU))
			cs.recordRelocMRU(irv)
			e.tag = prev
			return
		}
	}

	if cs.st != nil {
		cs.st.RelocKind[irv.kind]++
	}
	kw := cs.relocKindWeights()
	e.putWeights(int(irv.kind), kw[:])

	if irv.kind == 4 {
		if cs.numCSyms > 1 {
			e.putUniform(irv.symIdx, uint32(cs.numCSyms))
		}
		putS32Ctx(e, cs.m, cs.st, intCtxSmall, irv.addend, 0xFFFFFFFF)
		cs.recordRelocMRU(irv)
		e.tag = prev
		return
	}
	if irv.kind == 0 && len(cs.roStarts) > 0 {
		sidx := -1
		if irv.addend >= 0 {
			for idx, off := range cs.roStarts {
				if off == uint32(irv.addend) {
					sidx = idx
					break
				}
			}
		}
		var unused []int
		for idx, off := range cs.roStarts {
			if !cs.roStartUsed(off) {
				unused = append(unused, idx)
			}
		}
		if len(unused) > 0 {
			inUnused := -1
			for pos, idx := range unused {
				if idx == sidx {
					inUnused = pos
					break
				}
			}
			e.putBit(inUnused >= 0, 3950)
			if inUnused >= 0 {
				if len(unused) > 1 {
					predPos := 0
					for pos, idx := range unused {
						if idx == cs.nextRoIdx {
							predPos = pos
							break
						}
					}
					isPred := inUnused == predPos
					e.putAdaptBit(isPred, &cs.pNextRo, 3)
					if !isPred {
						remPos := inUnused
						if inUnused > predPos {
							remPos--
						}
						e.putUniform(uint32(remPos), uint32(len(unused)-1))
					}
				}
				cs.recordRelocMRU(irv)
				e.tag = prev
				return
			}
		}
	}
	if irv.kind == 1 && len(cs.dataStrStarts) > 0 {
		sidx := -1
		if irv.addend >= 0 {
			for idx, off := range cs.dataStrStarts {
				if off == uint32(irv.addend) {
					sidx = idx
					break
				}
			}
		}
		e.putBit(sidx >= 0, 1400)
		if sidx >= 0 {
			if len(cs.dataStrStarts) > 1 {
				e.putUniform(uint32(sidx), uint32(len(cs.dataStrStarts)))
			}
			cs.recordRelocMRU(irv)
			e.tag = prev
			return
		}
	}
	bound := sectionBound(irv.kind, cs.roLen, cs.daLen, cs.bssLen)
	if bound > 0 && bound <= 4096 {
		inB := irv.addend >= 0 && uint32(irv.addend) <= bound
		e.putBit(inB, 4000)
		if inB {
			if irv.kind == 1 || irv.kind == 2 {
				isZero := irv.addend == 0
				e.putBit(isZero, 2400)
				if isZero {
					cs.recordRelocMRU(irv)
					e.tag = prev
					return
				}
				if bound >= 4 {
					aligned := irv.addend&3 == 0
					e.putBit(aligned, 3600)
					if aligned {
						putUniformAny(e, uint32(irv.addend)/4-1, bound/4)
						cs.recordRelocMRU(irv)
						e.tag = prev
						return
					}
				}
			}
			putUniformAny(e, uint32(irv.addend), bound+1)
			cs.recordRelocMRU(irv)
			e.tag = prev
			return
		}
	}
	putS32Ctx(e, cs.m, cs.st, intCtxImm32, irv.addend, 0xFFFFFFFF)
	cs.recordRelocMRU(irv)
	e.tag = prev
}

func (cs *codecState) getRelocOnly(d *acDecoder) immOrReloc {
	if len(cs.relocMRU) > 0 && d.getAdaptBit(&cs.pRelocMRU, 3) {
		idx := getMRUIndex(d, len(cs.relocMRU))
		irv := cs.relocMRU[idx]
		cs.recordRelocMRU(irv)
		return irv
	}

	var irv immOrReloc
	irv.isReloc = true
	kw := cs.relocKindWeights()
	irv.kind = uint8(d.getWeights(kw[:]))

	if irv.kind == 4 {
		if cs.numCSyms > 1 {
			irv.symIdx = d.getUniform(uint32(cs.numCSyms))
		}
		irv.addend = getS32Ctx(d, cs.m, intCtxSmall, 0xFFFFFFFF)
		cs.recordRelocMRU(irv)
		return irv
	}
	if irv.kind == 0 && len(cs.roStarts) > 0 {
		var unused []int
		for idx, off := range cs.roStarts {
			if !cs.roStartUsed(off) {
				unused = append(unused, idx)
			}
		}
		if len(unused) > 0 && d.getBit(3950) {
			var chosen int
			if len(unused) == 1 {
				chosen = unused[0]
			} else {
				predPos := 0
				for pos, idx := range unused {
					if idx == cs.nextRoIdx {
						predPos = pos
						break
					}
				}
				if d.getAdaptBit(&cs.pNextRo, 3) {
					chosen = unused[predPos]
				} else {
					remPos := int(d.getUniform(uint32(len(unused) - 1)))
					if remPos >= predPos {
						remPos++
					}
					chosen = unused[remPos]
				}
			}
			irv.addend = int32(cs.roStarts[chosen])
			cs.recordRelocMRU(irv)
			return irv
		}
	}
	if irv.kind == 1 && len(cs.dataStrStarts) > 0 {
		if d.getBit(1400) {
			sidx := 0
			if len(cs.dataStrStarts) > 1 {
				sidx = int(d.getUniform(uint32(len(cs.dataStrStarts))))
			}
			irv.addend = int32(cs.dataStrStarts[sidx])
			cs.recordRelocMRU(irv)
			return irv
		}
	}
	bound := sectionBound(irv.kind, cs.roLen, cs.daLen, cs.bssLen)
	if bound > 0 && bound <= 4096 {
		if d.getBit(4000) {
			if irv.kind == 1 || irv.kind == 2 {
				if d.getBit(2400) {
					irv.addend = 0
					cs.recordRelocMRU(irv)
					return irv
				}
				if bound >= 4 && d.getBit(3600) {
					irv.addend = int32((getUniformAny(d, bound/4) + 1) * 4)
					cs.recordRelocMRU(irv)
					return irv
				}
			}
			irv.addend = int32(getUniformAny(d, bound+1))
			cs.recordRelocMRU(irv)
			return irv
		}
	}
	irv.addend = getS32Ctx(d, cs.m, intCtxImm32, 0xFFFFFFFF)
	cs.recordRelocMRU(irv)
	return irv
}

func (cs *codecState) effectiveRelocProb(relocProb uint16) uint16 {
	if cs.roLen == 0 && cs.daLen == 0 && cs.bssLen == 0 && cs.numCSyms <= 1 {
		return 32
	}
	return relocProb
}

func (cs *codecState) putImmOrReloc(e *acEncoder, irv immOrReloc, relocProb uint16) {
	prev := e.tag
	e.setTag("immrel.flag")
	e.putBit(irv.isReloc, cs.effectiveRelocProb(relocProb))
	if !irv.isReloc {
		cs.putImm32(e, int32(irv.lit))
		e.tag = prev
		return
	}
	cs.putRelocOnly(e, irv)
	e.tag = prev
}

func (cs *codecState) getImmOrReloc(d *acDecoder, relocProb uint16) immOrReloc {
	if !d.getBit(cs.effectiveRelocProb(relocProb)) {
		return immOrReloc{isReloc: false, lit: uint32(cs.getImm32(d))}
	}
	return cs.getRelocOnly(d)
}

// ---------------- Shared Branch Target & Delta Codec ----------------
// brType: 0=jmp, 1=jcc, 2=loop, 3=call

func (cs *codecState) recordTarget(tidx int) {
	for i, t := range cs.knownTargets {
		if t == tidx {
			copy(cs.knownTargets[1:i+1], cs.knownTargets[0:i])
			cs.knownTargets[0] = tidx
			return
		}
	}
	if len(cs.knownTargets) < 32 {
		cs.knownTargets = append(cs.knownTargets, 0)
	}
	copy(cs.knownTargets[1:], cs.knownTargets[0:len(cs.knownTargets)-1])
	cs.knownTargets[0] = tidx
}

func (cs *codecState) putBranchTarget(e *acEncoder, brType, curIdx, targetIdx int) {
	prev := e.tag
	e.setTag("delta")
	if len(cs.knownTargets) > 0 {
		found := -1
		for i, t := range cs.knownTargets {
			if t == targetIdx {
				found = i
				break
			}
		}
		e.putAdaptBit(found >= 0, &cs.pKnownTgt[brType], 3)
		if found >= 0 {
			putMRUIndex(e, found, len(cs.knownTargets))
			cs.recordTarget(targetIdx)
			if brType == 3 {
				cs.lastDstReg = 0
			}
			e.tag = prev
			return
		}
	}

	delta := targetIdx - curIdx
	isFwd := delta >= 0
	if curIdx > 0 {
		e.putAdaptBit(isFwd, &cs.pFwd[brType], 4)
	}
	var mag uint32
	ctx := 0
	if isFwd {
		mag = uint32(delta)
	} else {
		mag = uint32(-delta)
		ctx = 1
	}
	var arr, glob []float64
	if cs.st != nil {
		arr = cs.st.DeltaClass[ctx][:]
		glob = cs.st.DeltaGlob[:]
	}
	isSelf := mag == 0
	e.putBit(isSelf, 1)
	if !isSelf {
		m1 := mag - 1
		limit := uint32((1 << (deltaNumClass - 5)) - 1)
		if isFwd {
			inLim := m1 <= limit
			e.putBit(inLim, 4095)
			if inLim {
				putU32Bounded(e, m1, limit, cs.m.DeltaClassCDF[0][:], arr, glob)
			} else {
				putU32Ctx(e, cs.m, cs.st, intCtxLen, m1, 0xFFFFFFFF)
			}
		} else {
			maxM1 := uint32(curIdx - 1)
			if maxM1 > limit {
				putU32Ctx(e, cs.m, cs.st, intCtxLen, m1, maxM1)
			} else {
				putU32Bounded(e, m1, maxM1, cs.m.DeltaClassCDF[1][:], arr, glob)
			}
		}
	}
	cs.recordTarget(targetIdx)
	if brType == 3 {
		cs.lastDstReg = 0
	}
	e.tag = prev
}

func (cs *codecState) getBranchTarget(d *acDecoder, brType, curIdx int) int {
	if len(cs.knownTargets) > 0 && d.getAdaptBit(&cs.pKnownTgt[brType], 3) {
		idx := getMRUIndex(d, len(cs.knownTargets))
		t := cs.knownTargets[idx]
		cs.recordTarget(t)
		if brType == 3 {
			cs.lastDstReg = 0
		}
		return t
	}

	isFwd := true
	if curIdx > 0 {
		isFwd = d.getAdaptBit(&cs.pFwd[brType], 4)
	}
	var mag uint32
	if !d.getBit(1) {
		limit := uint32((1 << (deltaNumClass - 5)) - 1)
		if isFwd {
			if d.getBit(4095) {
				mag = getU32Bounded(d, limit, cs.m.DeltaClassCDF[0][:]) + 1
			} else {
				mag = getU32Ctx(d, cs.m, intCtxLen, 0xFFFFFFFF) + 1
			}
		} else {
			maxM1 := uint32(curIdx - 1)
			if maxM1 > limit {
				mag = getU32Ctx(d, cs.m, intCtxLen, maxM1) + 1
			} else {
				mag = getU32Bounded(d, maxM1, cs.m.DeltaClassCDF[1][:]) + 1
			}
		}
	}
	var targetIdx int
	if isFwd {
		targetIdx = curIdx + int(mag)
	} else {
		targetIdx = curIdx - int(mag)
	}
	cs.recordTarget(targetIdx)
	if brType == 3 {
		cs.lastDstReg = 0
	}
	return targetIdx
}

// ---------------- Shared Full 10-Mode Memory Operand Codec (Context-Conditioned) ----------------

func (cs *codecState) putMemOp(e *acEncoder, ctx int, mo memOp) {
	prev := e.tag
	e.setTag("memop.mode")
	if cs.st != nil {
		cs.st.MemModeCtx[ctx][mo.mode]++
		cs.st.MemModeGlob[mo.mode]++
	}
	e.putCDF(int(mo.mode), cs.m.MemModeCDF[ctx][:])
	switch mo.mode {
	case 0:
		cs.putEbpDisp(e, mo.disp8)
	case 1:
		cs.putEspDisp(e, mo.disp8)
	case 2:
		cs.putImmOrReloc(e, mo.disp32, 3950)
	case 3:
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.reg), -1)
	case 4:
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.reg), -1)
		cs.putImm8(e, mo.disp8)
	case 5:
		e.setTag("memop.sib")
		e.putUniform(uint32(mo.ss), 4)
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.reg), 4)
		cs.putImmOrReloc(e, mo.disp32, 3950)
	case 6:
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.reg), -1)
		cs.putImmOrReloc(e, mo.disp32, 3400)
	case 7:
		e.setTag("memop.sib")
		e.putUniform(uint32(mo.ss), 4)
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.reg), 5)
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.idxReg), 4)
	case 8:
		e.setTag("memop.sib")
		e.putUniform(uint32(mo.ss), 4)
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.reg), -1)
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.idxReg), 4)
		cs.putImm8(e, mo.disp8)
	case 9:
		e.setTag("memop.sib")
		e.putUniform(uint32(mo.ss), 4)
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.reg), -1)
		cs.putRegNoUpdate(e, regCtxMemBase, int(mo.idxReg), 4)
		cs.putImmOrReloc(e, mo.disp32, 2400)
	}
	e.tag = prev
}

func (cs *codecState) getMemOp(d *acDecoder, ctx int) memOp {
	var mo memOp
	mo.mode = uint8(d.getCDF(cs.m.MemModeCDF[ctx][:]))
	switch mo.mode {
	case 0:
		mo.disp8 = cs.getEbpDisp(d)
	case 1:
		mo.disp8 = cs.getEspDisp(d)
	case 2:
		mo.disp32 = cs.getImmOrReloc(d, 3950)
	case 3:
		mo.reg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, -1))
	case 4:
		mo.reg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, -1))
		mo.disp8 = cs.getImm8(d)
	case 5:
		mo.ss = uint8(d.getUniform(4))
		mo.reg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, 4))
		mo.disp32 = cs.getImmOrReloc(d, 3950)
	case 6:
		mo.reg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, -1))
		mo.disp32 = cs.getImmOrReloc(d, 3400)
	case 7:
		mo.ss = uint8(d.getUniform(4))
		mo.reg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, 5))
		mo.idxReg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, 4))
	case 8:
		mo.ss = uint8(d.getUniform(4))
		mo.reg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, -1))
		mo.idxReg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, 4))
		mo.disp8 = cs.getImm8(d)
	case 9:
		mo.ss = uint8(d.getUniform(4))
		mo.reg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, -1))
		mo.idxReg = uint8(cs.getRegNoUpdate(d, regCtxMemBase, 4))
		mo.disp32 = cs.getImmOrReloc(d, 2400)
	}
	return mo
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
	if mod == 2 && rm != 4 && len(p) >= 5 && (!relHere || relOff == 1 || relOff >= 5) {
		var d32 immOrReloc
		if relHere && relOff == 1 {
			d32 = fillRelocTarget(prog, sm, rel)
		} else {
			d32.lit = binary.LittleEndian.Uint32(p[1:5])
		}
		return memOp{mode: 6, reg: rm, disp32: d32, byteLen: 5}, true
	}
	if mod == 0 && rm == 4 && len(p) >= 2 && (p[1]&7) != 5 && ((p[1]>>3)&7) != 4 && (!relHere || relOff >= 2) {
		return memOp{mode: 7, ss: (p[1] >> 6) & 3, reg: p[1] & 7, idxReg: (p[1] >> 3) & 7, byteLen: 2}, true
	}
	if mod == 1 && rm == 4 && len(p) >= 3 && ((p[1]>>3)&7) != 4 && (!relHere || relOff >= 3) {
		return memOp{mode: 8, ss: (p[1] >> 6) & 3, reg: p[1] & 7, idxReg: (p[1] >> 3) & 7, disp8: int8(p[2]), byteLen: 3}, true
	}
	if mod == 2 && rm == 4 && len(p) >= 6 && ((p[1]>>3)&7) != 4 && (!relHere || relOff == 2 || relOff >= 6) {
		var d32 immOrReloc
		if relHere && relOff == 2 {
			d32 = fillRelocTarget(prog, sm, rel)
		} else {
			d32.lit = binary.LittleEndian.Uint32(p[2:6])
		}
		return memOp{mode: 9, ss: (p[1] >> 6) & 3, reg: p[1] & 7, idxReg: (p[1] >> 3) & 7, disp32: d32, byteLen: 6}, true
	}
	return memOp{}, false
}

func emitMemOpBytes(dst *[]byte, regField int, mo memOp) (bool, int, immOrReloc) {
	rf := byte((regField & 7) << 3)
	switch mo.mode {
	case 0:
		*dst = append(*dst, 0x45|rf, byte(mo.disp8))
		return false, 0, immOrReloc{}
	case 1:
		if mo.disp8 == 0 {
			*dst = append(*dst, 0x04|rf, 0x24)
		} else {
			*dst = append(*dst, 0x44|rf, 0x24, byte(mo.disp8))
		}
		return false, 0, immOrReloc{}
	case 2:
		*dst = append(*dst, 0x05|rf)
		if mo.disp32.isReloc {
			*dst = binary.LittleEndian.AppendUint32(*dst, 0)
			return true, 1, mo.disp32
		}
		*dst = binary.LittleEndian.AppendUint32(*dst, mo.disp32.lit)
		return false, 0, immOrReloc{}
	case 3:
		*dst = append(*dst, rf|(mo.reg&7))
		return false, 0, immOrReloc{}
	case 4:
		*dst = append(*dst, 0x40|rf|(mo.reg&7), byte(mo.disp8))
		return false, 0, immOrReloc{}
	case 5:
		sib := (mo.ss << 6) | ((mo.reg & 7) << 3) | 5
		*dst = append(*dst, 0x04|rf, sib)
		if mo.disp32.isReloc {
			*dst = binary.LittleEndian.AppendUint32(*dst, 0)
			return true, 2, mo.disp32
		}
		*dst = binary.LittleEndian.AppendUint32(*dst, mo.disp32.lit)
		return false, 0, immOrReloc{}
	case 6:
		*dst = append(*dst, 0x80|rf|(mo.reg&7))
		if mo.disp32.isReloc {
			*dst = binary.LittleEndian.AppendUint32(*dst, 0)
			return true, 1, mo.disp32
		}
		*dst = binary.LittleEndian.AppendUint32(*dst, mo.disp32.lit)
		return false, 0, immOrReloc{}
	case 7:
		sib := (mo.ss << 6) | ((mo.idxReg & 7) << 3) | (mo.reg & 7)
		*dst = append(*dst, 0x04|rf, sib)
		return false, 0, immOrReloc{}
	case 8:
		sib := (mo.ss << 6) | ((mo.idxReg & 7) << 3) | (mo.reg & 7)
		*dst = append(*dst, 0x44|rf, sib, byte(mo.disp8))
		return false, 0, immOrReloc{}
	case 9:
		sib := (mo.ss << 6) | ((mo.idxReg & 7) << 3) | (mo.reg & 7)
		*dst = append(*dst, 0x84|rf, sib)
		if mo.disp32.isReloc {
			*dst = binary.LittleEndian.AppendUint32(*dst, 0)
			return true, 2, mo.disp32
		}
		*dst = binary.LittleEndian.AppendUint32(*dst, mo.disp32.lit)
		return false, 0, immOrReloc{}
	}
	return false, 0, immOrReloc{}
}

// ---------------- Shared Exact-Instruction MRU Cache ----------------

func (cs *codecState) findCachedInsn(ci cachedInsn) int {
	for i, x := range cs.insnMRU {
		if x.equal(ci) {
			return i
		}
	}
	return -1
}

func (cs *codecState) recordCachedInsn(ci cachedInsn) {
	if len(ci.bytes) <= 1 && !ci.hasReloc {
		return
	}
	for i, x := range cs.insnMRU {
		if x.equal(ci) {
			copy(cs.insnMRU[1:i+1], cs.insnMRU[0:i])
			cs.insnMRU[0] = ci
			return
		}
	}
	if len(cs.insnMRU) < 32 {
		cs.insnMRU = append(cs.insnMRU, cachedInsn{})
	}
	copy(cs.insnMRU[1:], cs.insnMRU[0:len(cs.insnMRU)-1])
	cs.insnMRU[0] = ci
}
