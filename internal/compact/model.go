package compact

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	visNumOps      = 64
	visNumBuckets  = 13
	regCtxCount    = 10
	intCtxCount    = 8
	intNumClasses  = 37 // 0..7 exact, 8..36 => bit-lengths 3..31 (covers full uint32!)
	deltaCtxCount  = 2  // 0=forward, 1=backward
	deltaNumClass  = 20
	stdSymCount    = 64
	stdFmtCount    = 16
	fmtTailCount   = 25 // 0=escape/literal, 1..24=universal C printf/scanf tails after '%'
	memModeCount   = 10
	textFineCtx    = 48 // exact prevChar buckets backed off to 12 coarse buckets
	textCoarseCtx  = 12
	binCtxCount    = 8
	secModeCount   = 4
	sseTblCount    = 27
	x87TblCount    = 5
	unaryMemCount  = 10
	misc1ByteCount = 19
	aluCtxCount    = 3  // 0=imm8, 1=imm32, 2=reg/mem
	ccCtxCount     = 3  // 0=after test/inc/dec, 1=after cmp, 2=general jcc/setcc/cmovcc
	memCtxCount    = 4  // 0=mov, 1=alu/cmp, 2=lea/movzx/byte, 3=x87/sse/unary/imul
	subBitCount    = 14 // learned opcode sub-flag probabilities
	charSymCount   = 40
	hdrBitCount    = 13
)

const (
	intCtxImm32   = 0
	intCtxImm8    = 1
	intCtxEspAdj  = 2
	intCtxEbpDisp = 3
	intCtxEspDisp = 4
	intCtxLen     = 5
	intCtxSmall   = 6
	intCtxDataInt = 7
)

const (
	regCtxPushPop  = 0
	regCtxIncDec   = 1
	regCtxMovI32   = 2
	regCtxMovDst   = 3
	regCtxMovSrc   = 4
	regCtxAluDst   = 5
	regCtxZeroTest = 6
	regCtxMemBase  = 7
	regCtxPartner  = 8
	regCtxByte     = 9
)

var stdSyms = [stdSymCount]string{
	"printf", "puts", "scanf", "main",
	"logf", "log2f", "expf", "sqrtf",
	"getchar", "putchar", "fgets", "fflush",
	"stdin", "stdout", "calloc", "malloc",
	"realloc", "free", "memcpy", "memset",
	"strlen", "strcpy", "strcmp", "atoi",
	"exit", "sinf", "cosf", "powf",
	"fabsf", "sqrt", "log", "exp",
	"_start", "_exit", "stderr", "fprintf",
	"fscanf", "sprintf", "sscanf", "fputs",
	"fopen", "fclose", "fread", "fwrite",
	"memmove", "memcmp", "strncpy", "strncmp",
	"strcat", "strchr", "atol", "strtol",
	"qsort", "abs", "rand", "srand",
	"sin", "cos", "tan", "pow",
	"log2", "fabs", "read", "write",
}

var stdFmtStrings = [stdFmtCount]string{
	"%d\n\x00", "%u\n\x00", "%ld\n\x00", "%lu\n\x00",
	"%lld\n\x00", "%llu\n\x00", "%s\n\x00", "%c\n\x00",
	"%x\n\x00", "0x%08x\n\x00", "%d\x00", "%ld\x00",
	"%lld\x00", "%d %d\n\x00", "%ld %ld\x00", "%g\n\x00",
}

var fmtTails = [fmtTailCount]string{
	"", // 0 = escape
	"lld\n", "llu\n", "08x\n",
	"ld\n", "lu\n",
	"d\n", "u\n", "s\n", "g\n", "c\n", "x\n",
	"lld\x00", "llu\x00", "ld\x00", "d\x00", "s\x00",
	"lld", "llu", "ld", "lu", "hu", "d", "u", "s",
}

// visCtxBucket groups VIS opcodes into 13 coarse semantic buckets used as the
// middle level of our 3-level hierarchical Dirichlet backoff (exact prevOp -> bucket -> global).
func visCtxBucket(op int) int {
	if op < 0 || op >= visNumOps {
		return 0
	}
	var m = [visNumOps]uint8{
		1, 0, 0, 0, 0, // 0..4: Prologue, Epilogue, RetZero, LeaveRetZero, ExitSys
		2, 3, 4, 5, 5, // 5..9: CallCleanup, MovI32R, MovRR, MovEbpR, MovAbsR
		6, 6, 6, 6, 7, // 10..14: PushR, PushI8, PushI32, PushAbs, PopR
		5, 8, 9, 9, 9, // 15..19: MovRAbs, Call, Jmp, Jcc, Loop
		0, 0, 10, 1, 2, // 20..24: Ret, Int80, ZeroReg, SubEspI8, AddEspI8
		10, 10, 10, 10, 10, // 25..29: AluI8R, AluI32R, AluRR, AluAbsR, IncDecR
		10, 5, 5, 5, 10, // 30..34: UnaryShiftR, MovMemR, MovRMem, MovI32Mem, AluIMem
		10, 5, 11, 11, 11, // 35..39: AluMem, LeaMemR, X87Mem, SSEOp, Raw
		1, 2, 8, 9, 9, // 40..44: PrologSub, PushI32CallCleanup, PushI32Call, CmpI8RJcc, TestSelfJcc
		9, 5, 10, 11, 11, // 45..49: IncDecJcc, MovzxSx, Imul, ByteOp, MiscShort
		2, 8, 11, 10, 10, // 50..54: PushRPushI32CallCleanup, PushRPushI32Call, Copy, UnaryMem, TestRR
		11, 2, 2, 9, 9, // 55..59: BitMisc, Push2I32CallCleanup, PushAbsPushI32CallCleanup, CmpRRJcc, CmpMemRJcc
		0, 11, 6, 12, // 60..63: PopRetZero, Repeat1, PushCalleeSave, EOF (bucket 12 = START-of-text!)
	}
	return int(m[op])
}

func isLowerVowel(b byte) bool {
	return b == 'a' || b == 'e' || b == 'i' || b == 'o' || b == 'u'
}

// textFineBucket maps (prev, prev2) into 48 fine-grained order-1 character contexts.
// 0..25: exact lowercase 'a'..'z'
// 26: NUL / start, 27: ' ', 28: '\n', 29: '%', 30: '=', 31: ',', 32: '.', 33: ':',
// 34: '(', 35: ')', 36: '<', 37: '>', 38: '-', 39: '/', 40: '0', 41: '1'..'9',
// 42: 'A'..'Z', 43: 0xC3 (UTF8), 44: 0xC4 (UTF8), 45: 0xC8 (UTF8), 46: other UTF8 lead, 47: other
func textFineBucket(prev, prev2 byte) int {
	if prev >= 'a' && prev <= 'z' {
		return int(prev - 'a')
	}
	switch {
	case prev == 0:
		return 26
	case prev == ' ':
		return 27
	case prev == '\n':
		return 28
	case prev == '%':
		return 29
	case prev == '=':
		return 30
	case prev == ',':
		return 31
	case prev == '.' || prev == '!' || prev == '?':
		return 32
	case prev == ':':
		return 33
	case prev == '(':
		return 34
	case prev == ')':
		return 35
	case prev == '<':
		return 36
	case prev == '>':
		return 37
	case prev == '-':
		return 38
	case prev == '/':
		return 39
	case prev == '0':
		return 40
	case prev >= '1' && prev <= '9':
		return 41
	case prev >= 'A' && prev <= 'Z':
		return 42
	case prev == 0xC3:
		return 43
	case prev == 0xC4:
		return 44
	case prev == 0xC8:
		return 45
	case prev >= 0xC0 && prev <= 0xDF:
		return 46
	default:
		_ = prev2
		return 47
	}
}

// textFineToCoarse maps each of the 48 fine text contexts to one of 12 coarse backoff buckets.
func textFineToCoarse(fine int) int {
	if fine < 26 {
		b := byte('a' + fine)
		if isLowerVowel(b) {
			return 4
		}
		return 5
	}
	switch fine {
	case 26:
		return 0 // NUL / start
	case 29:
		return 1 // '%'
	case 28:
		return 2 // '\n'
	case 27:
		return 3 // ' '
	case 42:
		return 6 // 'A'..'Z'
	case 40, 41:
		return 7 // '0'..'9'
	case 30, 31, 33:
		return 8 // '=' ',' ':'
	case 32:
		return 9 // '.' '!' '?'
	case 43, 44, 45, 46:
		return 10 // UTF-8 lead
	default:
		return 11 // other punct / bytes
	}
}

func binCtxBucket(prev byte, pos int) int {
	lane := pos & 3
	if prev == 0x00 {
		return lane
	}
	return 4 + lane
}

func isAsciiTextByte(b byte) bool {
	return b == 0 || b == '\n' || b == '\t' || b == '\r' || (b >= 0x20 && b <= 0x7E)
}

// Model holds all normalized 12-bit arithmetic-coding cumulative frequency tables.
type Model struct {
	OpCDF         [visNumOps][visNumOps + 1]uint16
	RegCDF        [regCtxCount][9]uint16
	XmmRegCDF     [9]uint16
	AluCDF        [aluCtxCount][9]uint16
	CCCDF         [ccCtxCount][17]uint16
	IntClassCDF   [intCtxCount][intNumClasses + 1]uint16
	DeltaClassCDF [deltaCtxCount][deltaNumClass + 1]uint16
	StdSymCDF     [stdSymCount + 2]uint16
	StdFmtCDF     [stdFmtCount + 1]uint16
	FmtTailCDF    [fmtTailCount + 1]uint16
	MemModeCDF    [memCtxCount][memModeCount + 1]uint16
	RelocKindCDF  [6]uint16
	TextCDF       [textFineCtx][257]uint16
	BinCDF        [binCtxCount][257]uint16
	SecModeCDF    [2][secModeCount + 1]uint16 // 0=rodata, 1=data
	RawByteCDF    [257]uint16
	RawLenCDF     [16]uint16
	CharSymCDF    [charSymCount + 1]uint16

	SSECDF       [sseTblCount + 1]uint16
	X87CDF       [x87TblCount + 1]uint16
	ByteOpCDF    [7]uint16
	ImulCDF      [4]uint16
	MiscCDF      [5]uint16
	Misc1ByteCDF [misc1ByteCount + 1]uint16
	UnaryMemCDF  [unaryMemCount + 1]uint16
	UnaryRegCDF  [7]uint16
	ShiftOpCDF   [9]uint16
	MovzxCDF     [5]uint16
	BitMiscCDF   [6]uint16

	HdrBitProb [hdrBitCount]uint16
	SubBitProb [subBitCount]uint16
}

// Stats accumulates raw token frequency counts during model training.
type Stats struct {
	OpPair        [visNumOps][visNumOps]float64
	OpBucket      [visNumBuckets][visNumOps]float64
	OpGlobal      [visNumOps]float64
	RegCtx        [regCtxCount][8]float64
	RegGlobal     [8]float64
	XmmReg        [8]float64
	AluCtx        [aluCtxCount][8]float64
	AluGlobal     [8]float64
	CCCtx         [ccCtxCount][16]float64
	CCGlobal      [16]float64
	IntClass      [intCtxCount][intNumClasses]float64
	IntClassGlob  [intNumClasses]float64
	DeltaClass    [deltaCtxCount][deltaNumClass]float64
	DeltaGlob     [deltaNumClass]float64
	StdSym        [stdSymCount + 1]float64
	StdFmt        [stdFmtCount]float64
	FmtTail       [fmtTailCount]float64
	MemModeCtx    [memCtxCount][memModeCount]float64
	MemModeGlob   [memModeCount]float64
	RelocKind     [5]float64
	TextFine      [textFineCtx][256]float64
	TextCoarse    [textCoarseCtx][256]float64
	TextGlob      [256]float64
	BinCtx        [binCtxCount][256]float64
	BinGlob       [256]float64
	SecMode       [2][secModeCount]float64
	RawByte       [256]float64
	RawLen        [15]float64
	CharSym       [charSymCount]float64
	SSE           [sseTblCount]float64
	X87           [x87TblCount]float64
	ByteOp        [6]float64
	Imul          [3]float64
	Misc          [4]float64
	Misc1Byte     [misc1ByteCount]float64
	UnaryMem      [unaryMemCount]float64
	UnaryReg      [6]float64
	ShiftOp       [8]float64
	Movzx         [4]float64
	BitMisc       [5]float64
	HdrBitTrue    [hdrBitCount]float64
	HdrBitTotal   [hdrBitCount]float64
	SubBitTrue    [subBitCount]float64
	SubBitTotal   [subBitCount]float64
}

// AddWeighted merges another Stats struct scaled by weight w into st.
func (st *Stats) AddWeighted(other *Stats, w float64) {
	if w == 0 {
		return
	}
	add1 := func(dst, src []float64) {
		for i := range dst {
			dst[i] += w * src[i]
		}
	}
	for c := range st.OpPair {
		add1(st.OpPair[c][:], other.OpPair[c][:])
	}
	for c := range st.OpBucket {
		add1(st.OpBucket[c][:], other.OpBucket[c][:])
	}
	add1(st.OpGlobal[:], other.OpGlobal[:])
	for c := range st.RegCtx {
		add1(st.RegCtx[c][:], other.RegCtx[c][:])
	}
	add1(st.RegGlobal[:], other.RegGlobal[:])
	add1(st.XmmReg[:], other.XmmReg[:])
	for c := range st.AluCtx {
		add1(st.AluCtx[c][:], other.AluCtx[c][:])
	}
	add1(st.AluGlobal[:], other.AluGlobal[:])
	for c := range st.CCCtx {
		add1(st.CCCtx[c][:], other.CCCtx[c][:])
	}
	add1(st.CCGlobal[:], other.CCGlobal[:])
	for c := range st.IntClass {
		add1(st.IntClass[c][:], other.IntClass[c][:])
	}
	add1(st.IntClassGlob[:], other.IntClassGlob[:])
	for c := range st.DeltaClass {
		add1(st.DeltaClass[c][:], other.DeltaClass[c][:])
	}
	add1(st.DeltaGlob[:], other.DeltaGlob[:])
	add1(st.StdSym[:], other.StdSym[:])
	add1(st.StdFmt[:], other.StdFmt[:])
	add1(st.FmtTail[:], other.FmtTail[:])
	for c := range st.MemModeCtx {
		add1(st.MemModeCtx[c][:], other.MemModeCtx[c][:])
	}
	add1(st.MemModeGlob[:], other.MemModeGlob[:])
	add1(st.RelocKind[:], other.RelocKind[:])
	for c := range st.TextFine {
		add1(st.TextFine[c][:], other.TextFine[c][:])
	}
	for c := range st.TextCoarse {
		add1(st.TextCoarse[c][:], other.TextCoarse[c][:])
	}
	add1(st.TextGlob[:], other.TextGlob[:])
	for c := range st.BinCtx {
		add1(st.BinCtx[c][:], other.BinCtx[c][:])
	}
	add1(st.BinGlob[:], other.BinGlob[:])
	for c := range st.SecMode {
		add1(st.SecMode[c][:], other.SecMode[c][:])
	}
	add1(st.RawByte[:], other.RawByte[:])
	add1(st.RawLen[:], other.RawLen[:])
	add1(st.CharSym[:], other.CharSym[:])
	add1(st.SSE[:], other.SSE[:])
	add1(st.X87[:], other.X87[:])
	add1(st.ByteOp[:], other.ByteOp[:])
	add1(st.Imul[:], other.Imul[:])
	add1(st.Misc[:], other.Misc[:])
	add1(st.Misc1Byte[:], other.Misc1Byte[:])
	add1(st.UnaryMem[:], other.UnaryMem[:])
	add1(st.UnaryReg[:], other.UnaryReg[:])
	add1(st.ShiftOp[:], other.ShiftOp[:])
	add1(st.Movzx[:], other.Movzx[:])
	add1(st.BitMisc[:], other.BitMisc[:])
	add1(st.HdrBitTrue[:], other.HdrBitTrue[:])
	add1(st.HdrBitTotal[:], other.HdrBitTotal[:])
	add1(st.SubBitTrue[:], other.SubBitTrue[:])
	add1(st.SubBitTotal[:], other.SubBitTotal[:])
}

func buildCDF(weights []float64, dst []uint16) {
	n := len(weights)
	total := 0.0
	for _, w := range weights {
		total += w
	}
	if total <= 0 {
		total = 1.0
	}
	freqs := make([]int, n)
	sum := 0
	for i, w := range weights {
		f := int(math.Round(w * acScale / total))
		if f < 1 {
			f = 1
		}
		freqs[i] = f
		sum += f
	}
	for sum > acScale {
		best := 0
		for i := 1; i < n; i++ {
			if freqs[i] > freqs[best] {
				best = i
			}
		}
		freqs[best]--
		sum--
	}
	for sum < acScale {
		best := 0
		for i := 1; i < n; i++ {
			if weights[i] > weights[best] {
				best = i
			}
		}
		freqs[best]++
		sum++
	}
	dst[0] = 0
	acc := 0
	for i, f := range freqs {
		acc += f
		dst[i+1] = uint16(acc)
	}
}

var (
	hpOpAlpha   = 1.0
	hpOpK0      = 45.0
	hpOpK1      = 18.0
	hpTxtBase   = 16.0
	hpTxtCoarse = 16.0
	hpTxtFine   = 60.0
	hpOpW0      = uint32(32)
	hpOpW1      = uint32(256)
	hpTxtW0     = uint32(16)
	hpTxtW1     = uint32(64)
	hpTxtW2     = uint32(128)
)

// BuildModel converts accumulated Stats into a 3-level hierarchically smoothed Model
// optimized for strong unseen generalization.
func (st *Stats) BuildModel() *Model {
	m := &Model{}

	addAlpha := func(in []float64, alpha float64, dst []uint16) {
		w := make([]float64, len(in))
		for i, v := range in {
			w[i] = v + alpha
		}
		buildCDF(w, dst)
	}

	// VIS Opcodes: 3-level hierarchical Dirichlet backoff:
	//   exact prevOp -> 12-bucket semantic class -> global prior
	totOp := 1e-9
	for _, v := range st.OpGlobal {
		totOp += v
	}
	var pGlobal [visNumOps]float64
	for o := 0; o < visNumOps; o++ {
		pGlobal[o] = (st.OpGlobal[o] + hpOpAlpha) / (totOp + hpOpAlpha*visNumOps)
	}
	var pBucket [visNumBuckets][visNumOps]float64
	for b := 0; b < visNumBuckets; b++ {
		totB := 0.0
		for o := 0; o < visNumOps; o++ {
			totB += st.OpBucket[b][o]
		}
		for o := 0; o < visNumOps; o++ {
			pBucket[b][o] = (st.OpBucket[b][o] + hpOpK0*pGlobal[o]) / (totB + hpOpK0)
		}
	}
	for p := 0; p < visNumOps; p++ {
		b := visCtxBucket(p)
		w := make([]float64, visNumOps)
		for o := 0; o < visNumOps; o++ {
			w[o] = st.OpPair[p][o] + hpOpK1*pBucket[b][o]
		}
		buildCDF(w, m.OpCDF[p][:])
	}

	// Registers: 10 semantic contexts shrunk toward global
	totReg := 1e-9
	for _, v := range st.RegGlobal {
		totReg += v
	}
	for c := 0; c < regCtxCount; c++ {
		w := make([]float64, 8)
		for r := 0; r < 8; r++ {
			w[r] = st.RegCtx[c][r] + 8.0*(st.RegGlobal[r]/totReg) + 0.25
		}
		buildCDF(w, m.RegCDF[c][:])
	}
	{
		var w [8]float64
		for r := 0; r < 8; r++ {
			w[r] = st.XmmReg[r] + 1.2/float64((r+1)*(r+1))
		}
		buildCDF(w[:], m.XmmRegCDF[:])
	}

	totAlu := 1e-9
	for _, v := range st.AluGlobal {
		totAlu += v
	}
	for c := 0; c < aluCtxCount; c++ {
		w := make([]float64, 8)
		for a := 0; a < 8; a++ {
			w[a] = st.AluCtx[c][a] + 5.0*(st.AluGlobal[a]/totAlu) + 0.35
		}
		buildCDF(w, m.AluCDF[c][:])
	}

	totCC := 1e-9
	for _, v := range st.CCGlobal {
		totCC += v
	}
	for c := 0; c < ccCtxCount; c++ {
		w := make([]float64, 16)
		for cc := 0; cc < 16; cc++ {
			w[cc] = st.CCCtx[c][cc] + 5.0*(st.CCGlobal[cc]/totCC) + 0.25
		}
		buildCDF(w, m.CCCDF[c][:])
	}

	// Integer classes: geometric decay prior
	totInt := 1e-9
	for _, v := range st.IntClassGlob {
		totInt += v
	}
	for c := 0; c < intCtxCount; c++ {
		w := make([]float64, intNumClasses)
		for k := 0; k < intNumClasses; k++ {
			prior := 0.35 / float64((k+1)*(k+1))
			w[k] = st.IntClass[c][k] + 3.5*(st.IntClassGlob[k]/totInt) + prior
		}
		buildCDF(w, m.IntClassCDF[c][:])
	}

	totDel := 1e-9
	for _, v := range st.DeltaGlob {
		totDel += v
	}
	for c := 0; c < deltaCtxCount; c++ {
		w := make([]float64, deltaNumClass)
		for k := 0; k < deltaNumClass; k++ {
			prior := 0.35 / float64((k+1)*(k+1))
			w[k] = st.DeltaClass[c][k] + 6.0*(st.DeltaGlob[k]/totDel) + prior
		}
		buildCDF(w, m.DeltaClassCDF[c][:])
	}

	addAlpha(st.StdSym[:], 0.2, m.StdSymCDF[:])
	addAlpha(st.StdFmt[:], 0.4, m.StdFmtCDF[:])
	addAlpha(st.FmtTail[:], 0.25, m.FmtTailCDF[:])
	totMem := 1e-9
	for _, v := range st.MemModeGlob {
		totMem += v
	}
	for c := 0; c < memCtxCount; c++ {
		w := make([]float64, memModeCount)
		for k := 0; k < memModeCount; k++ {
			w[k] = st.MemModeCtx[c][k] + 5.0*(st.MemModeGlob[k]/totMem) + 0.2
		}
		buildCDF(w, m.MemModeCDF[c][:])
	}
	addAlpha(st.RelocKind[:], 0.4, m.RelocKindCDF[:])

	// Universal Latin/English letter frequency prior for ASCII/UTF-8 text
	var letterPrior = [26]float64{
		8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.2, 0.8, 4.0, 2.4,
		6.7, 7.5, 1.9, 0.1, 6.0, 6.3, 9.1, 2.8, 1.0, 2.4, 0.2, 2.0, 0.1,
	}

	// Text bytes: 3-level hierarchical Dirichlet backoff:
	//   48 exact prevChar -> 12 coarse buckets -> global + universal ASCII/Latin prior
	var pTextBase [256]float64
	baseSum := 0.0
	for b := 0; b < 256; b++ {
		bb := byte(b)
		var v float64
		switch {
		case bb == ' ':
			v = 14.0
		case bb == 0 || bb == '\n':
			v = 5.0
		case bb >= 'a' && bb <= 'z':
			v = letterPrior[bb-'a']
		case bb >= 'A' && bb <= 'Z':
			v = 0.22 * letterPrior[bb-'A']
		case bb >= '0' && bb <= '9':
			v = 1.2
		case bb == '%' || bb == '=' || bb == ',' || bb == '.' || bb == ':':
			v = 2.0
		case isAsciiTextByte(bb):
			v = 0.35
		case (bb >= 0x80 && bb <= 0xBF) || (bb >= 0xC2 && bb <= 0xDF):
			v = 0.12
		default:
			v = 0.005
		}
		pTextBase[b] = v
		baseSum += v
	}
	for b := 0; b < 256; b++ {
		pTextBase[b] /= baseSum
	}

	totTxt := 0.0
	for _, v := range st.TextGlob {
		totTxt += v
	}
	var pTxtGlob [256]float64
	for b := 0; b < 256; b++ {
		pTxtGlob[b] = (st.TextGlob[b] + hpTxtBase*pTextBase[b]) / (totTxt + hpTxtBase)
	}
	var pTxtCoarse [textCoarseCtx][256]float64
	for c := 0; c < textCoarseCtx; c++ {
		totC := 0.0
		for b := 0; b < 256; b++ {
			totC += st.TextCoarse[c][b]
		}
		for b := 0; b < 256; b++ {
			pTxtCoarse[c][b] = (st.TextCoarse[c][b] + hpTxtCoarse*pTxtGlob[b]) / (totC + hpTxtCoarse)
		}
	}
	for f := 0; f < textFineCtx; f++ {
		c := textFineToCoarse(f)
		w := make([]float64, 256)
		for b := 0; b < 256; b++ {
			w[b] = st.TextFine[f][b] + hpTxtFine*pTxtCoarse[c][b]
		}
		buildCDF(w, m.TextCDF[f][:])
	}

	// Binary bytes: 0x00 / 0xFF prior + hierarchical backoff
	totBin := 1e-9
	for _, v := range st.BinGlob {
		totBin += v
	}
	for c := 0; c < binCtxCount; c++ {
		w := make([]float64, 256)
		for b := 0; b < 256; b++ {
			base := 0.02
			if b == 0x00 || b == 0xFF {
				base = 0.15
			} else if isAsciiTextByte(byte(b)) {
				base = 0.035
			}
			w[b] = st.BinCtx[c][b] + 10.0*(st.BinGlob[b]/totBin) + base
		}
		buildCDF(w, m.BinCDF[c][:])
	}

	addAlpha(st.SecMode[0][:], 0.4, m.SecModeCDF[0][:])
	addAlpha(st.SecMode[1][:], 0.4, m.SecModeCDF[1][:])
	addAlpha(st.RawByte[:], 0.15, m.RawByteCDF[:])
	addAlpha(st.RawLen[:], 0.4, m.RawLenCDF[:])

	{
		w := make([]float64, charSymCount)
		for i := 0; i < 26; i++ {
			w[i] = st.CharSym[i] + 0.35*letterPrior[i]
		}
		for i := 26; i < 36; i++ {
			w[i] = st.CharSym[i] + 0.3
		}
		w[36] = st.CharSym[36] + 1.5
		w[37] = st.CharSym[37] + 0.4
		w[38] = st.CharSym[38] + 0.4
		w[39] = st.CharSym[39] + 3.0
		buildCDF(w, m.CharSymCDF[:])
	}

	addAlpha(st.SSE[:], 0.4, m.SSECDF[:])
	addAlpha(st.X87[:], 0.4, m.X87CDF[:])
	addAlpha(st.ByteOp[:], 0.4, m.ByteOpCDF[:])
	addAlpha(st.Imul[:], 0.4, m.ImulCDF[:])
	addAlpha(st.Misc[:], 0.4, m.MiscCDF[:])
	addAlpha(st.Misc1Byte[:], 0.35, m.Misc1ByteCDF[:])
	addAlpha(st.UnaryMem[:], 0.4, m.UnaryMemCDF[:])
	addAlpha(st.UnaryReg[:], 0.4, m.UnaryRegCDF[:])
	addAlpha(st.ShiftOp[:], 0.4, m.ShiftOpCDF[:])
	addAlpha(st.Movzx[:], 0.4, m.MovzxCDF[:])
	addAlpha(st.BitMisc[:], 0.4, m.BitMiscCDF[:])

	for i := 0; i < hdrBitCount; i++ {
		p := (st.HdrBitTrue[i] + 0.5) / (st.HdrBitTotal[i] + 1.0)
		v := int(math.Round(p * acScale))
		if v < 32 {
			v = 32
		}
		if v > acScale-32 {
			v = acScale - 32
		}
		m.HdrBitProb[i] = uint16(v)
	}
	for i := 0; i < subBitCount; i++ {
		p := (st.SubBitTrue[i] + 0.5) / (st.SubBitTotal[i] + 1.0)
		v := int(math.Round(p * acScale))
		if v < 32 {
			v = 32
		}
		if v > acScale-32 {
			v = acScale - 32
		}
		m.SubBitProb[i] = uint16(v)
	}
	return m
}

// FormatModelGo renders a trained Model as a Go source file for model_default.go.
func FormatModelGo(m *Model) []byte {
	var b bytes.Buffer
	fmt.Fprintln(&b, "package compact")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "// DefaultModel holds the 3-level hierarchically smoothed 12-bit arithmetic-coding CDFs.")
	fmt.Fprintln(&b, "// Generated by `gophenc train`.")
	fmt.Fprintln(&b, "var DefaultModel = Model{")

	writeRow := func(arr []uint16) string {
		parts := make([]string, len(arr))
		for i, v := range arr {
			parts[i] = strconv.Itoa(int(v))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	write2D := func(name, typ string, rows int, getRow func(int) []uint16) {
		fmt.Fprintf(&b, "\t%s: %s{\n", name, typ)
		for i := 0; i < rows; i++ {
			fmt.Fprintf(&b, "\t\t%s,\n", writeRow(getRow(i)))
		}
		fmt.Fprintln(&b, "\t},")
	}

	write2D("OpCDF", "[visNumOps][visNumOps + 1]uint16", visNumOps, func(i int) []uint16 { return m.OpCDF[i][:] })
	write2D("RegCDF", "[regCtxCount][9]uint16", regCtxCount, func(i int) []uint16 { return m.RegCDF[i][:] })
	fmt.Fprintf(&b, "\tXmmRegCDF:    [9]uint16%s,\n", writeRow(m.XmmRegCDF[:]))
	write2D("AluCDF", "[aluCtxCount][9]uint16", aluCtxCount, func(i int) []uint16 { return m.AluCDF[i][:] })
	write2D("CCCDF", "[ccCtxCount][17]uint16", ccCtxCount, func(i int) []uint16 { return m.CCCDF[i][:] })
	write2D("IntClassCDF", "[intCtxCount][intNumClasses + 1]uint16", intCtxCount, func(i int) []uint16 { return m.IntClassCDF[i][:] })
	write2D("DeltaClassCDF", "[deltaCtxCount][deltaNumClass + 1]uint16", deltaCtxCount, func(i int) []uint16 { return m.DeltaClassCDF[i][:] })
	fmt.Fprintf(&b, "\tStdSymCDF:    [stdSymCount + 2]uint16%s,\n", writeRow(m.StdSymCDF[:]))
	fmt.Fprintf(&b, "\tStdFmtCDF:    [stdFmtCount + 1]uint16%s,\n", writeRow(m.StdFmtCDF[:]))
	fmt.Fprintf(&b, "\tFmtTailCDF:   [fmtTailCount + 1]uint16%s,\n", writeRow(m.FmtTailCDF[:]))
	write2D("MemModeCDF", "[memCtxCount][memModeCount + 1]uint16", memCtxCount, func(i int) []uint16 { return m.MemModeCDF[i][:] })
	fmt.Fprintf(&b, "\tRelocKindCDF: [6]uint16%s,\n", writeRow(m.RelocKindCDF[:]))
	write2D("TextCDF", "[textFineCtx][257]uint16", textFineCtx, func(i int) []uint16 { return m.TextCDF[i][:] })
	write2D("BinCDF", "[binCtxCount][257]uint16", binCtxCount, func(i int) []uint16 { return m.BinCDF[i][:] })
	write2D("SecModeCDF", "[2][secModeCount + 1]uint16", 2, func(i int) []uint16 { return m.SecModeCDF[i][:] })
	fmt.Fprintf(&b, "\tRawByteCDF:   [257]uint16%s,\n", writeRow(m.RawByteCDF[:]))
	fmt.Fprintf(&b, "\tRawLenCDF:    [16]uint16%s,\n", writeRow(m.RawLenCDF[:]))
	fmt.Fprintf(&b, "\tCharSymCDF:   [charSymCount + 1]uint16%s,\n", writeRow(m.CharSymCDF[:]))
	fmt.Fprintf(&b, "\tSSECDF:       [sseTblCount + 1]uint16%s,\n", writeRow(m.SSECDF[:]))
	fmt.Fprintf(&b, "\tX87CDF:       [x87TblCount + 1]uint16%s,\n", writeRow(m.X87CDF[:]))
	fmt.Fprintf(&b, "\tByteOpCDF:    [7]uint16%s,\n", writeRow(m.ByteOpCDF[:]))
	fmt.Fprintf(&b, "\tImulCDF:      [4]uint16%s,\n", writeRow(m.ImulCDF[:]))
	fmt.Fprintf(&b, "\tMiscCDF:      [5]uint16%s,\n", writeRow(m.MiscCDF[:]))
	fmt.Fprintf(&b, "\tMisc1ByteCDF: [misc1ByteCount + 1]uint16%s,\n", writeRow(m.Misc1ByteCDF[:]))
	fmt.Fprintf(&b, "\tUnaryMemCDF:  [unaryMemCount + 1]uint16%s,\n", writeRow(m.UnaryMemCDF[:]))
	fmt.Fprintf(&b, "\tUnaryRegCDF:  [7]uint16%s,\n", writeRow(m.UnaryRegCDF[:]))
	fmt.Fprintf(&b, "\tShiftOpCDF:   [9]uint16%s,\n", writeRow(m.ShiftOpCDF[:]))
	fmt.Fprintf(&b, "\tMovzxCDF:     [5]uint16%s,\n", writeRow(m.MovzxCDF[:]))
	fmt.Fprintf(&b, "\tBitMiscCDF:   [6]uint16%s,\n", writeRow(m.BitMiscCDF[:]))
	fmt.Fprintf(&b, "\tHdrBitProb:   [hdrBitCount]uint16%s,\n", writeRow(m.HdrBitProb[:]))
	fmt.Fprintf(&b, "\tSubBitProb:   [subBitCount]uint16%s,\n", writeRow(m.SubBitProb[:]))
	fmt.Fprintln(&b, "}")
	return b.Bytes()
}
