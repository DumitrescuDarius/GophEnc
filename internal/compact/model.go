package compact

import "math"

const (
	visNumOps      = 61
	visNumCtx      = 20
	regCtxCount    = 4
	intCtxCount    = 2
	stdSymCount    = 32
	rodataCtxCount = 8
	dataCtxCount   = 8
	memModeCount   = 6
)

// Standard C/POSIX/math symbols encoded as short IDs (0..31); unknown names use ID 32 + string.
var stdSyms = [stdSymCount]string{
	"printf", "puts", "scanf", "main",
	"logf", "log2f", "expf", "sqrtf",
	"getchar", "putchar", "fgets", "fflush",
	"stdin", "stdout", "calloc", "malloc",
	"realloc", "free", "memcpy", "memset",
	"strlen", "strcpy", "strcmp", "atoi",
	"exit", "sinf", "cosf", "powf",
	"fabsf", "sqrt", "log", "exp",
}

// visCtxBucket groups VIS opcodes into 20 Markov context buckets for order-1 coding.
func visCtxBucket(op int) int {
	if op < 0 || op >= visNumOps {
		return 0
	}
	var m = [visNumOps]uint8{
		0, 1, 2, 3, 4, 4, 4, // 0..6: macros
		5, 6, 7, 8, 9, 10, 10, // 7..13: MOVs
		11, 11, 11, 11, 11, // 14..18: PUSHs
		12, 12, // 19..20: POP_R, MOV_R_ABS
		13, 14, 14, 14, // 21..24: CALL, JMP, JCC, LOOP
		2, 2, 0, 0, // 25..28: RET, LEAVE, INT80, CLTD
		15, 15, 15, 15, 15, // 29..33: ZERO, TEST, SUB/ADD ESP, ALU_I8_R
		15, 15, 15, 15, 15, // 34..38: ALU, INC/DEC, UNARY/SHIFT
		7, 8, 9, 15, 15, // 39..43: MOV_MEM, MOV_I32_MEM, ALU_MEM
		7, 10, 10, 0, // 44..47: LEA, X87, SSE, RAW
		0, 16, 16, 17, 17, 17, // 48..53: PrologSub, PushI32CallCleanup, PushI32Call, CmpI8RJcc, TestSelfJcc, IncDecJcc
		18, 18, 19, 19, // 54..57: MovzxSx, Imul, ByteOp, MiscShort
		16, 16, 0, // 58..60: PushRPushI32CallCleanup, PushRPushI32Call, Copy (LZ77)
	}
	return int(m[op])
}

func rodataCtxBucket(prev byte) int {
	switch {
	case prev == 0:
		return 0
	case prev == '%':
		return 1
	case prev == ' ':
		return 2
	case prev >= 'a' && prev <= 'z':
		return 3
	case prev >= 'A' && prev <= 'Z':
		return 4
	case prev >= '0' && prev <= '9':
		return 5
	case prev < 128:
		return 6
	default:
		return 7
	}
}

func dataCtxBucket(prev byte, pos int) int {
	lane := pos & 3
	if prev == 0x00 {
		return lane // 0..3: after zero byte, per 32-bit word lane
	}
	return 4 + lane // 4..7: after non-zero byte, per 32-bit word lane
}

// Model holds all normalized 12-bit rANS cumulative frequency tables.
type Model struct {
	OpCDF         [visNumCtx][visNumOps + 1]uint16
	RegCDF        [regCtxCount][9]uint16
	AluCDF        [9]uint16
	CCCDF         [17]uint16
	IntClassCDF   [intCtxCount][19]uint16
	DeltaClassCDF [13]uint16
	StdSymCDF     [stdSymCount + 2]uint16
	MemModeCDF    [memModeCount + 1]uint16
	RodataCDF     [rodataCtxCount][257]uint16
	DataCDF       [dataCtxCount][257]uint16
	RawByteCDF    [257]uint16
}

// Stats accumulates raw token frequency counts during model training.
type Stats struct {
	OpCtx      [visNumCtx][visNumOps]float64
	OpGlobal   [visNumOps]float64
	RegCtx     [regCtxCount][8]float64
	RegGlobal  [8]float64
	Alu        [8]float64
	CC         [16]float64
	IntClass      [intCtxCount][18]float64
	IntClassGlob  [18]float64
	DeltaClass [12]float64
	StdSym     [stdSymCount + 1]float64
	MemMode    [memModeCount]float64
	RodataCtx  [rodataCtxCount][256]float64
	RodataGlob [256]float64
	DataCtx    [dataCtxCount][256]float64
	DataGlob   [256]float64
	RawByte    [256]float64
}

func buildCDF(weights []float64, dst []uint16) {
	n := len(weights)
	total := 0.0
	for _, w := range weights {
		total += w
	}
	freqs := make([]int, n)
	sum := 0
	for i, w := range weights {
		f := int(math.Round(w * ransM / total))
		if f < 1 {
			f = 1
		}
		freqs[i] = f
		sum += f
	}
	for sum > ransM {
		best := 0
		for i := 1; i < n; i++ {
			if freqs[i] > freqs[best] {
				best = i
			}
		}
		freqs[best]--
		sum--
	}
	for sum < ransM {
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

// BuildModel converts accumulated Stats into a smoothed Model using Laplace
// and hierarchical Dirichlet smoothing so unseen programs generalize cleanly.
func (st *Stats) BuildModel() *Model {
	m := &Model{}

	addAlpha := func(in []float64, alpha float64, dst []uint16) {
		w := make([]float64, len(in))
		for i, v := range in {
			w[i] = v + alpha
		}
		buildCDF(w, dst)
	}

	totOp := 1e-9
	for _, v := range st.OpGlobal {
		totOp += v
	}
	for c := 0; c < visNumCtx; c++ {
		w := make([]float64, visNumOps)
		for o := 0; o < visNumOps; o++ {
			w[o] = st.OpCtx[c][o] + 4.0*(st.OpGlobal[o]/totOp) + 0.25
		}
		buildCDF(w, m.OpCDF[c][:])
	}

	totRo := 1e-9
	for _, v := range st.RodataGlob {
		totRo += v
	}
	for c := 0; c < rodataCtxCount; c++ {
		w := make([]float64, 256)
		for b := 0; b < 256; b++ {
			w[b] = st.RodataCtx[c][b] + 8.0*(st.RodataGlob[b]/totRo) + 0.15
		}
		buildCDF(w, m.RodataCDF[c][:])
	}

	totDa := 1e-9
	for _, v := range st.DataGlob {
		totDa += v
	}
	for c := 0; c < dataCtxCount; c++ {
		w := make([]float64, 256)
		for b := 0; b < 256; b++ {
			w[b] = st.DataCtx[c][b] + 8.0*(st.DataGlob[b]/totDa) + 0.15
		}
		buildCDF(w, m.DataCDF[c][:])
	}

	totReg := 1e-9
	for _, v := range st.RegGlobal {
		totReg += v
	}
	for c := 0; c < regCtxCount; c++ {
		w := make([]float64, 8)
		for r := 0; r < 8; r++ {
			w[r] = st.RegCtx[c][r] + 4.0*(st.RegGlobal[r]/totReg) + 0.5
		}
		buildCDF(w, m.RegCDF[c][:])
	}

	addAlpha(st.Alu[:], 1.0, m.AluCDF[:])
	addAlpha(st.CC[:], 1.0, m.CCCDF[:])
	totInt := 1e-9
	for _, v := range st.IntClassGlob {
		totInt += v
	}
	for c := 0; c < intCtxCount; c++ {
		w := make([]float64, 18)
		for k := 0; k < 18; k++ {
			w[k] = st.IntClass[c][k] + 4.0*(st.IntClassGlob[k]/totInt) + 0.25
		}
		buildCDF(w, m.IntClassCDF[c][:])
	}
	addAlpha(st.DeltaClass[:], 0.5, m.DeltaClassCDF[:])
	addAlpha(st.StdSym[:], 0.5, m.StdSymCDF[:])
	addAlpha(st.MemMode[:], 0.5, m.MemModeCDF[:])
	addAlpha(st.RawByte[:], 0.25, m.RawByteCDF[:])
	return m
}
