// Package compact implements a compact machine-code format using a Virtual
// Instruction Set (VIS), Order-1 context-conditioned 32-bit rANS entropy coding,
// and in-file LZ77 for .rodata/.data sections.
package compact

const (
	ransProbBits = 12
	ransM        = 1 << ransProbBits // 4096
	ransL        = 1 << 16           // 24-bit final state (3-byte flush instead of 4-byte)
)

type ransSym struct {
	start uint16
	freq  uint16
}

// ransEncoder buffers (start, freq) symbols in encode order and flushes them
// in reverse (LIFO) order as required by Asymmetric Numeral Systems.
type ransEncoder struct {
	syms []ransSym
}

func (e *ransEncoder) put(start, freq uint16) {
	e.syms = append(e.syms, ransSym{start: start, freq: freq})
}

// putBit encodes a binary symbol with P(1) = prob1 / ransM.
func (e *ransEncoder) putBit(bit bool, prob1 uint16) {
	if bit {
		e.put(uint16(ransM-prob1), prob1)
	} else {
		e.put(0, uint16(ransM-prob1))
	}
}

// putUniform encodes val in [0, n) uniformly (n <= ransM).
func (e *ransEncoder) putUniform(val, n uint32) {
	start := (val * ransM) / n
	end := ((val + 1) * ransM) / n
	e.put(uint16(start), uint16(end-start))
}

// putCDF encodes sym using a cumulative frequency table cdf[0..N] with cdf[N] == ransM.
func (e *ransEncoder) putCDF(sym int, cdf []uint16) {
	e.put(cdf[sym], cdf[sym+1]-cdf[sym])
}

// finish flushes all buffered symbols into a compact byte slice.
func (e *ransEncoder) finish() []byte {
	var rev []byte
	x := uint32(ransL)

	for i := len(e.syms) - 1; i >= 0; i-- {
		start := uint32(e.syms[i].start)
		freq := uint32(e.syms[i].freq)
		xMax := ((uint32(ransL) >> ransProbBits) << 8) * freq
		for x >= xMax {
			rev = append(rev, byte(x&0xFF))
			x >>= 8
		}
		x = ((x / freq) << ransProbBits) + (x % freq) + start
	}

	// Flush 24-bit final state (reversed to big-endian at stream head)
	rev = append(rev, byte(x), byte(x>>8), byte(x>>16))

	out := make([]byte, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return out
}

// ransDecoder decodes symbols from a byte slice produced by ransEncoder.
type ransDecoder struct {
	data []byte
	pos  int
	x    uint32
}

func newRansDecoder(data []byte) (*ransDecoder, bool) {
	if len(data) < 3 {
		return nil, false
	}
	x := (uint32(data[0]) << 16) | (uint32(data[1]) << 8) | uint32(data[2])
	return &ransDecoder{data: data, pos: 3, x: x}, true
}

func (d *ransDecoder) renorm() {
	for d.x < ransL && d.pos < len(d.data) {
		d.x = (d.x << 8) | uint32(d.data[d.pos])
		d.pos++
	}
}

func (d *ransDecoder) advance(start, freq uint32) {
	d.x = freq*(d.x>>ransProbBits) + (d.x & (ransM - 1)) - start
	d.renorm()
}

func (d *ransDecoder) getBit(prob1 uint16) bool {
	slot := d.x & (ransM - 1)
	thresh := uint32(ransM - prob1)
	if slot >= thresh {
		d.advance(thresh, uint32(prob1))
		return true
	}
	d.advance(0, thresh)
	return false
}

func (d *ransDecoder) getUniform(n uint32) uint32 {
	slot := d.x & (ransM - 1)
	// Find val such that (val*ransM)/n <= slot < ((val+1)*ransM)/n
	val := ((slot+1)*n - 1) / ransM
	start := (val * ransM) / n
	end := ((val + 1) * ransM) / n
	d.advance(start, end-start)
	return val
}

func (d *ransDecoder) getCDF(cdf []uint16) int {
	slot := uint16(d.x & (ransM - 1))
	lo, hi := 0, len(cdf)-2
	for lo < hi {
		mid := (lo + hi + 1) >> 1
		if cdf[mid] <= slot {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	d.advance(uint32(cdf[lo]), uint32(cdf[lo+1]-cdf[lo]))
	return lo
}
