package compact

import "math"

const (
	acProbBits = 12
	acScale    = 1 << acProbBits // 4096
	acHalf     = uint32(0x80000000)
	acQtr      = uint32(0x40000000)
	ac3Qtr     = uint32(0xC0000000)
)

// acEncoder is a carry-free 32-bit bit-level Arithmetic Encoder with
// provably minimal byte-aligned termination.
type acEncoder struct {
	low     uint32
	high    uint32
	pending uint32
	buf     []byte
	bitBuf  byte
	bitCnt  uint8

	// Optional dry-run / profiling support (zero overhead when unused)
	dryRun  bool
	dryBits float64
	prof    map[string]float64
	tag     string
}

func newACEncoder() acEncoder {
	return acEncoder{
		low:  0,
		high: 0xFFFFFFFF,
	}
}

func newACDryEncoder() acEncoder {
	return acEncoder{
		low:    0,
		high:   0xFFFFFFFF,
		dryRun: true,
	}
}

func (e *acEncoder) setTag(t string) { e.tag = t }

func (e *acEncoder) writeBit(b uint32) {
	e.bitBuf = (e.bitBuf << 1) | byte(b&1)
	e.bitCnt++
	if e.bitCnt == 8 {
		e.buf = append(e.buf, e.bitBuf)
		e.bitBuf = 0
		e.bitCnt = 0
	}
}

func (e *acEncoder) emitBit(b uint32) {
	e.writeBit(b)
	inv := b ^ 1
	for e.pending > 0 {
		e.writeBit(inv)
		e.pending--
	}
}

// put encodes a symbol with cumulative interval [cumLo, cumHi) out of total (total <= 65536).
func (e *acEncoder) put(cumLo, cumHi, total uint32) {
	freq := cumHi - cumLo
	if e.dryRun || e.prof != nil {
		bits := -math.Log2(float64(freq) / float64(total))
		if e.prof != nil {
			e.prof[e.tag] += bits
		}
		if e.dryRun {
			e.dryBits += bits
			return
		}
	}
	rng := uint64(e.high) - uint64(e.low) + 1
	e.high = e.low + uint32((rng*uint64(cumHi))/uint64(total)) - 1
	e.low = e.low + uint32((rng*uint64(cumLo))/uint64(total))
	for {
		if e.high < acHalf {
			e.emitBit(0)
		} else if e.low >= acHalf {
			e.emitBit(1)
			e.low -= acHalf
			e.high -= acHalf
		} else if e.low >= acQtr && e.high < ac3Qtr {
			e.pending++
			e.low -= acQtr
			e.high -= acQtr
		} else {
			break
		}
		e.low <<= 1
		e.high = (e.high << 1) | 1
	}
}

// putBit encodes a binary symbol with P(true) = prob1 / acScale (1 <= prob1 <= acScale-1).
func (e *acEncoder) putBit(bit bool, prob1 uint16) {
	p := uint32(prob1)
	if p < 1 {
		p = 1
	} else if p >= acScale {
		p = acScale - 1
	}
	if bit {
		e.put(acScale-p, acScale, acScale)
	} else {
		e.put(0, acScale-p, acScale)
	}
}

// putAdaptBit encodes a binary symbol with adaptive 12-bit probability *prob1, then updates *prob1.
func (e *acEncoder) putAdaptBit(bit bool, prob1 *uint16, shift uint) {
	e.putBit(bit, *prob1)
	updateAdaptBit(prob1, bit, shift)
}

func updateAdaptBit(prob1 *uint16, bit bool, shift uint) {
	p := int(*prob1)
	if bit {
		p += (acScale - p) >> shift
		if p >= acScale {
			p = acScale - 1
		}
	} else {
		p -= p >> shift
		if p < 1 {
			p = 1
		}
	}
	*prob1 = uint16(p)
}

// putUniform encodes val in [0, n) with exact probability 1/n (1 <= n <= 65536).
func (e *acEncoder) putUniform(val, n uint32) {
	if n <= 1 {
		return
	}
	e.put(val, val+1, n)
}

// putCDF encodes sym using cumulative table cdf[0..N] where total = cdf[N].
func (e *acEncoder) putCDF(sym int, cdf []uint16) {
	e.put(uint32(cdf[sym]), uint32(cdf[sym+1]), uint32(cdf[len(cdf)-1]))
}

// putWeights encodes sym using arbitrary non-negative integer weights (weights[sym] > 0).
// Zero-weight entries consume zero probability mass.
func (e *acEncoder) putWeights(sym int, weights []uint32) {
	var cumLo, total uint32
	for i, w := range weights {
		if i == sym {
			cumLo = total
		}
		total += w
	}
	freq := weights[sym]
	if total > 65536 {
		// Scale down safely while keeping every non-zero weight >= 1
		shift := uint(1)
		for (total >> shift) > 60000 {
			shift++
		}
		cumLo, total = 0, 0
		for i, w := range weights {
			var sw uint32
			if w > 0 {
				sw = w >> shift
				if sw == 0 {
					sw = 1
				}
			}
			if i == sym {
				cumLo = total
				freq = sw
			}
			total += sw
		}
	}
	e.put(cumLo, cumLo+freq, total)
}

// finish flushes the minimal exact byte sequence that decodes identically.
func (e *acEncoder) finish() []byte {
	if e.low == 0 && e.pending == 0 {
		if e.bitCnt > 0 {
			e.buf = append(e.buf, e.bitBuf<<(8-e.bitCnt))
			e.bitBuf = 0
			e.bitCnt = 0
		}
		for len(e.buf) > 0 && e.buf[len(e.buf)-1] == 0 {
			e.buf = e.buf[:len(e.buf)-1]
		}
		return e.buf
	}
	// Since low < acHalf <= high always holds, emitting '1' followed by implicit
	// trailing 0s lands at zoomed code = 0x80000000 which is strictly inside [low, high].
	e.writeBit(1)
	if e.bitCnt > 0 {
		e.buf = append(e.buf, e.bitBuf<<(8-e.bitCnt))
		e.bitBuf = 0
		e.bitCnt = 0
	}
	return e.buf
}

// acDecoder is the exact mirror of acEncoder.
type acDecoder struct {
	data   []byte
	byteIx int
	bitIx  uint8
	low    uint32
	high   uint32
	code   uint32
}

func newACDecoder(data []byte) *acDecoder {
	d := &acDecoder{
		data: data,
		low:  0,
		high: 0xFFFFFFFF,
	}
	for i := 0; i < 32; i++ {
		d.code = (d.code << 1) | d.readBit()
	}
	return d
}

func (d *acDecoder) readBit() uint32 {
	if d.byteIx >= len(d.data) {
		return 0
	}
	b := uint32((d.data[d.byteIx] >> (7 - d.bitIx)) & 1)
	d.bitIx++
	if d.bitIx == 8 {
		d.bitIx = 0
		d.byteIx++
	}
	return b
}

func (d *acDecoder) renorm(cumLo, cumHi, total uint32) {
	rng := uint64(d.high) - uint64(d.low) + 1
	d.high = d.low + uint32((rng*uint64(cumHi))/uint64(total)) - 1
	d.low = d.low + uint32((rng*uint64(cumLo))/uint64(total))
	for {
		if d.high < acHalf {
			// nothing
		} else if d.low >= acHalf {
			d.low -= acHalf
			d.high -= acHalf
			d.code -= acHalf
		} else if d.low >= acQtr && d.high < ac3Qtr {
			d.low -= acQtr
			d.high -= acQtr
			d.code -= acQtr
		} else {
			break
		}
		d.low <<= 1
		d.high = (d.high << 1) | 1
		d.code = (d.code << 1) | d.readBit()
	}
}

func (d *acDecoder) scaledValue(total uint32) uint32 {
	rng := uint64(d.high) - uint64(d.low) + 1
	off := uint64(d.code - d.low)
	return uint32(((off+1)*uint64(total) - 1) / rng)
}

func (d *acDecoder) getBit(prob1 uint16) bool {
	p := uint32(prob1)
	if p < 1 {
		p = 1
	} else if p >= acScale {
		p = acScale - 1
	}
	thresh := acScale - p
	if d.scaledValue(acScale) >= thresh {
		d.renorm(thresh, acScale, acScale)
		return true
	}
	d.renorm(0, thresh, acScale)
	return false
}

func (d *acDecoder) getAdaptBit(prob1 *uint16, shift uint) bool {
	bit := d.getBit(*prob1)
	updateAdaptBit(prob1, bit, shift)
	return bit
}

func (d *acDecoder) getUniform(n uint32) uint32 {
	if n <= 1 {
		return 0
	}
	val := d.scaledValue(n)
	d.renorm(val, val+1, n)
	return val
}

func (d *acDecoder) getCDF(cdf []uint16) int {
	total := uint32(cdf[len(cdf)-1])
	v := uint16(d.scaledValue(total))
	lo, hi := 0, len(cdf)-2
	for lo < hi {
		mid := (lo + hi + 1) >> 1
		if cdf[mid] <= v {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	d.renorm(uint32(cdf[lo]), uint32(cdf[lo+1]), total)
	return lo
}

func (d *acDecoder) getWeights(weights []uint32) int {
	var total uint32
	for _, w := range weights {
		total += w
	}
	if total <= 65536 {
		v := d.scaledValue(total)
		var acc uint32
		for i, w := range weights {
			if w == 0 {
				continue
			}
			if acc+w > v {
				d.renorm(acc, acc+w, total)
				return i
			}
			acc += w
		}
		return len(weights) - 1
	}
	shift := uint(1)
	for (total >> shift) > 60000 {
		shift++
	}
	total = 0
	for _, w := range weights {
		if w > 0 {
			sw := w >> shift
			if sw == 0 {
				sw = 1
			}
			total += sw
		}
	}
	v := d.scaledValue(total)
	var acc uint32
	for i, w := range weights {
		if w == 0 {
			continue
		}
		sw := w >> shift
		if sw == 0 {
			sw = 1
		}
		if acc+sw > v {
			d.renorm(acc, acc+sw, total)
			return i
		}
		acc += sw
	}
	return len(weights) - 1
}
