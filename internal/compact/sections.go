package compact

import (
	"encoding/binary"
	"math"
)

// ---------------- Integer Class Helpers (Exact 0..7, Full 32-bit, Bounded) ----------------

func zigzagEnc(v int32) uint32 { return (uint32(v) << 1) ^ uint32(v>>31) }
func zigzagDec(v uint32) int32 { return int32((v >> 1) ^ -(v & 1)) }

func u32Class(v uint32) int {
	if v <= 7 {
		return int(v)
	}
	bits := 0
	for t := v; t > 1; t >>= 1 {
		bits++
	}
	return bits + 5 // bits in [3..31] => class in [8..36]
}

func putBits(e *acEncoder, v uint32, nbits int) {
	prev := e.tag
	if e.prof != nil {
		e.tag = prev + ".bits"
	}
	for nbits > 0 {
		k := nbits
		if k > 8 {
			k = 8
		}
		e.putUniform(v&((1<<k)-1), 1<<k)
		v >>= k
		nbits -= k
	}
	e.tag = prev
}

func getBits(d *acDecoder, nbits int) uint32 {
	var out uint32
	shift := 0
	for nbits > 0 {
		k := nbits
		if k > 8 {
			k = 8
		}
		out |= d.getUniform(1<<k) << shift
		shift += k
		nbits -= k
	}
	return out
}

// putU32Bounded encodes v in [0, maxVal] using cdf masked strictly to classes <= u32Class(maxVal)
// and bounding the top class's mantissa range to avoid wasting bits on unreachable values.
func putU32Bounded(e *acEncoder, v, maxVal uint32, cdf []uint16, statsArr []float64, globArr []float64) {
	if maxVal == 0 {
		return
	}
	c := u32Class(v)
	maxC := u32Class(maxVal)
	if statsArr != nil {
		statsArr[c]++
	}
	if globArr != nil {
		globArr[c]++
	}
	if maxC == 0 {
		return
	}
	if maxC < len(cdf)-2 {
		var w [intNumClasses]uint32
		for k := 0; k <= maxC; k++ {
			w[k] = uint32(cdf[k+1] - cdf[k])
		}
		e.putWeights(c, w[:maxC+1])
	} else {
		e.putCDF(c, cdf)
	}
	if c <= 7 {
		return
	}
	bits := c - 5
	base := uint32(1) << bits
	rem := v - base
	if c == maxC {
		span := maxVal - base + 1
		if span < (uint32(1) << bits) {
			prev := e.tag
			if e.prof != nil {
				e.tag = prev + ".bits"
			}
			putUniformAny(e, rem, span)
			e.tag = prev
			return
		}
	}
	putBits(e, rem, bits)
}

func getU32Bounded(d *acDecoder, maxVal uint32, cdf []uint16) uint32 {
	if maxVal == 0 {
		return 0
	}
	maxC := u32Class(maxVal)
	var c int
	if maxC < len(cdf)-2 {
		var w [intNumClasses]uint32
		for k := 0; k <= maxC; k++ {
			w[k] = uint32(cdf[k+1] - cdf[k])
		}
		c = d.getWeights(w[:maxC+1])
	} else {
		c = d.getCDF(cdf)
	}
	if c <= 7 {
		return uint32(c)
	}
	bits := c - 5
	base := uint32(1) << bits
	if c == maxC {
		span := maxVal - base + 1
		if span < (uint32(1) << bits) {
			return base + getUniformAny(d, span)
		}
	}
	return base + getBits(d, bits)
}

func putUniformAny(e *acEncoder, val, n uint32) {
	if n <= 1 {
		return
	}
	if n <= 65536 {
		e.putUniform(val, n)
		return
	}
	hiMax := (n - 1) >> 16
	hi := val >> 16
	e.putUniform(hi, hiMax+1)
	if hi == hiMax {
		loSpan := ((n - 1) & 0xFFFF) + 1
		e.putUniform(val&0xFFFF, loSpan)
	} else {
		e.putUniform(val&0xFFFF, 65536)
	}
}

func getUniformAny(d *acDecoder, n uint32) uint32 {
	if n <= 1 {
		return 0
	}
	if n <= 65536 {
		return d.getUniform(n)
	}
	hiMax := (n - 1) >> 16
	hi := d.getUniform(hiMax + 1)
	var lo uint32
	if hi == hiMax {
		loSpan := ((n - 1) & 0xFFFF) + 1
		lo = d.getUniform(loSpan)
	} else {
		lo = d.getUniform(65536)
	}
	return (hi << 16) | lo
}

func putU32Ctx(e *acEncoder, m *Model, st *Stats, ctx int, v, maxVal uint32) {
	var arr, glob []float64
	if st != nil {
		arr = st.IntClass[ctx][:]
		glob = st.IntClassGlob[:]
	}
	putU32Bounded(e, v, maxVal, m.IntClassCDF[ctx][:], arr, glob)
}

func getU32Ctx(d *acDecoder, m *Model, ctx int, maxVal uint32) uint32 {
	return getU32Bounded(d, maxVal, m.IntClassCDF[ctx][:])
}

func putS32Ctx(e *acEncoder, m *Model, st *Stats, ctx int, v int32, maxUnsigned uint32) {
	putU32Ctx(e, m, st, ctx, zigzagEnc(v), maxUnsigned)
}

func getS32Ctx(d *acDecoder, m *Model, ctx int, maxUnsigned uint32) int32 {
	return zigzagDec(getU32Ctx(d, m, ctx, maxUnsigned))
}

func putMRUIndex(e *acEncoder, idx, n int) {
	if n <= 1 {
		return
	}
	var wBuf [64]uint32
	var w []uint32
	if n <= len(wBuf) {
		w = wBuf[:n]
	} else {
		w = make([]uint32, n)
	}
	for i := 0; i < n; i++ {
		switch i {
		case 0:
			w[i] = 16
		case 1:
			w[i] = 9
		case 2:
			w[i] = 6
		case 3:
			w[i] = 4
		default:
			if i < 8 {
				w[i] = 2
			} else {
				w[i] = 1
			}
		}
	}
	e.putWeights(idx, w)
}

func getMRUIndex(d *acDecoder, n int) int {
	if n <= 1 {
		return 0
	}
	var wBuf [64]uint32
	var w []uint32
	if n <= len(wBuf) {
		w = wBuf[:n]
	} else {
		w = make([]uint32, n)
	}
	for i := 0; i < n; i++ {
		switch i {
		case 0:
			w[i] = 16
		case 1:
			w[i] = 9
		case 2:
			w[i] = 6
		case 3:
			w[i] = 4
		default:
			if i < 8 {
				w[i] = 2
			} else {
				w[i] = 1
			}
		}
	}
	return d.getWeights(w)
}

// ---------------- Segmented Typed Section Coder (.rodata & .data) ----------------

const (
	secModeText   = 0
	secModeInt32  = 1
	secModeBinary = 2
	secModeMixed  = 3
)

type sectionChunk struct {
	mode int // 0=Text, 1=Int32, 2=Binary
	len  int
}

// detectTextAlpha determines tightest valid alphabet mask:
//   0 = pure ASCII text (98 symbols)
//   1 = ASCII + valid 2-byte UTF-8 (0xC2..0xDF followed strictly by 0x80..0xBF)
//   2 = unrestricted 256 bytes
func detectTextAlpha(buf []byte) int {
	pureAscii := true
	validUtf8 := true
	for i := 0; i < len(buf); i++ {
		b := buf[i]
		if isAsciiTextByte(b) {
			continue
		}
		pureAscii = false
		if b >= 0xC2 && b <= 0xDF && i+1 < len(buf) && buf[i+1] >= 0x80 && buf[i+1] <= 0xBF {
			i++
			continue
		}
		validUtf8 = false
		break
	}
	if pureAscii {
		return 0
	}
	if validUtf8 {
		return 1
	}
	return 2
}

// matchFmtTail finds the longest matching standard C format specifier tail at buf[pos:].
func matchFmtTail(buf []byte, pos int) int {
	rem := len(buf) - pos
	for id := 1; id < fmtTailCount; id++ {
		s := fmtTails[id]
		if len(s) > rem {
			continue
		}
		ok := true
		for k := 0; k < len(s); k++ {
			if buf[pos+k] != s[k] {
				ok = false
				break
			}
		}
		if ok {
			return id
		}
	}
	return 0
}

func fmtTailHasNul(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return true
		}
	}
	return false
}

func fmtTailMask(rem int, allowNul bool, m *Model, out *[fmtTailCount]uint32) {
	cdf := m.FmtTailCDF[:]
	out[0] = uint32(cdf[1] - cdf[0])
	for id := 1; id < fmtTailCount; id++ {
		if len(fmtTails[id]) <= rem && (allowNul || !fmtTailHasNul(fmtTails[id])) {
			out[id] = uint32(cdf[id+1] - cdf[id])
		} else {
			out[id] = 0
		}
	}
}

func putTextChunk(e *acEncoder, m *Model, st *Stats, rawBuf []byte, pfx string) {
	if len(rawBuf) == 0 {
		return
	}
	endsNul := rawBuf[len(rawBuf)-1] == 0
	e.setTag(pfx + ".meta")
	if st != nil {
		st.HdrBitTotal[11]++
		if endsNul {
			st.HdrBitTrue[11]++
		}
	}
	e.putBit(endsNul, m.HdrBitProb[11])
	buf := rawBuf
	if endsNul {
		buf = rawBuf[:len(rawBuf)-1]
	}
	n := len(buf)
	if n == 0 {
		return
	}

	hasInnerNul := true
	if n >= 3 {
		hasInnerNul = false
		for i := 0; i < n; i++ {
			if buf[i] == 0 {
				hasInnerNul = true
				break
			}
		}
		if st != nil {
			st.HdrBitTotal[12]++
			if hasInnerNul {
				st.HdrBitTrue[12]++
			}
		}
		e.putBit(hasInnerNul, m.HdrBitProb[12])
	}

	alphaMode := detectTextAlpha(buf)
	// 0=pure ASCII (~82%), 1=ASCII+UTF8 (~15%), 2=full (~3%)
	alphaW := [3]uint32{3300, 640, 156}
	e.putWeights(alphaMode, alphaW[:])

	useLZ := n >= 10
	const maxWin = 2048
	pLZ := uint16(320)
	var cnt0 [256]uint32
	cnt1 := make(map[byte][]uint32, 32)
	cnt2 := make(map[uint16][]uint32, 32)
	var prev, prev2 byte

	var head [4096]int
	for k := range head {
		head[k] = -1
	}
	chain := make([]int, n)
	hash3 := func(pos int) int {
		return int((uint32(buf[pos])*2654435761 ^ uint32(buf[pos+1])*40503 ^ uint32(buf[pos+2])*65599) & 4095)
	}
	insertHash := func(pos int) {
		if pos+3 <= n {
			h := hash3(pos)
			chain[pos] = head[h]
			head[h] = pos
		}
	}

	updatePPM := func(b byte) {
		cnt0[b]++
		r1 := cnt1[prev]
		if r1 == nil {
			r1 = make([]uint32, 256)
			cnt1[prev] = r1
		}
		r1[b]++
		key2 := (uint16(prev2) << 8) | uint16(prev)
		r2 := cnt2[key2]
		if r2 == nil {
			r2 = make([]uint32, 256)
			cnt2[key2] = r2
		}
		r2[b]++
		prev2 = prev
		prev = b
	}

	var w [256]uint32
	fillWeights := func(p1, p2 byte, rem int) uint32 {
		fctx := textFineBucket(p1, p2)
		cdf := m.TextCDF[fctx][:]
		r1 := cnt1[p1]
		r2 := cnt2[(uint16(p2)<<8)|uint16(p1)]
		inUtf8Cont := alphaMode == 1 && p1 >= 0xC2 && p1 <= 0xDF
		forbidNul := !hasInnerNul || (!endsNul && rem == 1)
		var tot uint32
		for k := 0; k < 256; k++ {
			kb := byte(k)
			if k == 0 && forbidNul {
				w[k] = 0
				continue
			}
			if alphaMode == 0 && !isAsciiTextByte(kb) {
				w[k] = 0
				continue
			}
			if alphaMode == 1 {
				if inUtf8Cont {
					if kb < 0x80 || kb > 0xBF {
						w[k] = 0
						continue
					}
				} else {
					if !isAsciiTextByte(kb) && !(rem >= 2 && kb >= 0xC2 && kb <= 0xDF) {
						w[k] = 0
						continue
					}
				}
			}
			wt := uint32(cdf[k+1]-cdf[k]) + hpTxtW0*cnt0[k]
			if r1 != nil {
				wt += hpTxtW1 * r1[k]
			}
			if r2 != nil {
				wt += hpTxtW2 * r2[k]
			}
			w[k] = wt
			tot += wt
		}
		return tot
	}

	for i := 0; i < n; {
		// Inline C printf/scanf format-specifier tail right after '%'
		if prev == '%' && !(alphaMode == 1 && prev2 >= 0xC2 && prev2 <= 0xDF) {
			tid := matchFmtTail(buf, i)
			if tid > 0 && !hasInnerNul && fmtTailHasNul(fmtTails[tid]) {
				tid = 0
			}
			if tid > 0 && !endsNul && i+len(fmtTails[tid]) == n && fmtTails[tid][len(fmtTails[tid])-1] == 0 {
				tid = 0
			}
			var fw [fmtTailCount]uint32
			fmtTailMask(n-i, hasInnerNul, m, &fw)
			e.setTag(pfx + ".fmt")
			if st != nil {
				st.FmtTail[tid]++
			}
			e.putWeights(tid, fw[:])
			if tid > 0 {
				tail := fmtTails[tid]
				for k := 0; k < len(tail); k++ {
					if useLZ {
						insertHash(i + k)
					}
					updatePPM(tail[k])
				}
				i += len(tail)
				continue
			}
			// tid == 0 => fall through and code buf[i] normally!
		}

		if useLZ && i >= 3 && i+3 <= n && !(alphaMode == 1 && prev >= 0xC2 && prev <= 0xDF) {
			bestLen, bestDist := 0, 0
			maxL := n - i
			if maxL > 64 {
				maxL = 64
			}
			win := i
			if win > maxWin {
				win = maxWin
			}
			minJ := i - win
			h := hash3(i)
			for j, steps := head[h], 0; j >= minJ && steps < 48; j, steps = chain[j], steps+1 {
				if buf[j] != buf[i] || buf[j+1] != buf[i+1] || buf[j+2] != buf[i+2] {
					continue
				}
				l := 3
				for l < maxL && buf[j+l] == buf[i+l] {
					l++
				}
				if l > bestLen {
					bestLen = l
					bestDist = i - j
					if bestLen == maxL {
						break
					}
				}
			}
			takeLZ := false
			if bestLen >= 3 {
				if bestLen >= 9 {
					takeLZ = true
				} else {
					lzBits := -math.Log2(float64(pLZ) / acScale)
					lzBits += math.Log2(float64(win))
					dry := newACDryEncoder()
					putU32Ctx(&dry, m, nil, intCtxSmall, uint32(bestLen-3), uint32(maxL-3))
					lzBits += dry.dryBits

					litBits := -math.Log2(float64(acScale-pLZ) / acScale)
					tp1, tp2 := prev, prev2
					for k := 0; k < bestLen; k++ {
						b := buf[i+k]
						tot := fillWeights(tp1, tp2, n-(i+k))
						if tot == 0 || w[b] == 0 {
							litBits += 8.0
						} else {
							litBits += -math.Log2(float64(w[b]) / float64(tot))
						}
						tp2 = tp1
						tp1 = b
					}
					if lzBits+0.5 < litBits {
						takeLZ = true
					}
				}
			}
			if takeLZ {
				e.setTag(pfx + ".lz")
				e.putAdaptBit(true, &pLZ, 4)
				putUniformAny(e, uint32(bestDist-1), uint32(win))
				putU32Ctx(e, m, st, intCtxSmall, uint32(bestLen-3), uint32(maxL-3))
				for k := 0; k < bestLen; k++ {
					insertHash(i + k)
					updatePPM(buf[i+k])
				}
				i += bestLen
				continue
			}
			e.setTag(pfx + ".lzflag")
			e.putAdaptBit(false, &pLZ, 4)
		}
		b := buf[i]
		e.setTag(pfx + ".byte")
		fctx := textFineBucket(prev, prev2)
		if st != nil {
			st.TextFine[fctx][b]++
			st.TextCoarse[textFineToCoarse(fctx)][b]++
			st.TextGlob[b]++
		}
		fillWeights(prev, prev2, n-i)
		e.putWeights(int(b), w[:])
		if useLZ {
			insertHash(i)
		}
		updatePPM(b)
		i++
	}
}

func getTextChunk(d *acDecoder, m *Model, rawN int) []byte {
	if rawN == 0 {
		return nil
	}
	endsNul := d.getBit(m.HdrBitProb[11])
	n := rawN
	if endsNul {
		n = rawN - 1
	}
	if n == 0 {
		return []byte{0}
	}
	hasInnerNul := true
	if n >= 3 {
		hasInnerNul = d.getBit(m.HdrBitProb[12])
	}
	alphaW := [3]uint32{3300, 640, 156}
	alphaMode := d.getWeights(alphaW[:])
	useLZ := n >= 10
	pLZ := uint16(320)
	var cnt0 [256]uint32
	cnt1 := make(map[byte][]uint32, 32)
	cnt2 := make(map[uint16][]uint32, 32)
	var prev, prev2 byte

	updatePPM := func(b byte) {
		cnt0[b]++
		r1 := cnt1[prev]
		if r1 == nil {
			r1 = make([]uint32, 256)
			cnt1[prev] = r1
		}
		r1[b]++
		key2 := (uint16(prev2) << 8) | uint16(prev)
		r2 := cnt2[key2]
		if r2 == nil {
			r2 = make([]uint32, 256)
			cnt2[key2] = r2
		}
		r2[b]++
		prev2 = prev
		prev = b
	}

	buf := make([]byte, 0, rawN)
	var w [256]uint32
	for len(buf) < n {
		if prev == '%' && !(alphaMode == 1 && prev2 >= 0xC2 && prev2 <= 0xDF) {
			var fw [fmtTailCount]uint32
			fmtTailMask(n-len(buf), hasInnerNul, m, &fw)
			tid := d.getWeights(fw[:])
			if tid > 0 {
				tail := fmtTails[tid]
				for k := 0; k < len(tail) && len(buf) < n; k++ {
					b := tail[k]
					buf = append(buf, b)
					updatePPM(b)
				}
				continue
			}
		}

		if useLZ && len(buf) >= 3 && len(buf)+3 <= n && !(alphaMode == 1 && prev >= 0xC2 && prev <= 0xDF) {
			if d.getAdaptBit(&pLZ, 4) {
				win := len(buf)
				if win > 2048 {
					win = 2048
				}
				dist := int(getUniformAny(d, uint32(win))) + 1
				maxL := n - len(buf)
				if maxL > 64 {
					maxL = 64
				}
				mlen := int(getU32Ctx(d, m, intCtxSmall, uint32(maxL-3))) + 3
				start := len(buf) - dist
				for k := 0; k < mlen && len(buf) < n; k++ {
					b := buf[start+k]
					buf = append(buf, b)
					updatePPM(b)
				}
				continue
			}
		}
		fctx := textFineBucket(prev, prev2)
		cdf := m.TextCDF[fctx][:]
		r1 := cnt1[prev]
		r2 := cnt2[(uint16(prev2)<<8)|uint16(prev)]
		inUtf8Cont := alphaMode == 1 && prev >= 0xC2 && prev <= 0xDF
		rem := n - len(buf)
		forbidNul := !hasInnerNul || (!endsNul && rem == 1)
		for k := 0; k < 256; k++ {
			kb := byte(k)
			if k == 0 && forbidNul {
				w[k] = 0
				continue
			}
			if alphaMode == 0 && !isAsciiTextByte(kb) {
				w[k] = 0
				continue
			}
			if alphaMode == 1 {
				if inUtf8Cont {
					if kb < 0x80 || kb > 0xBF {
						w[k] = 0
						continue
					}
				} else {
					if !isAsciiTextByte(kb) && !(rem >= 2 && kb >= 0xC2 && kb <= 0xDF) {
						w[k] = 0
						continue
					}
				}
			}
			wt := uint32(cdf[k+1]-cdf[k]) + hpTxtW0*cnt0[k]
			if r1 != nil {
				wt += hpTxtW1 * r1[k]
			}
			if r2 != nil {
				wt += hpTxtW2 * r2[k]
			}
			w[k] = wt
		}
		b := byte(d.getWeights(w[:]))
		buf = append(buf, b)
		updatePPM(b)
	}
	if endsNul {
		buf = append(buf, 0)
	}
	return buf
}

func encodeInt32ChunkWithMode(e *acEncoder, m *Model, st *Stats, buf []byte, useDelta bool, pfx string) {
	k := len(buf) / 4
	if k >= 3 {
		e.setTag(pfx + ".meta")
		e.putBit(useDelta, 1200)
	}
	allNonNeg := true
	var prevCheck int32
	for i := 0; i < k; i++ {
		raw := int32(binary.LittleEndian.Uint32(buf[i*4 : i*4+4]))
		v := raw
		if useDelta && i > 0 {
			v = raw - prevCheck
		}
		prevCheck = raw
		if v < 0 {
			allNonNeg = false
			break
		}
	}
	if k >= 2 {
		e.setTag(pfx + ".meta")
		e.putBit(allNonNeg, 2800)
	} else {
		allNonNeg = false
	}

	var mru []int32
	pMRU := uint16(1200)
	var prevVal int32
	for i := 0; i < k; i++ {
		raw := int32(binary.LittleEndian.Uint32(buf[i*4 : i*4+4]))
		v := raw
		if useDelta && i > 0 {
			v = raw - prevVal
		}
		prevVal = raw

		e.setTag(pfx + ".int32")
		if len(mru) > 0 {
			found := -1
			for idx, mv := range mru {
				if mv == v {
					found = idx
					break
				}
			}
			e.putAdaptBit(found >= 0, &pMRU, 3)
			if found >= 0 {
				putMRUIndex(e, found, len(mru))
				copy(mru[1:found+1], mru[0:found])
				mru[0] = v
				continue
			}
		}
		if allNonNeg {
			putU32Ctx(e, m, st, intCtxDataInt, uint32(v), 0x7FFFFFFF)
		} else {
			putS32Ctx(e, m, st, intCtxDataInt, v, 0xFFFFFFFF)
		}
		if len(mru) < 32 {
			mru = append(mru, 0)
		}
		copy(mru[1:], mru[0:len(mru)-1])
		mru[0] = v
	}
}

func putInt32Chunk(e *acEncoder, m *Model, st *Stats, buf []byte, pfx string) {
	k := len(buf) / 4
	useDelta := false
	if k >= 3 {
		d0 := newACDryEncoder()
		encodeInt32ChunkWithMode(&d0, m, nil, buf, false, pfx)
		d1 := newACDryEncoder()
		encodeInt32ChunkWithMode(&d1, m, nil, buf, true, pfx)
		if d1.dryBits < d0.dryBits {
			useDelta = true
		}
	}
	encodeInt32ChunkWithMode(e, m, st, buf, useDelta, pfx)
}

func getInt32Chunk(d *acDecoder, m *Model, n int) []byte {
	k := n / 4
	useDelta := false
	if k >= 3 {
		useDelta = d.getBit(1200)
	}
	allNonNeg := false
	if k >= 2 {
		allNonNeg = d.getBit(2800)
	}
	buf := make([]byte, n)
	var mru []int32
	pMRU := uint16(1200)
	var prevVal int32
	for i := 0; i < k; i++ {
		var v int32
		if len(mru) > 0 && d.getAdaptBit(&pMRU, 3) {
			idx := getMRUIndex(d, len(mru))
			v = mru[idx]
			copy(mru[1:idx+1], mru[0:idx])
			mru[0] = v
		} else {
			if allNonNeg {
				v = int32(getU32Ctx(d, m, intCtxDataInt, 0x7FFFFFFF))
			} else {
				v = getS32Ctx(d, m, intCtxDataInt, 0xFFFFFFFF)
			}
			if len(mru) < 32 {
				mru = append(mru, 0)
			}
			copy(mru[1:], mru[0:len(mru)-1])
			mru[0] = v
		}
		raw := v
		if useDelta && i > 0 {
			raw = prevVal + v
		}
		prevVal = raw
		binary.LittleEndian.PutUint32(buf[i*4:i*4+4], uint32(raw))
	}
	return buf
}

func putBinaryChunk(e *acEncoder, m *Model, st *Stats, buf []byte, pfx string) {
	n := len(buf)
	if n == 0 {
		return
	}
	useLZ := n >= 10
	const maxWin = 2048
	pLZ := uint16(320)
	var cnt0 [256]uint32
	cnt1 := make(map[byte][]uint32, 32)
	var prev byte

	var head [4096]int
	for k := range head {
		head[k] = -1
	}
	chain := make([]int, n)
	hash3 := func(pos int) int {
		return int((uint32(buf[pos])*2654435761 ^ uint32(buf[pos+1])*40503 ^ uint32(buf[pos+2])*65599) & 4095)
	}
	insertHash := func(pos int) {
		if pos+3 <= n {
			h := hash3(pos)
			chain[pos] = head[h]
			head[h] = pos
		}
	}

	update := func(b byte) {
		cnt0[b]++
		r1 := cnt1[prev]
		if r1 == nil {
			r1 = make([]uint32, 256)
			cnt1[prev] = r1
		}
		r1[b]++
		prev = b
	}

	var w [256]uint32
	fillWeights := func(p1 byte, pos int) uint32 {
		ctx := binCtxBucket(p1, pos)
		cdf := m.BinCDF[ctx][:]
		r1 := cnt1[p1]
		var tot uint32
		for k := 0; k < 256; k++ {
			wt := uint32(cdf[k+1]-cdf[k]) + 40*cnt0[k]
			if r1 != nil {
				wt += 160 * r1[k]
			}
			w[k] = wt
			tot += wt
		}
		return tot
	}

	for i := 0; i < n; {
		if useLZ && i >= 3 && i+3 <= n {
			bestLen, bestDist := 0, 0
			maxL := n - i
			if maxL > 64 {
				maxL = 64
			}
			win := i
			if win > maxWin {
				win = maxWin
			}
			minJ := i - win
			h := hash3(i)
			for j, steps := head[h], 0; j >= minJ && steps < 48; j, steps = chain[j], steps+1 {
				if buf[j] != buf[i] || buf[j+1] != buf[i+1] || buf[j+2] != buf[i+2] {
					continue
				}
				l := 3
				for l < maxL && buf[j+l] == buf[i+l] {
					l++
				}
				if l > bestLen {
					bestLen = l
					bestDist = i - j
					if bestLen == maxL {
						break
					}
				}
			}
			takeLZ := false
			if bestLen >= 3 {
				if bestLen >= 8 {
					takeLZ = true
				} else {
					lzBits := -math.Log2(float64(pLZ) / acScale)
					lzBits += math.Log2(float64(win))
					dry := newACDryEncoder()
					putU32Ctx(&dry, m, nil, intCtxSmall, uint32(bestLen-3), uint32(maxL-3))
					lzBits += dry.dryBits

					litBits := -math.Log2(float64(acScale-pLZ) / acScale)
					tp := prev
					for k := 0; k < bestLen; k++ {
						b := buf[i+k]
						tot := fillWeights(tp, i+k)
						litBits += -math.Log2(float64(w[b]) / float64(tot))
						tp = b
					}
					if lzBits+0.5 < litBits {
						takeLZ = true
					}
				}
			}
			if takeLZ {
				e.setTag(pfx + ".lz")
				e.putAdaptBit(true, &pLZ, 4)
				putUniformAny(e, uint32(bestDist-1), uint32(win))
				putU32Ctx(e, m, st, intCtxSmall, uint32(bestLen-3), uint32(maxL-3))
				for k := 0; k < bestLen; k++ {
					insertHash(i + k)
					update(buf[i+k])
				}
				i += bestLen
				continue
			}
			e.setTag(pfx + ".lzflag")
			e.putAdaptBit(false, &pLZ, 4)
		}
		b := buf[i]
		e.setTag(pfx + ".byte")
		ctx := binCtxBucket(prev, i)
		if st != nil {
			st.BinCtx[ctx][b]++
			st.BinGlob[b]++
		}
		fillWeights(prev, i)
		e.putWeights(int(b), w[:])
		if useLZ {
			insertHash(i)
		}
		update(b)
		i++
	}
}

func getBinaryChunk(d *acDecoder, m *Model, n int) []byte {
	if n == 0 {
		return nil
	}
	useLZ := n >= 10
	pLZ := uint16(320)
	var cnt0 [256]uint32
	cnt1 := make(map[byte][]uint32, 32)
	var prev byte

	update := func(b byte) {
		cnt0[b]++
		r1 := cnt1[prev]
		if r1 == nil {
			r1 = make([]uint32, 256)
			cnt1[prev] = r1
		}
		r1[b]++
		prev = b
	}

	buf := make([]byte, 0, n)
	var w [256]uint32
	for len(buf) < n {
		if useLZ && len(buf) >= 3 && len(buf)+3 <= n {
			if d.getAdaptBit(&pLZ, 4) {
				win := len(buf)
				if win > 2048 {
					win = 2048
				}
				dist := int(getUniformAny(d, uint32(win))) + 1
				maxL := n - len(buf)
				if maxL > 64 {
					maxL = 64
				}
				mlen := int(getU32Ctx(d, m, intCtxSmall, uint32(maxL-3))) + 3
				start := len(buf) - dist
				for k := 0; k < mlen && len(buf) < n; k++ {
					b := buf[start+k]
					buf = append(buf, b)
					update(b)
				}
				continue
			}
		}
		ctx := binCtxBucket(prev, len(buf))
		cdf := m.BinCDF[ctx][:]
		r1 := cnt1[prev]
		for k := 0; k < 256; k++ {
			wt := uint32(cdf[k+1]-cdf[k]) + 40*cnt0[k]
			if r1 != nil {
				wt += 160 * r1[k]
			}
			w[k] = wt
		}
		b := byte(d.getWeights(w[:]))
		buf = append(buf, b)
		update(b)
	}
	return buf
}

func secModeWeights(m *Model, secIdx, n int) [secModeCount]uint32 {
	var w [secModeCount]uint32
	cdf := m.SecModeCDF[secIdx][:]
	for i := 0; i < secModeCount; i++ {
		w[i] = uint32(cdf[i+1] - cdf[i])
	}
	if n < 4 || n%4 != 0 {
		w[secModeInt32] = 0
	}
	if n < 5 {
		w[secModeMixed] = 0
	}
	return w
}

func chunkModeWeights(m *Model, secIdx, rem, prevMode int) [3]uint32 {
	var w [3]uint32
	cdf := m.SecModeCDF[secIdx][:]
	for i := 0; i < 3; i++ {
		w[i] = uint32(cdf[i+1] - cdf[i])
	}
	if rem < 4 {
		w[secModeInt32] = 0
	}
	if prevMode >= 0 && prevMode < 3 {
		w[prevMode] = 0
	}
	return w
}

func emitSectionPlan(e *acEncoder, m *Model, st *Stats, buf []byte, isRodata bool, mode int, chunks []sectionChunk) {
	pfx := "data"
	secIdx := 1
	if isRodata {
		pfx = "rodata"
		secIdx = 0
	}
	n := len(buf)
	w := secModeWeights(m, secIdx, n)
	e.setTag(pfx + ".meta")
	if st != nil {
		st.SecMode[secIdx][mode]++
	}
	e.putWeights(mode, w[:])

	switch mode {
	case secModeText:
		putTextChunk(e, m, st, buf, pfx)
	case secModeInt32:
		putInt32Chunk(e, m, st, buf, pfx)
	case secModeBinary:
		putBinaryChunk(e, m, st, buf, pfx)
	case secModeMixed:
		pos := 0
		prevMode := -1
		for ci, ch := range chunks {
			rem := n - pos
			cw := chunkModeWeights(m, secIdx, rem, prevMode)
			e.setTag(pfx + ".meta")
			e.putWeights(ch.mode, cw[:])

			isRest := (pos + ch.len) == n
			if ci > 0 {
				e.putBit(isRest, 3400)
			}
			if !isRest {
				if ch.mode == secModeInt32 {
					maxK := rem / 4
					if ci == 0 && rem%4 == 0 {
						maxK--
					}
					putUniformAny(e, uint32(ch.len/4-1), uint32(maxK))
				} else {
					maxL := rem
					if ci == 0 {
						maxL = rem - 1
					}
					putUniformAny(e, uint32(ch.len-1), uint32(maxL))
				}
			}
			sub := buf[pos : pos+ch.len]
			switch ch.mode {
			case secModeText:
				putTextChunk(e, m, st, sub, pfx)
			case secModeInt32:
				putInt32Chunk(e, m, st, sub, pfx)
			case secModeBinary:
				putBinaryChunk(e, m, st, sub, pfx)
			}
			pos += ch.len
			prevMode = ch.mode
		}
	}
}

func putSectionBytes(e *acEncoder, m *Model, st *Stats, buf []byte, isRodata bool) {
	pfx := "data"
	if isRodata {
		pfx = "rodata"
		fmtIdx := -1
		if len(buf) <= 12 {
			s := string(buf)
			for i, fs := range stdFmtStrings {
				if s == fs {
					fmtIdx = i
					break
				}
			}
		}
		e.setTag("rodata.stdfmt")
		if st != nil {
			st.HdrBitTotal[10]++
			if fmtIdx >= 0 {
				st.HdrBitTrue[10]++
			}
		}
		e.putBit(fmtIdx >= 0, m.HdrBitProb[10])
		if fmtIdx >= 0 {
			if st != nil {
				st.StdFmt[fmtIdx]++
			}
			e.putCDF(fmtIdx, m.StdFmtCDF[:])
			return
		}
	}

	n := len(buf)
	e.setTag(pfx + ".len")
	putU32Ctx(e, m, st, intCtxLen, uint32(n-1), 0xFFFFFFFF)

	bestMode := secModeBinary
	var bestChunks []sectionChunk
	bestBits := math.Inf(1)

	tryPlan := func(mode int, chunks []sectionChunk) {
		dry := newACDryEncoder()
		emitSectionPlan(&dry, m, nil, buf, isRodata, mode, chunks)
		if dry.dryBits < bestBits {
			bestBits = dry.dryBits
			bestMode = mode
			bestChunks = chunks
		}
	}

	tryPlan(secModeText, nil)
	if n >= 4 && n%4 == 0 {
		tryPlan(secModeInt32, nil)
	}
	tryPlan(secModeBinary, nil)

	if n >= 8 && n <= 1024 {
		seen := make(map[int]bool, 32)
		var splits []int
		addSplit := func(sp int) {
			if sp >= 2 && sp <= n-2 && !seen[sp] {
				seen[sp] = true
				splits = append(splits, sp)
			}
		}
		for sp := 4; sp <= n-4; sp += 4 {
			if n <= 128 || sp <= 64 || sp >= n-64 {
				addSplit(sp)
			}
		}
		for i := 1; i < n; i++ {
			if isAsciiTextByte(buf[i-1]) != isAsciiTextByte(buf[i]) || buf[i-1] == 0 {
				addSplit(i)
			}
		}
		for _, sp := range splits {
			if sp >= 4 && sp%4 == 0 {
				tryPlan(secModeMixed, []sectionChunk{{secModeInt32, sp}, {secModeText, n - sp}})
				tryPlan(secModeMixed, []sectionChunk{{secModeInt32, sp}, {secModeBinary, n - sp}})
			}
			tryPlan(secModeMixed, []sectionChunk{{secModeBinary, sp}, {secModeText, n - sp}})
			tryPlan(secModeMixed, []sectionChunk{{secModeText, sp}, {secModeBinary, n - sp}})
			if n-sp >= 4 && (n-sp)%4 == 0 {
				tryPlan(secModeMixed, []sectionChunk{{secModeText, sp}, {secModeInt32, n - sp}})
				tryPlan(secModeMixed, []sectionChunk{{secModeBinary, sp}, {secModeInt32, n - sp}})
			}
		}
	}

	emitSectionPlan(e, m, st, buf, isRodata, bestMode, bestChunks)
}

func getSectionBytes(d *acDecoder, m *Model, isRodata bool) []byte {
	secIdx := 1
	if isRodata {
		secIdx = 0
		if d.getBit(m.HdrBitProb[10]) {
			idx := d.getCDF(m.StdFmtCDF[:])
			return []byte(stdFmtStrings[idx])
		}
	}

	n := int(getU32Ctx(d, m, intCtxLen, 0xFFFFFFFF)) + 1
	w := secModeWeights(m, secIdx, n)
	mode := d.getWeights(w[:])

	switch mode {
	case secModeText:
		return getTextChunk(d, m, n)
	case secModeInt32:
		return getInt32Chunk(d, m, n)
	case secModeBinary:
		return getBinaryChunk(d, m, n)
	case secModeMixed:
		out := make([]byte, 0, n)
		prevMode := -1
		ci := 0
		for len(out) < n {
			rem := n - len(out)
			cw := chunkModeWeights(m, secIdx, rem, prevMode)
			cm := d.getWeights(cw[:])

			isRest := false
			if ci > 0 {
				isRest = d.getBit(3400)
			}
			var clen int
			if isRest {
				clen = rem
			} else if cm == secModeInt32 {
				maxK := rem / 4
				if ci == 0 && rem%4 == 0 {
					maxK--
				}
				clen = (int(getUniformAny(d, uint32(maxK))) + 1) * 4
			} else {
				maxL := rem
				if ci == 0 {
					maxL = rem - 1
				}
				clen = int(getUniformAny(d, uint32(maxL))) + 1
			}
			switch cm {
			case secModeText:
				out = append(out, getTextChunk(d, m, clen)...)
			case secModeInt32:
				out = append(out, getInt32Chunk(d, m, clen)...)
			case secModeBinary:
				out = append(out, getBinaryChunk(d, m, clen)...)
			}
			prevMode = cm
			ci++
		}
		return out
	}
	return nil
}
