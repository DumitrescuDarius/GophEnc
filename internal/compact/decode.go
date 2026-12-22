package compact

import (
	"encoding/binary"
	"fmt"

	"gophenc/internal/ir"
)

func zigzagDec(v uint32) int32 { return int32((v >> 1) ^ -(v & 1)) }

func getBits(d *ransDecoder, nbits int) uint32 {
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

func getClassed(d *ransDecoder, cdf []uint16) uint32 {
	nclasses := len(cdf) - 1
	c := d.getCDF(cdf)
	if c <= 3 {
		return uint32(c)
	}
	if c == nclasses-1 {
		return getBits(d, 32)
	}
	bits := c - 2
	return (1 << bits) + getBits(d, bits)
}

func getS32(d *ransDecoder, m *Model) int32 {
	return zigzagDec(getClassed(d, m.IntClassCDF[0][:]))
}

func getU32Small(d *ransDecoder, m *Model) uint32 {
	return getClassed(d, m.IntClassCDF[1][:])
}

func getDelta(d *ransDecoder, m *Model) int32 {
	return zigzagDec(getClassed(d, m.DeltaClassCDF[:]))
}

func getStackDisp8(d *ransDecoder, m *Model) int8 {
	if d.getBit(3600) {
		return int8(getS32(d, m) * 4)
	}
	return int8(getBits(d, 8))
}

func getSymName(d *ransDecoder, m *Model) string {
	id := d.getCDF(m.StdSymCDF[:])
	if id < stdSymCount {
		return stdSyms[id]
	}
	n := int(getU32Small(d, m))
	buf := make([]byte, n)
	for i := 0; i < n; i++ {
		if d.getBit(3200) {
			buf[i] = byte('a' + d.getUniform(26))
		} else {
			buf[i] = byte(getBits(d, 8))
		}
	}
	return string(buf)
}

func getSectionBytes(d *ransDecoder, m *Model, isRodata bool) []byte {
	n := int(getU32Small(d, m))
	useLZ := n >= 16
	buf := make([]byte, 0, n)
	var prev byte
	for len(buf) < n {
		if useLZ && len(buf) >= 4 && len(buf)+4 <= n {
			if d.getBit(256) {
				dist := int(d.getUniform(uint32(len(buf)))) + 1
				mlen := int(getU32Small(d, m)) + 4
				start := len(buf) - dist
				for k := 0; k < mlen && len(buf) < n; k++ {
					buf = append(buf, buf[start+k])
				}
				prev = buf[len(buf)-1]
				continue
			}
		}
		var b byte
		if isRodata {
			ctx := rodataCtxBucket(prev)
			b = byte(d.getCDF(m.RodataCDF[ctx][:]))
		} else {
			ctx := dataCtxBucket(prev, len(buf))
			b = byte(d.getCDF(m.DataCDF[ctx][:]))
		}
		buf = append(buf, b)
		prev = b
	}
	return buf
}

func getRelocOnly(d *ransDecoder, m *Model, numCSyms int, roLen, daLen, bssLen uint32, roStarts []uint32) immOrReloc {
	var irv immOrReloc
	irv.isReloc = true
	avail := availRelocKinds(numCSyms, roLen, daLen, bssLen)
	isText := true
	if len(avail) > 0 {
		isText = d.getBit(32)
	}
	if isText {
		irv.kind = 3
	} else if len(avail) == 1 {
		irv.kind = avail[0]
	} else {
		irv.kind = avail[d.getUniform(uint32(len(avail)))]
	}
	if irv.kind == 4 {
		if numCSyms > 1 {
			irv.symIdx = d.getUniform(uint32(numCSyms))
		}
		irv.addend = getS32(d, m)
		return irv
	}
	if irv.kind == 0 && len(roStarts) > 0 {
		if d.getBit(3900) {
			if len(roStarts) > 1 {
				irv.addend = int32(roStarts[d.getUniform(uint32(len(roStarts)))])
			} else {
				irv.addend = int32(roStarts[0])
			}
			return irv
		}
	}
	bound := sectionBound(irv.kind, roLen, daLen, bssLen)
	if bound > 0 && bound <= 2048 {
		if d.getBit(4000) {
			if irv.kind == 1 || irv.kind == 2 {
				if d.getBit(2400) {
					irv.addend = 0
					return irv
				}
				if bound >= 4 && d.getBit(3600) {
					irv.addend = int32(d.getUniform(bound/4+1) * 4)
					return irv
				}
			}
			irv.addend = int32(d.getUniform(bound + 1))
		} else {
			irv.addend = getS32(d, m)
		}
	} else {
		irv.addend = getS32(d, m)
	}
	return irv
}

func getImmOrReloc(d *ransDecoder, m *Model, relocProb uint16, numCSyms int, roLen, daLen, bssLen uint32, roStarts []uint32) immOrReloc {
	if !d.getBit(relocProb) {
		return immOrReloc{isReloc: false, lit: uint32(getS32(d, m))}
	}
	return getRelocOnly(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
}

func getMemOp(d *ransDecoder, m *Model, numCSyms int, roLen, daLen, bssLen uint32, roStarts []uint32) memOp {
	var mo memOp
	mo.mode = uint8(d.getCDF(m.MemModeCDF[:]))
	switch mo.mode {
	case 0, 1:
		mo.disp8 = getStackDisp8(d, m)
	case 2:
		mo.disp32 = getImmOrReloc(d, m, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
	case 3:
		mo.reg = uint8(d.getCDF(m.RegCDF[3][:]))
	case 4:
		mo.reg = uint8(d.getCDF(m.RegCDF[3][:]))
		mo.disp8 = int8(getS32(d, m))
	case 5:
		mo.ss = uint8(d.getUniform(4))
		mo.reg = uint8(d.getCDF(m.RegCDF[3][:]))
		mo.disp32 = getImmOrReloc(d, m, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
	}
	return mo
}

// emitMemOpBytes appends ModR/M + optional SIB + displacement bytes for mo
// with ModR/M reg field = regField. Returns (hasReloc, relocOffRelativeToModRM, disp32).
func emitMemOpBytes(dst *[]byte, regField int, mo memOp) (bool, int, immOrReloc) {
	rf := byte((regField & 7) << 3)
	switch mo.mode {
	case 0: // disp8(%ebp)
		*dst = append(*dst, 0x45|rf, byte(mo.disp8))
		return false, 0, immOrReloc{}
	case 1: // (%esp) or disp8(%esp)
		if mo.disp8 == 0 {
			*dst = append(*dst, 0x04|rf, 0x24)
		} else {
			*dst = append(*dst, 0x44|rf, 0x24, byte(mo.disp8))
		}
		return false, 0, immOrReloc{}
	case 2: // disp32
		*dst = append(*dst, 0x05|rf)
		if mo.disp32.isReloc {
			*dst = binary.LittleEndian.AppendUint32(*dst, 0)
			return true, 1, mo.disp32
		}
		*dst = binary.LittleEndian.AppendUint32(*dst, mo.disp32.lit)
		return false, 0, immOrReloc{}
	case 3: // (%reg)
		*dst = append(*dst, rf|(mo.reg&7))
		return false, 0, immOrReloc{}
	case 4: // disp8(%reg)
		*dst = append(*dst, 0x40|rf|(mo.reg&7), byte(mo.disp8))
		return false, 0, immOrReloc{}
	case 5: // disp32(,%reg,scale)
		sib := (mo.ss << 6) | ((mo.reg & 7) << 3) | 5
		*dst = append(*dst, 0x04|rf, sib)
		if mo.disp32.isReloc {
			*dst = binary.LittleEndian.AppendUint32(*dst, 0)
			return true, 2, mo.disp32
		}
		*dst = binary.LittleEndian.AppendUint32(*dst, mo.disp32.lit)
		return false, 0, immOrReloc{}
	}
	return false, 0, immOrReloc{}
}

type decBrKind uint8

const (
	decBrNone decBrKind = iota
	decBrJmp
	decBrJcc
	decBrLoop
	decBrCall
)

type decInsn struct {
	bytes     []byte
	brKind    decBrKind
	brSub     uint8 // cc for jcc, 0..3 for loop
	brTarget  int   // target instruction index
	hasReloc  bool
	relocOff  int
	relocType ir.RelocType
	relocIRV  immOrReloc
}

// Decode decompresses a .cmp bitstream into an ir.Program using DefaultModel.
func Decode(data []byte) (*ir.Program, error) {
	return DecodeWithModel(data, &DefaultModel)
}

// DecodeWithModel decompresses a .cmp bitstream using a caller-supplied Model.
func DecodeWithModel(data []byte, m *Model) (*ir.Program, error) {
	d, ok := newRansDecoder(data)
	if !ok {
		return nil, fmt.Errorf("compact stream too short")
	}

	prog := ir.NewProgram()

	// 1. Header flags
	hasData := d.getBit(2048)
	hasRodata := d.getBit(2400)
	hasBss := d.getBit(1200)
	hasExtraGlobs := d.getBit(1000)
	hasExt := d.getBit(3200)
	hasDataRelocs := d.getBit(200)
	mainAt0 := d.getBit(3600)

	// 2. Non-text sections
	if hasBss {
		prog.BssSize = getU32Small(d, m)
	}
	if hasRodata {
		prog.Rodata = getSectionBytes(d, m, true)
	}
	if hasData {
		prog.Data = getSectionBytes(d, m, false)
	}

	// 3. External symbols
	var compactToProg []int
	if hasExt {
		nExt := int(getU32Small(d, m))
		for k := 0; k < nExt; k++ {
			name := getSymName(d, m)
			sidx := prog.GetOrAddSym(name)
			compactToProg = append(compactToProg, sidx)
		}
	}

	// 4. Instruction count
	nins := int(getU32Small(d, m))

	// 5. Global symbols
	if mainAt0 {
		sidx := prog.GetOrAddSym("main")
		prog.Syms[sidx].IsDefined = true
		prog.Syms[sidx].IsGlobal = true
		prog.Syms[sidx].Section = ir.SecText
		prog.Syms[sidx].InsnIdx = 0
		compactToProg = append(compactToProg, sidx)
	}
	if hasExtraGlobs {
		nExtra := int(getU32Small(d, m))
		for k := 0; k < nExtra; k++ {
			name := getSymName(d, m)
			sec := ir.SectionID(d.getUniform(4) + 1)
			isHidden := d.getBit(200)
			sidx := prog.GetOrAddSym(name)
			prog.Syms[sidx].IsDefined = true
			prog.Syms[sidx].IsGlobal = true
			prog.Syms[sidx].IsHidden = isHidden
			prog.Syms[sidx].Section = sec
			if sec == ir.SecText {
				prog.Syms[sidx].InsnIdx = int(d.getUniform(uint32(nins + 1)))
			} else {
				prog.Syms[sidx].Value = getU32Small(d, m)
			}
			compactToProg = append(compactToProg, sidx)
		}
	}
	numCSyms := len(compactToProg)

	// Helper to map an immOrReloc to a (progSymIdx, addend) pair.
	var secAnchor [5]int
	for i := range secAnchor {
		secAnchor[i] = -1
	}
	resolveIRV := func(irv immOrReloc) (int, int32) {
		if irv.kind == 4 {
			if int(irv.symIdx) < len(compactToProg) {
				return compactToProg[irv.symIdx], irv.addend
			}
			return 0, irv.addend
		}
		var sec ir.SectionID
		switch irv.kind {
		case 0:
			sec = ir.SecRodata
		case 1:
			sec = ir.SecData
		case 2:
			sec = ir.SecBss
		default:
			sec = ir.SecText
		}
		if secAnchor[sec] < 0 {
			name := fmt.Sprintf("__sec_%d", sec)
			idx := len(prog.Syms)
			prog.Syms = append(prog.Syms, ir.Symbol{
				Name:      name,
				Section:   sec,
				Value:     0,
				IsDefined: true,
				IsGlobal:  false,
				InsnIdx:   -1,
			})
			secAnchor[sec] = idx
		}
		return secAnchor[sec], irv.addend
	}

	// 6. Decode instruction stream
	insns := make([]decInsn, 0, nins)
	prevCtx := 0
	roLen, daLen, bssLen := uint32(len(prog.Rodata)), uint32(len(prog.Data)), prog.BssSize
	roStarts := buildRodataStarts(prog.Rodata)

	nextOp := func() int {
		op := d.getCDF(m.OpCDF[prevCtx][:])
		prevCtx = visCtxBucket(op)
		return op
	}
	nextReg := func(ctx int) int { return d.getCDF(m.RegCDF[ctx][:]) }
	nextAlu := func() int { return d.getCDF(m.AluCDF[:]) }
	nextCC := func() int { return d.getCDF(m.CCCDF[:]) }

	for len(insns) < nins {
		i := len(insns)
		op := nextOp()
		switch op {
		case visPrologue:
			insns = append(insns,
				decInsn{bytes: []byte{0x55}},
				decInsn{bytes: []byte{0x89, 0xE5}},
			)
		case visEpilogue:
			insns = append(insns,
				decInsn{bytes: []byte{0xC9}},
				decInsn{bytes: []byte{0xC3}},
			)
		case visRetZero:
			insns = append(insns,
				decInsn{bytes: []byte{0x31, 0xC0}},
				decInsn{bytes: []byte{0xC3}},
			)
		case visLeaveRetZero:
			insns = append(insns,
				decInsn{bytes: []byte{0x31, 0xC0}},
				decInsn{bytes: []byte{0xC9}},
				decInsn{bytes: []byte{0xC3}},
			)
		case visExitSysXor:
			insns = append(insns,
				decInsn{bytes: []byte{0xB8, 0x01, 0x00, 0x00, 0x00}},
				decInsn{bytes: []byte{0x31, 0xDB}},
				decInsn{bytes: []byte{0xCD, 0x80}},
			)
		case visExitSysMov:
			insns = append(insns,
				decInsn{bytes: []byte{0xB8, 0x01, 0x00, 0x00, 0x00}},
				decInsn{bytes: []byte{0xBB, 0x00, 0x00, 0x00, 0x00}},
				decInsn{bytes: []byte{0xCD, 0x80}},
			)
		case visCallCleanup:
			isExt := d.getBit(3600)
			if isExt {
				var csym uint32
				if numCSyms > 1 {
					csym = d.getUniform(uint32(numCSyms))
				}
				d8 := getStackDisp8(d, m)
				insns = append(insns,
					decInsn{
						bytes:     []byte{0xE8, 0xFC, 0xFF, 0xFF, 0xFF},
						hasReloc:  true,
						relocOff:  1,
						relocType: ir.RelocPC32,
						relocIRV:  immOrReloc{isReloc: true, kind: 4, symIdx: csym, addend: -4},
					},
					decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
				)
			} else {
				delta := getDelta(d, m)
				d8 := getStackDisp8(d, m)
				insns = append(insns,
					decInsn{brKind: decBrCall, brTarget: i + int(delta)},
					decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
				)
			}
		case visRet:
			insns = append(insns, decInsn{bytes: []byte{0xC3}})
		case visLeave:
			insns = append(insns, decInsn{bytes: []byte{0xC9}})
		case visCltd:
			insns = append(insns, decInsn{bytes: []byte{0x99}})
		case visInt80:
			insns = append(insns, decInsn{bytes: []byte{0xCD, 0x80}})
		case visPushR:
			r := nextReg(0)
			insns = append(insns, decInsn{bytes: []byte{byte(0x50 + r)}})
		case visPopR:
			r := nextReg(0)
			insns = append(insns, decInsn{bytes: []byte{byte(0x58 + r)}})
		case visIncDecR:
			isDec := d.getBit(1400)
			r := nextReg(0)
			base := byte(0x40)
			if isDec {
				base = 0x48
			}
			insns = append(insns, decInsn{bytes: []byte{base + byte(r)}})
		case visPushI8:
			v := int8(getS32(d, m))
			insns = append(insns, decInsn{bytes: []byte{0x6A, byte(v)}})
		case visPushI32:
			irv := getImmOrReloc(d, m, 3800, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{0x68, 0, 0, 0, 0}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc = true
				di.relocOff = 1
				di.relocType = ir.Reloc32
				di.relocIRV = irv
			} else {
				binary.LittleEndian.PutUint32(b[1:5], irv.lit)
			}
			insns = append(insns, di)
		case visPushEbp:
			d8 := getStackDisp8(d, m)
			insns = append(insns, decInsn{bytes: []byte{0xFF, 0x75, byte(d8)}})
		case visPushAbs:
			irv := getImmOrReloc(d, m, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{0xFF, 0x35, 0, 0, 0, 0}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc = true
				di.relocOff = 2
				di.relocType = ir.Reloc32
				di.relocIRV = irv
			} else {
				binary.LittleEndian.PutUint32(b[2:6], irv.lit)
			}
			insns = append(insns, di)
		case visMovI32R:
			r := nextReg(1)
			irv := getImmOrReloc(d, m, 1600, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{byte(0xB8 + r), 0, 0, 0, 0}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc = true
				di.relocOff = 1
				di.relocType = ir.Reloc32
				di.relocIRV = irv
			} else {
				binary.LittleEndian.PutUint32(b[1:5], irv.lit)
			}
			insns = append(insns, di)
		case visMovRR:
			r1 := nextReg(1)
			r2 := nextReg(3)
			insns = append(insns, decInsn{bytes: []byte{0x89, byte(0xC0 | (r1 << 3) | r2)}})
		case visMovEbpR:
			r := nextReg(1)
			d8 := getStackDisp8(d, m)
			insns = append(insns, decInsn{bytes: []byte{0x8B, byte(0x45 | (r << 3)), byte(d8)}})
		case visMovREbp:
			r := nextReg(1)
			d8 := getStackDisp8(d, m)
			insns = append(insns, decInsn{bytes: []byte{0x89, byte(0x45 | (r << 3)), byte(d8)}})
		case visMovEspR:
			r := nextReg(1)
			d8 := getStackDisp8(d, m)
			if d8 == 0 {
				insns = append(insns, decInsn{bytes: []byte{0x8B, byte(0x04 | (r << 3)), 0x24}})
			} else {
				insns = append(insns, decInsn{bytes: []byte{0x8B, byte(0x44 | (r << 3)), 0x24, byte(d8)}})
			}
		case visMovREsp:
			r := nextReg(1)
			d8 := getStackDisp8(d, m)
			if d8 == 0 {
				insns = append(insns, decInsn{bytes: []byte{0x89, byte(0x04 | (r << 3)), 0x24}})
			} else {
				insns = append(insns, decInsn{bytes: []byte{0x89, byte(0x44 | (r << 3)), 0x24, byte(d8)}})
			}
		case visMovAbsR:
			r := nextReg(1)
			irv := getImmOrReloc(d, m, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
			var b []byte
			off := 1
			if r == 0 {
				b = []byte{0xA1, 0, 0, 0, 0}
			} else {
				b = []byte{0x8B, byte(0x05 | (r << 3)), 0, 0, 0, 0}
				off = 2
			}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc = true
				di.relocOff = off
				di.relocType = ir.Reloc32
				di.relocIRV = irv
			} else {
				binary.LittleEndian.PutUint32(b[off:off+4], irv.lit)
			}
			insns = append(insns, di)
		case visMovRAbs:
			r := nextReg(1)
			irv := getImmOrReloc(d, m, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
			var b []byte
			off := 1
			if r == 0 {
				b = []byte{0xA3, 0, 0, 0, 0}
			} else {
				b = []byte{0x89, byte(0x05 | (r << 3)), 0, 0, 0, 0}
				off = 2
			}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc = true
				di.relocOff = off
				di.relocType = ir.Reloc32
				di.relocIRV = irv
			} else {
				binary.LittleEndian.PutUint32(b[off:off+4], irv.lit)
			}
			insns = append(insns, di)
		case visZeroReg:
			r := nextReg(2)
			insns = append(insns, decInsn{bytes: []byte{0x31, byte(0xC0 | (r << 3) | r)}})
		case visTestSelf:
			r := nextReg(2)
			insns = append(insns, decInsn{bytes: []byte{0x85, byte(0xC0 | (r << 3) | r)}})
		case visSubEspI8:
			d8 := getStackDisp8(d, m)
			insns = append(insns, decInsn{bytes: []byte{0x83, 0xEC, byte(d8)}})
		case visAddEspI8:
			d8 := getStackDisp8(d, m)
			insns = append(insns, decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}})
		case visAluI8R:
			alu := nextAlu()
			r := nextReg(2)
			v := int8(getS32(d, m))
			insns = append(insns, decInsn{bytes: []byte{0x83, byte(0xC0 | (alu << 3) | r), byte(v)}})
		case visAluI32R:
			alu := nextAlu()
			r := nextReg(2)
			irv := getImmOrReloc(d, m, 600, numCSyms, roLen, daLen, bssLen, roStarts)
			var b []byte
			off := 1
			if r == 0 {
				b = []byte{byte(alu*8 + 5), 0, 0, 0, 0}
			} else {
				b = []byte{0x81, byte(0xC0 | (alu << 3) | r), 0, 0, 0, 0}
				off = 2
			}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc = true
				di.relocOff = off
				di.relocType = ir.Reloc32
				di.relocIRV = irv
			} else {
				binary.LittleEndian.PutUint32(b[off:off+4], irv.lit)
			}
			insns = append(insns, di)
		case visAluRR:
			alu := nextAlu()
			r1 := nextReg(2)
			r2 := nextReg(3)
			insns = append(insns, decInsn{bytes: []byte{byte(alu*8 + 1), byte(0xC0 | (r1 << 3) | r2)}})
		case visAluAbsR:
			alu := nextAlu()
			r := nextReg(2)
			irv := getImmOrReloc(d, m, 3950, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{byte(alu*8 + 3), byte(0x05 | (r << 3)), 0, 0, 0, 0}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc = true
				di.relocOff = 2
				di.relocType = ir.Reloc32
				di.relocIRV = irv
			} else {
				binary.LittleEndian.PutUint32(b[2:6], irv.lit)
			}
			insns = append(insns, di)
		case visUnaryShiftR:
			isShift := d.getBit(2048)
			if !isShift {
				ext := int(d.getUniform(6)) + 2
				r := nextReg(2)
				insns = append(insns, decInsn{bytes: []byte{0xF7, byte(0xC0 | (ext << 3) | r)}})
			} else {
				ext := int(d.getUniform(8))
				r := nextReg(2)
				cnt := getU32Small(d, m)
				if cnt == 1 {
					insns = append(insns, decInsn{bytes: []byte{0xD1, byte(0xC0 | (ext << 3) | r)}})
				} else {
					insns = append(insns, decInsn{bytes: []byte{0xC1, byte(0xC0 | (ext << 3) | r), byte(cnt)}})
				}
			}
		case visCall:
			isExt := d.getBit(3600)
			if isExt {
				var csym uint32
				if numCSyms > 1 {
					csym = d.getUniform(uint32(numCSyms))
				}
				insns = append(insns, decInsn{
					bytes:     []byte{0xE8, 0xFC, 0xFF, 0xFF, 0xFF},
					hasReloc:  true,
					relocOff:  1,
					relocType: ir.RelocPC32,
					relocIRV:  immOrReloc{isReloc: true, kind: 4, symIdx: csym, addend: -4},
				})
			} else {
				delta := getDelta(d, m)
				insns = append(insns, decInsn{brKind: decBrCall, brTarget: i + int(delta)})
			}
		case visJmp:
			delta := getDelta(d, m)
			insns = append(insns, decInsn{brKind: decBrJmp, brTarget: i + int(delta)})
		case visJcc:
			cc := uint8(nextCC())
			delta := getDelta(d, m)
			insns = append(insns, decInsn{brKind: decBrJcc, brSub: cc, brTarget: i + int(delta)})
		case visLoop:
			sub := uint8(d.getUniform(4))
			delta := getDelta(d, m)
			insns = append(insns, decInsn{brKind: decBrLoop, brSub: sub, brTarget: i + int(delta)})
		case visMovMemR:
			r := nextReg(1)
			mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{0x8B}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visMovRMem:
			r := nextReg(1)
			mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{0x89}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visMovI32Mem:
			mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
			immIRV := getImmOrReloc(d, m, 600, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{0xC7}
			hasR, roff, dispIRV := emitMemOpBytes(&b, 0, mo)
			immOff := len(b)
			if immIRV.isReloc {
				b = binary.LittleEndian.AppendUint32(b, 0)
			} else {
				b = binary.LittleEndian.AppendUint32(b, immIRV.lit)
			}
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, dispIRV
			} else if immIRV.isReloc {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, immOff, ir.Reloc32, immIRV
			}
			insns = append(insns, di)
		case visAluIMem:
			alu := nextAlu()
			isImm8 := d.getBit(2048)
			mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
			opByte := byte(0x81)
			if isImm8 {
				opByte = 0x83
			}
			b := []byte{opByte}
			hasR, roff, dispIRV := emitMemOpBytes(&b, alu, mo)
			di := decInsn{}
			if isImm8 {
				v := int8(getS32(d, m))
				b = append(b, byte(v))
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, dispIRV
				}
			} else {
				immIRV := getImmOrReloc(d, m, 600, numCSyms, roLen, daLen, bssLen, roStarts)
				immOff := len(b)
				if immIRV.isReloc {
					b = binary.LittleEndian.AppendUint32(b, 0)
				} else {
					b = binary.LittleEndian.AppendUint32(b, immIRV.lit)
				}
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, dispIRV
				} else if immIRV.isReloc {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, immOff, ir.Reloc32, immIRV
				}
			}
			di.bytes = b
			insns = append(insns, di)
		case visAluMemR:
			alu := nextAlu()
			r := nextReg(2)
			mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{byte(alu*8 + 3)}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visLeaMemR:
			r := nextReg(1)
			mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{0x8D}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visX87Mem:
			xid := d.getUniform(5)
			mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
			b := []byte{x87Tbl[xid][0]}
			hasR, roff, irv := emitMemOpBytes(&b, int(x87Tbl[xid][1]), mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visSSEOp:
			sid := d.getUniform(uint32(len(sseTbl)))
			isReg := d.getBit(2048)
			regF := int(d.getUniform(8))
			var b []byte
			if sseTbl[sid][0] != 0 {
				b = append(b, sseTbl[sid][0])
			}
			b = append(b, 0x0F, sseTbl[sid][1])
			modrmP := len(b)
			di := decInsn{}
			if isReg {
				rm := int(d.getUniform(8))
				b = append(b, byte(0xC0|(regF<<3)|rm))
			} else {
				mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
				hasR, roff, irv := emitMemOpBytes(&b, regF, mo)
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, modrmP+roff, ir.Reloc32, irv
				}
			}
			di.bytes = b
			insns = append(insns, di)
		case visPrologSub:
			d8 := getStackDisp8(d, m)
			insns = append(insns,
				decInsn{bytes: []byte{0x55}},
				decInsn{bytes: []byte{0x89, 0xE5}},
				decInsn{bytes: []byte{0x83, 0xEC, byte(d8)}},
			)
		case visPushI32CallCleanup:
			irv := getImmOrReloc(d, m, 3900, numCSyms, roLen, daLen, bssLen, roStarts)
			var csym uint32
			if numCSyms > 1 {
				csym = d.getUniform(uint32(numCSyms))
			}
			d8 := getStackDisp8(d, m)
			b := []byte{0x68, 0, 0, 0, 0}
			di0 := decInsn{bytes: b}
			if irv.isReloc {
				di0.hasReloc, di0.relocOff, di0.relocType, di0.relocIRV = true, 1, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[1:5], irv.lit)
			}
			insns = append(insns,
				di0,
				decInsn{
					bytes:     []byte{0xE8, 0xFC, 0xFF, 0xFF, 0xFF},
					hasReloc:  true,
					relocOff:  1,
					relocType: ir.RelocPC32,
					relocIRV:  immOrReloc{isReloc: true, kind: 4, symIdx: csym, addend: -4},
				},
				decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
			)
		case visPushI32Call:
			irv := getImmOrReloc(d, m, 3900, numCSyms, roLen, daLen, bssLen, roStarts)
			var csym uint32
			if numCSyms > 1 {
				csym = d.getUniform(uint32(numCSyms))
			}
			b := []byte{0x68, 0, 0, 0, 0}
			di0 := decInsn{bytes: b}
			if irv.isReloc {
				di0.hasReloc, di0.relocOff, di0.relocType, di0.relocIRV = true, 1, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[1:5], irv.lit)
			}
			insns = append(insns,
				di0,
				decInsn{
					bytes:     []byte{0xE8, 0xFC, 0xFF, 0xFF, 0xFF},
					hasReloc:  true,
					relocOff:  1,
					relocType: ir.RelocPC32,
					relocIRV:  immOrReloc{isReloc: true, kind: 4, symIdx: csym, addend: -4},
				},
			)
		case visCmpI8RJcc:
			r := nextReg(2)
			v := int8(getS32(d, m))
			cc := uint8(nextCC())
			delta := getDelta(d, m)
			insns = append(insns,
				decInsn{bytes: []byte{0x83, byte(0xF8 | r), byte(v)}},
				decInsn{brKind: decBrJcc, brSub: cc, brTarget: (i + 1) + int(delta)},
			)
		case visTestSelfJcc:
			r := nextReg(2)
			cc := uint8(nextCC())
			delta := getDelta(d, m)
			insns = append(insns,
				decInsn{bytes: []byte{0x85, byte(0xC0 | (r << 3) | r)}},
				decInsn{brKind: decBrJcc, brSub: cc, brTarget: (i + 1) + int(delta)},
			)
		case visIncDecJcc:
			isDec := d.getBit(2800)
			r := nextReg(0)
			cc := uint8(nextCC())
			delta := getDelta(d, m)
			base := byte(0x40)
			if isDec {
				base = 0x48
			}
			insns = append(insns,
				decInsn{bytes: []byte{base + byte(r)}},
				decInsn{brKind: decBrJcc, brSub: cc, brTarget: (i + 1) + int(delta)},
			)
		case visMovzxSx:
			kind := d.getUniform(4)
			op2 := [4]byte{0xB6, 0xB7, 0xBE, 0xBF}[kind]
			isReg := d.getBit(1600)
			r := nextReg(1)
			b := []byte{0x0F, op2}
			di := decInsn{}
			if isReg {
				rm := nextReg(3)
				b = append(b, byte(0xC0|(r<<3)|rm))
			} else {
				mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
				hasR, roff, irv := emitMemOpBytes(&b, r, mo)
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 2+roff, ir.Reloc32, irv
				}
			}
			di.bytes = b
			insns = append(insns, di)
		case visImul:
			kind := d.getUniform(3)
			switch kind {
			case 0:
				isReg := d.getBit(2048)
				r := nextReg(2)
				b := []byte{0x0F, 0xAF}
				di := decInsn{}
				if isReg {
					rm := nextReg(3)
					b = append(b, byte(0xC0|(r<<3)|rm))
				} else {
					mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
					hasR, roff, irv := emitMemOpBytes(&b, r, mo)
					if hasR {
						di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 2+roff, ir.Reloc32, irv
					}
				}
				di.bytes = b
				insns = append(insns, di)
			case 1:
				r := nextReg(2)
				rm := nextReg(3)
				v := int8(getS32(d, m))
				insns = append(insns, decInsn{bytes: []byte{0x6B, byte(0xC0 | (r << 3) | rm), byte(v)}})
			case 2:
				r := nextReg(2)
				rm := nextReg(3)
				v := uint32(getS32(d, m))
				b := []byte{0x69, byte(0xC0 | (r << 3) | rm), 0, 0, 0, 0}
				binary.LittleEndian.PutUint32(b[2:6], v)
				insns = append(insns, decInsn{bytes: b})
			}
		case visByteOp:
			kind := d.getUniform(6)
			switch kind {
			case 0:
				r := nextReg(1)
				v := int8(getS32(d, m))
				insns = append(insns, decInsn{bytes: []byte{byte(0xB0 + r), byte(v)}})
			case 1:
				r1 := nextReg(1)
				r2 := nextReg(3)
				insns = append(insns, decInsn{bytes: []byte{0x88, byte(0xC0 | (r1 << 3) | r2)}})
			case 2, 3:
				r := nextReg(1)
				mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
				opByte := byte(0x88)
				if kind == 3 {
					opByte = 0x8A
				}
				b := []byte{opByte}
				hasR, roff, irv := emitMemOpBytes(&b, r, mo)
				di := decInsn{bytes: b}
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
				}
				insns = append(insns, di)
			case 4:
				mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
				v := int8(getS32(d, m))
				b := []byte{0xC6}
				hasR, roff, irv := emitMemOpBytes(&b, 0, mo)
				b = append(b, byte(v))
				di := decInsn{bytes: b}
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
				}
				insns = append(insns, di)
			case 5:
				alu := nextAlu()
				isReg := d.getBit(2048)
				if isReg {
					r := nextReg(2)
					v := int8(getS32(d, m))
					if r == 0 {
						insns = append(insns, decInsn{bytes: []byte{byte(alu*8 + 4), byte(v)}})
					} else {
						insns = append(insns, decInsn{bytes: []byte{0x80, byte(0xC0 | (alu << 3) | r), byte(v)}})
					}
				} else {
					mo := getMemOp(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
					v := int8(getS32(d, m))
					b := []byte{0x80}
					hasR, roff, irv := emitMemOpBytes(&b, alu, mo)
					b = append(b, byte(v))
					di := decInsn{bytes: b}
					if hasR {
						di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
					}
					insns = append(insns, di)
				}
			}
		case visMiscShort:
			kind := d.getUniform(4)
			switch kind {
			case 0:
				r := nextReg(1)
				insns = append(insns, decInsn{bytes: []byte{byte(0x90 + r)}})
			case 1:
				cc := nextCC()
				r := nextReg(1)
				insns = append(insns, decInsn{bytes: []byte{0x0F, byte(0x90 + cc), byte(0xC0 | r)}})
			case 2:
				mid := d.getUniform(uint32(len(misc1ByteTbl)))
				insns = append(insns, decInsn{bytes: []byte{misc1ByteTbl[mid]}})
			case 3:
				mid := d.getUniform(10)
				insns = append(insns, decInsn{bytes: []byte{0xF3, misc1ByteTbl[mid]}})
			}
		case visPushRPushI32CallCleanup:
			r := nextReg(0)
			irv := getImmOrReloc(d, m, 3900, numCSyms, roLen, daLen, bssLen, roStarts)
			var csym uint32
			if numCSyms > 1 {
				csym = d.getUniform(uint32(numCSyms))
			}
			d8 := getStackDisp8(d, m)
			b := []byte{0x68, 0, 0, 0, 0}
			di1 := decInsn{bytes: b}
			if irv.isReloc {
				di1.hasReloc, di1.relocOff, di1.relocType, di1.relocIRV = true, 1, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[1:5], irv.lit)
			}
			insns = append(insns,
				decInsn{bytes: []byte{byte(0x50 + r)}},
				di1,
				decInsn{
					bytes:     []byte{0xE8, 0xFC, 0xFF, 0xFF, 0xFF},
					hasReloc:  true,
					relocOff:  1,
					relocType: ir.RelocPC32,
					relocIRV:  immOrReloc{isReloc: true, kind: 4, symIdx: csym, addend: -4},
				},
				decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
			)
		case visPushRPushI32Call:
			r := nextReg(0)
			irv := getImmOrReloc(d, m, 3900, numCSyms, roLen, daLen, bssLen, roStarts)
			var csym uint32
			if numCSyms > 1 {
				csym = d.getUniform(uint32(numCSyms))
			}
			b := []byte{0x68, 0, 0, 0, 0}
			di1 := decInsn{bytes: b}
			if irv.isReloc {
				di1.hasReloc, di1.relocOff, di1.relocType, di1.relocIRV = true, 1, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[1:5], irv.lit)
			}
			insns = append(insns,
				decInsn{bytes: []byte{byte(0x50 + r)}},
				di1,
				decInsn{
					bytes:     []byte{0xE8, 0xFC, 0xFF, 0xFF, 0xFF},
					hasReloc:  true,
					relocOff:  1,
					relocType: ir.RelocPC32,
					relocIRV:  immOrReloc{isReloc: true, kind: 4, symIdx: csym, addend: -4},
				},
			)
		case visCopy:
			dist := int(d.getUniform(uint32(i))) + 1
			mlen := int(getU32Small(d, m)) + 2
			start := i - dist
			for k := 0; k < mlen; k++ {
				src := insns[start+k]
				cp := src
				if len(src.bytes) > 0 {
					cp.bytes = append([]byte(nil), src.bytes...)
				}
				insns = append(insns, cp)
			}
		case visRaw:
			blen := int(d.getUniform(15)) + 1
			hasR := d.getBit(1200)
			roff := -1
			var rtype ir.RelocType
			var irv immOrReloc
			if hasR {
				roff = int(d.getUniform(uint32(blen)))
				if d.getBit(400) {
					rtype = ir.RelocPC32
				} else {
					rtype = ir.Reloc32
				}
				irv = getRelocOnly(d, m, numCSyms, roLen, daLen, bssLen, roStarts)
			}
			b := make([]byte, blen)
			for k := 0; k < blen; k++ {
				if hasR && k >= roff && k < roff+4 {
					continue
				}
				b[k] = byte(d.getCDF(m.RawByteCDF[:]))
			}
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, roff, rtype, irv
			}
			insns = append(insns, di)
		default:
			return nil, fmt.Errorf("unknown VIS opcode %d", op)
		}
	}

	// 7. Iterative branch relaxation to reconstruct exact rel8/rel32 bytes
	nearBr := make([]bool, len(insns))
	offs := make([]uint32, len(insns)+1)
	insnLen := func(idx int) uint32 {
		di := &insns[idx]
		switch di.brKind {
		case decBrJmp:
			if nearBr[idx] {
				return 5
			}
			return 2
		case decBrJcc:
			if nearBr[idx] {
				return 6
			}
			return 2
		case decBrLoop:
			return 2
		case decBrCall:
			return 5
		default:
			return uint32(len(di.bytes))
		}
	}
	for iter := 0; iter < 64; iter++ {
		var cur uint32
		for i := range insns {
			offs[i] = cur
			cur += insnLen(i)
		}
		offs[len(insns)] = cur
		changed := false
		for i := range insns {
			di := &insns[i]
			if !nearBr[i] && (di.brKind == decBrJmp || di.brKind == decBrJcc) {
				if di.brTarget >= 0 && di.brTarget <= len(insns) {
					rel := int64(offs[di.brTarget]) - int64(offs[i]+2)
					if rel < -128 || rel > 127 {
						nearBr[i] = true
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	// Emit final .text bytes and .text relocations
	prog.Text = make([]byte, 0, offs[len(insns)])
	for i := range insns {
		di := &insns[i]
		off := offs[i]
		switch di.brKind {
		case decBrJmp:
			if !nearBr[i] {
				rel := int32(offs[di.brTarget]) - int32(off+2)
				prog.Text = append(prog.Text, 0xEB, byte(int8(rel)))
			} else {
				rel := int32(offs[di.brTarget]) - int32(off+5)
				prog.Text = append(prog.Text, 0xE9)
				prog.Text = binary.LittleEndian.AppendUint32(prog.Text, uint32(rel))
			}
		case decBrJcc:
			if !nearBr[i] {
				rel := int32(offs[di.brTarget]) - int32(off+2)
				prog.Text = append(prog.Text, 0x70+di.brSub, byte(int8(rel)))
			} else {
				rel := int32(offs[di.brTarget]) - int32(off+6)
				prog.Text = append(prog.Text, 0x0F, 0x80+di.brSub)
				prog.Text = binary.LittleEndian.AppendUint32(prog.Text, uint32(rel))
			}
		case decBrLoop:
			rel := int32(offs[di.brTarget]) - int32(off+2)
			prog.Text = append(prog.Text, 0xE0+di.brSub, byte(int8(rel)))
		case decBrCall:
			rel := int32(offs[di.brTarget]) - int32(off+5)
			prog.Text = append(prog.Text, 0xE8)
			prog.Text = binary.LittleEndian.AppendUint32(prog.Text, uint32(rel))
		default:
			prog.Text = append(prog.Text, di.bytes...)
			if di.hasReloc {
				sidx, addend := resolveIRV(di.relocIRV)
				prog.AddReloc(ir.SecText, off+uint32(di.relocOff), di.relocType, sidx, addend)
			}
		}
	}

	// Resolve .text global symbol byte offsets
	for i := range prog.Syms {
		s := &prog.Syms[i]
		if s.IsDefined && s.Section == ir.SecText && s.InsnIdx >= 0 && s.InsnIdx <= len(insns) {
			s.Value = offs[s.InsnIdx]
		}
	}

	// 8. Non-.text relocations
	if hasDataRelocs {
		nDataRelocs := int(getU32Small(d, m))
		for k := 0; k < nDataRelocs; k++ {
			sec := ir.SecData
			if d.getBit(1024) {
				sec = ir.SecRodata
			}
			roff := getU32Small(d, m)
			var irv immOrReloc
			irv.isReloc = true
			irv.kind = uint8(d.getUniform(5))
			if irv.kind == 4 && numCSyms > 1 {
				irv.symIdx = d.getUniform(uint32(numCSyms))
			}
			irv.addend = getS32(d, m)
			sidx, addend := resolveIRV(irv)
			prog.AddReloc(sec, roff, ir.Reloc32, sidx, addend)
		}
	}

	return prog, nil
}
