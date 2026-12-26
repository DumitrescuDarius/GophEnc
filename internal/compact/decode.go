package compact

import (
	"encoding/binary"
	"fmt"

	"gophenc/internal/ir"
)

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

func decInsnToCached(di decInsn) cachedInsn {
	cb := append([]byte(nil), di.bytes...)
	if di.hasReloc {
		for k := di.relocOff; k < di.relocOff+4 && k < len(cb); k++ {
			cb[k] = 0
		}
	}
	return cachedInsn{
		bytes:     cb,
		hasReloc:  di.hasReloc,
		relocOff:  di.relocOff,
		relocType: di.relocType,
		relocIRV:  di.relocIRV,
	}
}

// Decode decompresses a .cmp bitstream into an ir.Program using DefaultModel.
func Decode(data []byte) (*ir.Program, error) {
	return DecodeWithModel(data, &DefaultModel)
}

// DecodeWithModel decompresses a .cmp bitstream using a caller-supplied Model.
func DecodeWithModel(data []byte, m *Model) (*ir.Program, error) {
	d := newACDecoder(data)
	prog := ir.NewProgram()

	// 1. Joint Header flags
	hasExt := d.getBit(m.HdrBitProb[0])
	extOff := 0
	if hasExt {
		extOff = 1
	}
	hasData := d.getBit(m.HdrBitProb[1+extOff])
	hasRodata := d.getBit(m.HdrBitProb[3+extOff])
	hasBss := d.getBit(m.HdrBitProb[5])
	hasExtraGlobs := d.getBit(m.HdrBitProb[6])
	hasDataRelocs := d.getBit(m.HdrBitProb[7])
	mainAt0 := d.getBit(m.HdrBitProb[8+extOff])

	// 2. Non-text sections
	if hasBss {
		if d.getBit(3400) {
			prog.BssSize = (getU32Ctx(d, m, intCtxLen, 0x3FFFFFFF) + 1) * 4
		} else {
			prog.BssSize = getU32Ctx(d, m, intCtxLen, 0xFFFFFFFF) + 1
		}
	}
	if hasRodata {
		prog.Rodata = getSectionBytes(d, m, true)
	}
	if hasData {
		prog.Data = getSectionBytes(d, m, false)
	}

	// 3. External symbols (with duplicate StdSym exclusion)
	var compactToProg []int
	var extSymPrior []uint32
	if hasExt {
		nExt := int(getU32Ctx(d, m, intCtxSmall, 0xFFFFFFFF)) + 1
		extSymPrior = make([]uint32, nExt)
		var usedExt [stdSymCount]bool
		for k := 0; k < nExt; k++ {
			name, prior := getSymNameExcl(d, m, &usedExt)
			sidx := prog.GetOrAddSym(name)
			compactToProg = append(compactToProg, sidx)
			extSymPrior[k] = prior
		}
	}
	numExt := len(compactToProg)

	// 4. Global symbols (names & non-.text values upfront; .text InsnIdx after visEOF)
	if mainAt0 {
		sidx := prog.GetOrAddSym("main")
		prog.Syms[sidx].IsDefined = true
		prog.Syms[sidx].IsGlobal = true
		prog.Syms[sidx].Section = ir.SecText
		prog.Syms[sidx].InsnIdx = 0
		compactToProg = append(compactToProg, sidx)
	}
	var extraTextGlobs []int
	if hasExtraGlobs {
		nExtra := int(getU32Ctx(d, m, intCtxSmall, 0xFFFFFFFF)) + 1
		for k := 0; k < nExtra; k++ {
			name, _ := getSymNameExcl(d, m, nil)
			sec := ir.SectionID(d.getUniform(4) + 1)
			isHidden := d.getBit(200)
			sidx := prog.GetOrAddSym(name)
			prog.Syms[sidx].IsDefined = true
			prog.Syms[sidx].IsGlobal = true
			prog.Syms[sidx].IsHidden = isHidden
			prog.Syms[sidx].Section = sec
			if sec == ir.SecText {
				extraTextGlobs = append(extraTextGlobs, sidx)
			} else {
				prog.Syms[sidx].Value = getU32Ctx(d, m, intCtxLen, 0xFFFFFFFF)
			}
			compactToProg = append(compactToProg, sidx)
		}
	}
	numCSyms := len(compactToProg)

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

	makePushI32 := func(irv immOrReloc) decInsn {
		b := []byte{0x68, 0, 0, 0, 0}
		di := decInsn{bytes: b}
		if irv.isReloc {
			di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1, ir.Reloc32, irv
		} else {
			binary.LittleEndian.PutUint32(b[1:5], irv.lit)
		}
		return di
	}
	makePushAbs := func(irv immOrReloc) decInsn {
		b := []byte{0xFF, 0x35, 0, 0, 0, 0}
		di := decInsn{bytes: b}
		if irv.isReloc {
			di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 2, ir.Reloc32, irv
		} else {
			binary.LittleEndian.PutUint32(b[2:6], irv.lit)
		}
		return di
	}
	makeExtCall := func(csym uint32) decInsn {
		return decInsn{
			bytes:     []byte{0xE8, 0xFC, 0xFF, 0xFF, 0xFF},
			hasReloc:  true,
			relocOff:  1,
			relocType: ir.RelocPC32,
			relocIRV:  immOrReloc{isReloc: true, kind: 4, symIdx: csym, addend: -4},
		}
	}

	// 5. Decode instruction stream until visEOF
	insns := make([]decInsn, 0, 64)
	cs := newCodecState(m, nil, numExt, numCSyms, prog.Rodata, prog.Data, prog.BssSize, extSymPrior)

	for {
		i := len(insns)
		oldLen := i
		op := cs.getOp(d, i)
		if op == visEOF {
			break
		}
		switch op {
		case visPrologue:
			cs.callStack = 0
			insns = append(insns,
				decInsn{bytes: []byte{0x55}},
				decInsn{bytes: []byte{0x89, 0xE5}},
			)
		case visEpilogue:
			cs.clearShadowStack()
			insns = append(insns,
				decInsn{bytes: []byte{0xC9}},
				decInsn{bytes: []byte{0xC3}},
			)
		case visRetZero:
			cs.clearShadowStack()
			insns = append(insns,
				decInsn{bytes: []byte{0x31, 0xC0}},
				decInsn{bytes: []byte{0xC3}},
			)
		case visLeaveRetZero:
			cs.clearShadowStack()
			insns = append(insns,
				decInsn{bytes: []byte{0x31, 0xC0}},
				decInsn{bytes: []byte{0xC9}},
				decInsn{bytes: []byte{0xC3}},
			)
		case visPopRetZero:
			r := cs.getPopReg(d)
			cs.clearShadowStack()
			insns = append(insns,
				decInsn{bytes: []byte{byte(0x58 + r)}},
				decInsn{bytes: []byte{0x31, 0xC0}},
				decInsn{bytes: []byte{0xC3}},
			)
		case visPushCalleeSave:
			if cs.getSubBit(d, 0) {
				cs.pushShadowReg(3)
				cs.pushShadowReg(6)
				cs.pushShadowReg(7)
				insns = append(insns,
					decInsn{bytes: []byte{0x53}},
					decInsn{bytes: []byte{0x56}},
					decInsn{bytes: []byte{0x57}},
				)
			} else {
				cs.pushShadowReg(6)
				cs.pushShadowReg(7)
				insns = append(insns,
					decInsn{bytes: []byte{0x56}},
					decInsn{bytes: []byte{0x57}},
				)
			}
		case visExitSys:
			isXor := cs.getSubBit(d, 1)
			cs.clearShadowStack()
			if isXor {
				insns = append(insns,
					decInsn{bytes: []byte{0xB8, 0x01, 0x00, 0x00, 0x00}},
					decInsn{bytes: []byte{0x31, 0xDB}},
					decInsn{bytes: []byte{0xCD, 0x80}},
				)
			} else {
				insns = append(insns,
					decInsn{bytes: []byte{0xB8, 0x01, 0x00, 0x00, 0x00}},
					decInsn{bytes: []byte{0xBB, 0x00, 0x00, 0x00, 0x00}},
					decInsn{bytes: []byte{0xCD, 0x80}},
				)
			}
		case visCallCleanup:
			if cs.getSubBit(d, 2) {
				csym := cs.getCallSym(d)
				d8 := cs.getCallCleanupAdj(d, 0)
				insns = append(insns,
					makeExtCall(csym),
					decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
				)
			} else {
				tgt := cs.getBranchTarget(d, 3, i)
				d8 := cs.getCallCleanupAdj(d, 0)
				insns = append(insns,
					decInsn{brKind: decBrCall, brTarget: tgt},
					decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
				)
			}
		case visRet:
			cs.clearShadowStack()
			insns = append(insns, decInsn{bytes: []byte{0xC3}})
		case visInt80:
			cs.callStack = 0
			insns = append(insns, decInsn{bytes: []byte{0xCD, 0x80}})
		case visPushR:
			r := cs.getReg(d, regCtxPushPop)
			cs.pushShadowReg(r)
			cs.addCallStack(4)
			insns = append(insns, decInsn{bytes: []byte{byte(0x50 + r)}})
		case visPopR:
			r := cs.getPopReg(d)
			cs.addCallStack(-4)
			insns = append(insns, decInsn{bytes: []byte{byte(0x58 + r)}})
		case visIncDecR:
			isDec := cs.getSubBit(d, 6)
			r := cs.getReg(d, regCtxIncDec)
			base := byte(0x40)
			if isDec {
				base = 0x48
			}
			insns = append(insns, decInsn{bytes: []byte{base + byte(r)}})
		case visPushI8:
			v := cs.getImm8(d)
			cs.addCallStack(4)
			insns = append(insns, decInsn{bytes: []byte{0x6A, byte(v)}})
		case visPushI32:
			irv := cs.getImmOrReloc(d, 3800)
			cs.addCallStack(4)
			insns = append(insns, makePushI32(irv))
		case visPushAbs:
			irv := cs.getImmOrReloc(d, 3950)
			cs.addCallStack(4)
			insns = append(insns, makePushAbs(irv))
		case visMovI32R:
			r := cs.getReg(d, regCtxMovI32)
			irv := cs.getImmOrReloc(d, 1600)
			b := []byte{byte(0xB8 + r), 0, 0, 0, 0}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[1:5], irv.lit)
			}
			insns = append(insns, di)
		case visMovRR:
			r1 := cs.getReg(d, regCtxMovSrc)
			r2 := cs.getRegPartnerDiff(d, regCtxPartner, r1)
			insns = append(insns, decInsn{bytes: []byte{0x89, byte(0xC0 | (r1 << 3) | r2)}})
		case visMovEbpR:
			r := cs.getReg(d, regCtxMovDst)
			d8 := cs.getEbpDisp(d)
			insns = append(insns, decInsn{bytes: []byte{0x8B, byte(0x45 | (r << 3)), byte(d8)}})
		case visMovAbsR:
			r := cs.getReg(d, regCtxMovDst)
			irv := cs.getImmOrReloc(d, 3950)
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
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, off, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[off:off+4], irv.lit)
			}
			insns = append(insns, di)
		case visMovRAbs:
			r := cs.getReg(d, regCtxMovSrc)
			irv := cs.getImmOrReloc(d, 3950)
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
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, off, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[off:off+4], irv.lit)
			}
			insns = append(insns, di)
		case visZeroReg:
			r := cs.getReg(d, regCtxZeroTest)
			insns = append(insns, decInsn{bytes: []byte{0x31, byte(0xC0 | (r << 3) | r)}})
		case visTestRR:
			if !cs.getSubBit(d, 7) {
				r1 := cs.getReg(d, regCtxZeroTest)
				r2 := cs.getRegPartner(d, regCtxPartner, -1)
				insns = append(insns, decInsn{bytes: []byte{0x85, byte(0xC0 | (r1 << 3) | r2)}})
			} else {
				r := cs.getReg(d, regCtxAluDst)
				imm := uint32(cs.getImm32(d))
				var b []byte
				if r == 0 {
					b = []byte{0xA9, 0, 0, 0, 0}
					binary.LittleEndian.PutUint32(b[1:5], imm)
				} else {
					b = []byte{0xF7, byte(0xC0 | r), 0, 0, 0, 0}
					binary.LittleEndian.PutUint32(b[2:6], imm)
				}
				insns = append(insns, decInsn{bytes: b})
			}
		case visSubEspI8:
			d8 := cs.getEspAdj(d)
			if d8 > 0 {
				cs.addCallStack(int(d8))
			}
			insns = append(insns, decInsn{bytes: []byte{0x83, 0xEC, byte(d8)}})
		case visAddEspI8:
			d8 := cs.getCallCleanupAdj(d, 0)
			insns = append(insns, decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}})
		case visAluI8R:
			alu := cs.getAlu(d, 0)
			r := cs.getReg(d, regCtxAluDst)
			v := cs.getImm8(d)
			insns = append(insns, decInsn{bytes: []byte{0x83, byte(0xC0 | (alu << 3) | r), byte(v)}})
		case visAluI32R:
			alu := cs.getAlu(d, 1)
			r := cs.getReg(d, regCtxAluDst)
			irv := cs.getImmOrReloc(d, 600)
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
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, off, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[off:off+4], irv.lit)
			}
			insns = append(insns, di)
		case visAluRR:
			alu := cs.getAlu(d, 2)
			r1 := cs.getReg(d, regCtxAluDst)
			excl := -1
			if alu == 6 {
				excl = r1
			}
			r2 := cs.getRegPartner(d, regCtxPartner, excl)
			insns = append(insns, decInsn{bytes: []byte{byte(alu*8 + 1), byte(0xC0 | (r1 << 3) | r2)}})
		case visAluAbsR:
			alu := cs.getAlu(d, 2)
			r := cs.getReg(d, regCtxAluDst)
			irv := cs.getImmOrReloc(d, 3950)
			b := []byte{byte(alu*8 + 3), byte(0x05 | (r << 3)), 0, 0, 0, 0}
			di := decInsn{bytes: b}
			if irv.isReloc {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 2, ir.Reloc32, irv
			} else {
				binary.LittleEndian.PutUint32(b[2:6], irv.lit)
			}
			insns = append(insns, di)
		case visUnaryShiftR:
			if !cs.getSubBit(d, 8) {
				ext := d.getCDF(m.UnaryRegCDF[:]) + 2
				r := cs.getReg(d, regCtxAluDst)
				insns = append(insns, decInsn{bytes: []byte{0xF7, byte(0xC0 | (ext << 3) | r)}})
			} else {
				ext := d.getCDF(m.ShiftOpCDF[:])
				r := cs.getReg(d, regCtxAluDst)
				if cs.getSubBit(d, 9) {
					insns = append(insns, decInsn{bytes: []byte{0xD3, byte(0xC0 | (ext << 3) | r)}})
				} else {
					cnt := getU32Ctx(d, m, intCtxSmall, 255)
					if cnt == 1 {
						insns = append(insns, decInsn{bytes: []byte{0xD1, byte(0xC0 | (ext << 3) | r)}})
					} else {
						insns = append(insns, decInsn{bytes: []byte{0xC1, byte(0xC0 | (ext << 3) | r), byte(cnt)}})
					}
				}
			}
		case visCall:
			if cs.getSubBit(d, 3) {
				csym := cs.getCallSym(d)
				insns = append(insns, makeExtCall(csym))
			} else {
				tgt := cs.getBranchTarget(d, 3, i)
				insns = append(insns, decInsn{brKind: decBrCall, brTarget: tgt})
			}
		case visJmp:
			tgt := cs.getBranchTarget(d, 0, i)
			cs.callStack = 0
			insns = append(insns, decInsn{brKind: decBrJmp, brTarget: tgt})
		case visJcc:
			cc := uint8(cs.getCC(d, 2))
			tgt := cs.getBranchTarget(d, 1, i)
			cs.callStack = 0
			insns = append(insns, decInsn{brKind: decBrJcc, brSub: cc, brTarget: tgt})
		case visLoop:
			sub := uint8(d.getUniform(4))
			tgt := cs.getBranchTarget(d, 2, i)
			cs.callStack = 0
			insns = append(insns, decInsn{brKind: decBrLoop, brSub: sub, brTarget: tgt})
		case visMovMemR:
			r := cs.getReg(d, regCtxMovDst)
			mo := cs.getMemOp(d, 0)
			b := []byte{0x8B}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visMovRMem:
			r := cs.getReg(d, regCtxMovSrc)
			mo := cs.getMemOp(d, 0)
			b := []byte{0x89}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visMovI32Mem:
			mo := cs.getMemOp(d, 0)
			immIRV := cs.getImmOrReloc(d, 600)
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
			isImm8 := cs.getSubBit(d, 10)
			var alu int
			if isImm8 {
				alu = cs.getAlu(d, 0)
			} else {
				alu = cs.getAlu(d, 1)
			}
			mo := cs.getMemOp(d, 1)
			opByte := byte(0x81)
			if isImm8 {
				opByte = 0x83
			}
			b := []byte{opByte}
			hasR, roff, dispIRV := emitMemOpBytes(&b, alu, mo)
			di := decInsn{}
			if isImm8 {
				v := cs.getImm8(d)
				b = append(b, byte(v))
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, dispIRV
				}
			} else {
				immIRV := cs.getImmOrReloc(d, 600)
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
		case visAluMem:
			memToReg := cs.getSubBit(d, 11)
			alu := cs.getAlu(d, 2)
			r := cs.getReg(d, regCtxAluDst)
			mo := cs.getMemOp(d, 1)
			opByte := byte(alu*8 + 1)
			if memToReg {
				opByte = byte(alu*8 + 3)
			}
			b := []byte{opByte}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visUnaryMem:
			uid := d.getCDF(m.UnaryMemCDF[:])
			mo := cs.getMemOp(d, 3)
			b := []byte{unaryMemTbl[uid][0]}
			hasR, roff, irv := emitMemOpBytes(&b, int(unaryMemTbl[uid][1]), mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			if uid == 8 {
				cs.addCallStack(4)
			} else if uid == 9 {
				cs.addCallStack(-4)
			}
			insns = append(insns, di)
		case visLeaMemR:
			r := cs.getReg(d, regCtxMovDst)
			mo := cs.getMemOp(d, 2)
			b := []byte{0x8D}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visX87Mem:
			xid := d.getCDF(m.X87CDF[:])
			mo := cs.getMemOp(d, 3)
			b := []byte{x87Tbl[xid][0]}
			hasR, roff, irv := emitMemOpBytes(&b, int(x87Tbl[xid][1]), mo)
			di := decInsn{bytes: b}
			if hasR {
				di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns, di)
		case visSSEOp:
			sid := d.getCDF(m.SSECDF[:])
			isReg := cs.getSubBit(d, 12)
			regF := cs.getXmmReg(d)
			var b []byte
			if sseTbl[sid][0] != 0 {
				b = append(b, sseTbl[sid][0])
			}
			b = append(b, 0x0F, sseTbl[sid][1])
			modrmP := len(b)
			di := decInsn{}
			if isReg {
				rm := cs.getXmmReg(d)
				b = append(b, byte(0xC0|(regF<<3)|rm))
			} else {
				mo := cs.getMemOp(d, 3)
				hasR, roff, irv := emitMemOpBytes(&b, regF, mo)
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, modrmP+roff, ir.Reloc32, irv
				}
			}
			di.bytes = b
			insns = append(insns, di)
		case visPrologSub:
			d8 := cs.getEspAdj(d)
			cs.callStack = 0
			insns = append(insns,
				decInsn{bytes: []byte{0x55}},
				decInsn{bytes: []byte{0x89, 0xE5}},
				decInsn{bytes: []byte{0x83, 0xEC, byte(d8)}},
			)
		case visPushI32CallCleanup:
			irv := cs.getImmOrReloc(d, 3900)
			csym := cs.getCallSym(d)
			d8 := cs.getCallCleanupAdj(d, 4)
			insns = append(insns,
				makePushI32(irv),
				makeExtCall(csym),
				decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
			)
		case visPushI32Call:
			irv := cs.getImmOrReloc(d, 3900)
			csym := cs.getCallSym(d)
			cs.addCallStack(4)
			insns = append(insns,
				makePushI32(irv),
				makeExtCall(csym),
			)
		case visPushRPushI32CallCleanup:
			r := cs.getReg(d, regCtxPushPop)
			irv := cs.getImmOrReloc(d, 3900)
			csym := cs.getCallSym(d)
			d8 := cs.getCallCleanupAdj(d, 8)
			insns = append(insns,
				decInsn{bytes: []byte{byte(0x50 + r)}},
				makePushI32(irv),
				makeExtCall(csym),
				decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
			)
		case visPushRPushI32Call:
			r := cs.getReg(d, regCtxPushPop)
			irv := cs.getImmOrReloc(d, 3900)
			csym := cs.getCallSym(d)
			cs.addCallStack(8)
			insns = append(insns,
				decInsn{bytes: []byte{byte(0x50 + r)}},
				makePushI32(irv),
				makeExtCall(csym),
			)
		case visPush2I32CallCleanup:
			irv0 := cs.getImmOrReloc(d, 3900)
			irv1 := cs.getImmOrReloc(d, 3900)
			csym := cs.getCallSym(d)
			d8 := cs.getCallCleanupAdj(d, 8)
			insns = append(insns,
				makePushI32(irv0),
				makePushI32(irv1),
				makeExtCall(csym),
				decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
			)
		case visPushAbsPushI32CallCleanup:
			irv0 := cs.getImmOrReloc(d, 3950)
			irv1 := cs.getImmOrReloc(d, 3900)
			csym := cs.getCallSym(d)
			d8 := cs.getCallCleanupAdj(d, 8)
			insns = append(insns,
				makePushAbs(irv0),
				makePushI32(irv1),
				makeExtCall(csym),
				decInsn{bytes: []byte{0x83, 0xC4, byte(d8)}},
			)
		case visCmpI8RJcc:
			r := cs.getReg(d, regCtxAluDst)
			v := cs.getImm8(d)
			cc := uint8(cs.getCC(d, 1))
			tgt := cs.getBranchTarget(d, 1, i+1)
			cs.callStack = 0
			insns = append(insns,
				decInsn{bytes: []byte{0x83, byte(0xF8 | r), byte(v)}},
				decInsn{brKind: decBrJcc, brSub: cc, brTarget: tgt},
			)
		case visCmpRRJcc:
			r1 := cs.getReg(d, regCtxAluDst)
			r2 := cs.getRegPartnerDiff(d, regCtxPartner, r1)
			cc := uint8(cs.getCC(d, 1))
			tgt := cs.getBranchTarget(d, 1, i+1)
			cs.callStack = 0
			insns = append(insns,
				decInsn{bytes: []byte{0x39, byte(0xC0 | (r1 << 3) | r2)}},
				decInsn{brKind: decBrJcc, brSub: cc, brTarget: tgt},
			)
		case visCmpMemRJcc:
			opB := byte(0x39)
			if cs.getSubBit(d, 4) {
				opB = 0x3B
			}
			r := cs.getReg(d, regCtxAluDst)
			mo := cs.getMemOp(d, 1)
			cc := uint8(cs.getCC(d, 1))
			tgt := cs.getBranchTarget(d, 1, i+1)
			cs.callStack = 0
			b := []byte{opB}
			hasR, roff, irv := emitMemOpBytes(&b, r, mo)
			di0 := decInsn{bytes: b}
			if hasR {
				di0.hasReloc, di0.relocOff, di0.relocType, di0.relocIRV = true, 1+roff, ir.Reloc32, irv
			}
			insns = append(insns,
				di0,
				decInsn{brKind: decBrJcc, brSub: cc, brTarget: tgt},
			)
		case visTestSelfJcc:
			r := cs.getReg(d, regCtxZeroTest)
			cc := uint8(cs.getCC(d, 0))
			tgt := cs.getBranchTarget(d, 1, i+1)
			cs.callStack = 0
			insns = append(insns,
				decInsn{bytes: []byte{0x85, byte(0xC0 | (r << 3) | r)}},
				decInsn{brKind: decBrJcc, brSub: cc, brTarget: tgt},
			)
		case visIncDecJcc:
			isDec := cs.getSubBit(d, 5)
			r := cs.getReg(d, regCtxIncDec)
			cc := uint8(cs.getCC(d, 0))
			tgt := cs.getBranchTarget(d, 1, i+1)
			cs.callStack = 0
			base := byte(0x40)
			if isDec {
				base = 0x48
			}
			insns = append(insns,
				decInsn{bytes: []byte{base + byte(r)}},
				decInsn{brKind: decBrJcc, brSub: cc, brTarget: tgt},
			)
		case visMovzxSx:
			kind := d.getCDF(m.MovzxCDF[:])
			op2 := [4]byte{0xB6, 0xB7, 0xBE, 0xBF}[kind]
			isReg := cs.getSubBit(d, 13)
			r := cs.getReg(d, regCtxMovDst)
			b := []byte{0x0F, op2}
			di := decInsn{}
			if isReg {
				rm := cs.getRegNoUpdate(d, regCtxPartner, -1)
				b = append(b, byte(0xC0|(r<<3)|rm))
			} else {
				mo := cs.getMemOp(d, 2)
				hasR, roff, irv := emitMemOpBytes(&b, r, mo)
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 2+roff, ir.Reloc32, irv
				}
			}
			di.bytes = b
			insns = append(insns, di)
		case visImul:
			kind := d.getCDF(m.ImulCDF[:])
			switch kind {
			case 0:
				isReg := d.getBit(2048)
				r := cs.getReg(d, regCtxAluDst)
				b := []byte{0x0F, 0xAF}
				di := decInsn{}
				if isReg {
					rm := cs.getRegPartner(d, regCtxPartner, -1)
					b = append(b, byte(0xC0|(r<<3)|rm))
				} else {
					mo := cs.getMemOp(d, 3)
					hasR, roff, irv := emitMemOpBytes(&b, r, mo)
					if hasR {
						di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 2+roff, ir.Reloc32, irv
					}
				}
				di.bytes = b
				insns = append(insns, di)
			case 1:
				r := cs.getReg(d, regCtxAluDst)
				rm := cs.getRegPartner(d, regCtxPartner, -1)
				v := cs.getImm8(d)
				insns = append(insns, decInsn{bytes: []byte{0x6B, byte(0xC0 | (r << 3) | rm), byte(v)}})
			case 2:
				r := cs.getReg(d, regCtxAluDst)
				rm := cs.getRegPartner(d, regCtxPartner, -1)
				v := uint32(cs.getImm32(d))
				b := []byte{0x69, byte(0xC0 | (r << 3) | rm), 0, 0, 0, 0}
				binary.LittleEndian.PutUint32(b[2:6], v)
				insns = append(insns, decInsn{bytes: b})
			}
		case visByteOp:
			kind := d.getCDF(m.ByteOpCDF[:])
			switch kind {
			case 0:
				r := cs.getReg(d, regCtxByte)
				v := cs.getImm8(d)
				insns = append(insns, decInsn{bytes: []byte{byte(0xB0 + r), byte(v)}})
			case 1:
				r1 := cs.getReg(d, regCtxByte)
				r2 := cs.getRegPartner(d, regCtxByte, -1)
				insns = append(insns, decInsn{bytes: []byte{0x88, byte(0xC0 | (r1 << 3) | r2)}})
			case 2, 3:
				r := cs.getReg(d, regCtxByte)
				mo := cs.getMemOp(d, 2)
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
				mo := cs.getMemOp(d, 2)
				v := cs.getImm8(d)
				b := []byte{0xC6}
				hasR, roff, irv := emitMemOpBytes(&b, 0, mo)
				b = append(b, byte(v))
				di := decInsn{bytes: b}
				if hasR {
					di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 1+roff, ir.Reloc32, irv
				}
				insns = append(insns, di)
			case 5:
				alu := cs.getAlu(d, 0)
				if d.getBit(2048) {
					r := cs.getReg(d, regCtxByte)
					v := cs.getImm8(d)
					if r == 0 {
						insns = append(insns, decInsn{bytes: []byte{byte(alu*8 + 4), byte(v)}})
					} else {
						insns = append(insns, decInsn{bytes: []byte{0x80, byte(0xC0 | (alu << 3) | r), byte(v)}})
					}
				} else {
					mo := cs.getMemOp(d, 2)
					v := cs.getImm8(d)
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
			kind := d.getCDF(m.MiscCDF[:])
			switch kind {
			case 0:
				r := cs.getRegCore(d, regCtxMovDst, 0, true, true)
				insns = append(insns, decInsn{bytes: []byte{byte(0x90 + r)}})
			case 1:
				cc := cs.getCC(d, 2)
				r := cs.getReg(d, regCtxByte)
				insns = append(insns, decInsn{bytes: []byte{0x0F, byte(0x90 + cc), byte(0xC0 | r)}})
			case 2:
				mid := d.getCDF(m.Misc1ByteCDF[:])
				if misc1ByteTbl[mid] == 0xC9 {
					cs.clearShadowStack()
				}
				insns = append(insns, decInsn{bytes: []byte{misc1ByteTbl[mid]}})
			case 3:
				var w [10]uint32
				for k := 0; k < 10; k++ {
					w[k] = uint32(m.Misc1ByteCDF[k+1] - m.Misc1ByteCDF[k])
				}
				mid := d.getWeights(w[:])
				insns = append(insns, decInsn{bytes: []byte{0xF3, misc1ByteTbl[mid]}})
			}
		case visBitMisc:
			kind := d.getCDF(m.BitMiscCDF[:])
			switch kind {
			case 0:
				r1 := cs.getReg(d, regCtxMovDst)
				r2 := cs.getRegPartnerDiff(d, regCtxPartner, r1)
				insns = append(insns, decInsn{bytes: []byte{0x87, byte(0xC0 | (r1 << 3) | r2)}})
			case 1:
				op2 := byte(0xBC)
				if d.getBit(2048) {
					op2 = 0xBD
				}
				isReg := d.getBit(2800)
				r := cs.getReg(d, regCtxAluDst)
				b := []byte{0x0F, op2}
				di := decInsn{}
				if isReg {
					rm := cs.getRegPartner(d, regCtxPartner, -1)
					b = append(b, byte(0xC0|(r<<3)|rm))
				} else {
					mo := cs.getMemOp(d, 3)
					hasR, roff, irv := emitMemOpBytes(&b, r, mo)
					if hasR {
						di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 2+roff, ir.Reloc32, irv
					}
				}
				di.bytes = b
				insns = append(insns, di)
			case 2:
				cc := cs.getCC(d, 2)
				isReg := d.getBit(2400)
				r := cs.getReg(d, regCtxMovDst)
				b := []byte{0x0F, byte(0x40 + cc)}
				di := decInsn{}
				if isReg {
					rm := cs.getRegPartner(d, regCtxPartner, -1)
					b = append(b, byte(0xC0|(r<<3)|rm))
				} else {
					mo := cs.getMemOp(d, 3)
					hasR, roff, irv := emitMemOpBytes(&b, r, mo)
					if hasR {
						di.hasReloc, di.relocOff, di.relocType, di.relocIRV = true, 2+roff, ir.Reloc32, irv
					}
				}
				di.bytes = b
				insns = append(insns, di)
			case 3:
				b0 := byte(0xD8 + d.getUniform(8))
				b1 := byte(0xC0 + d.getUniform(64))
				insns = append(insns, decInsn{bytes: []byte{b0, b1}})
			case 4:
				sub := d.getUniform(4)
				op2 := byte(0xA3 + sub*8)
				r1 := cs.getReg(d, regCtxAluDst)
				r2 := cs.getRegPartner(d, regCtxPartner, -1)
				insns = append(insns, decInsn{bytes: []byte{0x0F, op2, byte(0xC0 | (r1 << 3) | r2)}})
			}
		case visRepeat1:
			mruIdx := getMRUIndex(d, len(cs.insnMRU))
			ci := cs.insnMRU[mruIdx]
			cs.callStack = 0
			insns = append(insns, decInsn{
				bytes:     append([]byte(nil), ci.bytes...),
				hasReloc:  ci.hasReloc,
				relocOff:  ci.relocOff,
				relocType: ci.relocType,
				relocIRV:  ci.relocIRV,
			})
		case visCopy:
			win := i
			if win > 1024 {
				win = 1024
			}
			dist := int(getU32Bounded(d, uint32(win-1), m.DeltaClassCDF[1][:])) + 1
			mlen := int(getU32Ctx(d, m, intCtxSmall, 22)) + 2
			cs.callStack = 0
			start := i - dist
			for k := 0; k < mlen; k++ {
				src := insns[start+k]
				cp := src
				if len(src.bytes) > 0 {
					cp.bytes = append([]byte(nil), src.bytes...)
				}
				if src.brKind != decBrNone {
					cp.brTarget = (i + k) + (src.brTarget - (start + k))
				}
				insns = append(insns, cp)
			}
		case visRaw:
			blen := d.getCDF(m.RawLenCDF[:]) + 1
			hasR := d.getBit(800)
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
				irv = cs.getRelocOnly(d)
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

		for k := oldLen; k < len(insns); k++ {
			if insns[k].brKind == decBrNone {
				cs.recordCachedInsn(decInsnToCached(insns[k]))
			}
		}
	}

	// 6. Extra global .text symbol instruction indices
	nins := len(insns)
	for _, sidx := range extraTextGlobs {
		prog.Syms[sidx].InsnIdx = int(getUniformAny(d, uint32(nins+1)))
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
		nDataRelocs := int(getU32Ctx(d, m, intCtxSmall, 0xFFFFFFFF)) + 1
		for k := 0; k < nDataRelocs; k++ {
			sec := ir.SecData
			if d.getBit(1024) {
				sec = ir.SecRodata
			}
			roff := getU32Ctx(d, m, intCtxLen, 0xFFFFFFFF)
			var irv immOrReloc
			irv.isReloc = true
			irv.kind = uint8(d.getUniform(5))
			if irv.kind == 4 && numCSyms > 1 {
				irv.symIdx = d.getUniform(uint32(numCSyms))
			}
			irv.addend = getS32Ctx(d, m, intCtxImm32, 0xFFFFFFFF)
			sidx, addend := resolveIRV(irv)
			prog.AddReloc(sec, roff, ir.Reloc32, sidx, addend)
		}
	}

	return prog, nil
}
