// Package elf32 serializes an encoded ir.Program into either a standard 32-bit
// x86 ELF relocatable object file (.o) or raw .text machine-code bytes.
package elf32

import (
	"bytes"
	"encoding/binary"
	"os"

	"gophenc/internal/ir"
)

const (
	etRel      = 1
	em386      = 3
	evCurrent  = 1
	shtProgbit = 1
	shtSymtab  = 2
	shtStrtab  = 3
	shtNobits  = 8
	shtRel     = 9

	shfWrite     = 0x1
	shfAlloc     = 0x2
	shfExecInstr = 0x4

	stbLocal   = 0
	stbGlobal  = 1
	sttNotype  = 0
	sttSection = 3
	stvDefault = 0
	stvHidden  = 2

	r386_32   = 1
	r386_PC32 = 2
)

type ehdr32 struct {
	Ident     [16]byte
	Type      uint16
	Machine   uint16
	Version   uint32
	Entry     uint32
	Phoff     uint32
	Shoff     uint32
	Flags     uint32
	Ehsize    uint16
	Phentsize uint16
	Phnum     uint16
	Shentsize uint16
	Shnum     uint16
	Shstrndx  uint16
}

type shdr32 struct {
	Name      uint32
	Type      uint32
	Flags     uint32
	Addr      uint32
	Offset    uint32
	Size      uint32
	Link      uint32
	Info      uint32
	Addralign uint32
	Entsize   uint32
}

type sym32 struct {
	Name  uint32
	Value uint32
	Size  uint32
	Info  uint8
	Other uint8
	Shndx uint16
}

type rel32 struct {
	Offset uint32
	Info   uint32
}

func stInfo(bind, typ uint8) uint8      { return (bind << 4) | (typ & 0xF) }
func rInfo(sym uint32, typ uint8) uint32 { return (sym << 8) | uint32(typ) }

// BuildRaw returns the raw .text machine code bytes with in-place REL addends
// patched identically to GNU `objcopy -O binary -j .text`.
func BuildRaw(prog *ir.Program) []byte {
	out := append([]byte(nil), prog.Text...)
	for _, r := range prog.Relocs {
		if r.Section != ir.SecText || int(r.Offset)+4 > len(out) {
			continue
		}
		s := &prog.Syms[r.SymIdx]
		addend := r.Addend
		if s.IsDefined && !s.IsGlobal && s.Section != ir.SecNone {
			addend += int32(s.Value)
		}
		binary.LittleEndian.PutUint32(out[r.Offset:], uint32(addend))
	}
	return out
}

// WriteRaw writes the raw .text machine code bytes to outPath.
func WriteRaw(prog *ir.Program, outPath string) error {
	return os.WriteFile(outPath, BuildRaw(prog), 0644)
}

// ELFOptions controls optional size-reduction flags for ELF32 object emission.
type ELFOptions struct {
	StripLocals       bool // omit non-global defined symbols from .symtab/.strtab
	OmitEmptySections bool // omit empty .data and .bss sections when unreferenced
}

// BuildELF serializes prog into a standard ELF32 relocatable object (.o)
// matching GNU `as --32` section and symbol layout.
func BuildELF(prog *ir.Program) []byte {
	return BuildELFWithOptions(prog, ELFOptions{})
}

// BuildELFWithOptions serializes prog into an ELF32 relocatable object (.o)
// with optional local-symbol stripping and empty-section omission.
func BuildELFWithOptions(prog *ir.Program, opts ELFOptions) []byte {
	textBuf := append([]byte(nil), prog.Text...)
	dataBuf := append([]byte(nil), prog.Data...)
	rodataBuf := append([]byte(nil), prog.Rodata...)

	var nrelText, nrelData, nrelRodata int
	var secRefByReloc [5]bool
	for _, r := range prog.Relocs {
		switch r.Section {
		case ir.SecText:
			nrelText++
		case ir.SecData:
			nrelData++
		case ir.SecRodata:
			nrelRodata++
		}
		s := &prog.Syms[r.SymIdx]
		if s.IsDefined && !s.IsGlobal && s.Section != ir.SecNone {
			secRefByReloc[s.Section] = true
		}
	}
	var secHasSym [5]bool
	for _, s := range prog.Syms {
		if s.IsEqu || !s.IsDefined || s.Section == ir.SecNone {
			continue
		}
		if opts.StripLocals && !s.IsGlobal {
			continue
		}
		secHasSym[s.Section] = true
	}

	// Assign section header indices
	shText := 1
	nextSh := 2
	shData := 0
	if !opts.OmitEmptySections || len(dataBuf) > 0 || nrelData > 0 || secRefByReloc[ir.SecData] || secHasSym[ir.SecData] {
		shData = nextSh
		nextSh++
	}
	shBss := 0
	if !opts.OmitEmptySections || prog.BssSize > 0 || secRefByReloc[ir.SecBss] || secHasSym[ir.SecBss] {
		shBss = nextSh
		nextSh++
	}
	shRodata := 0
	if len(rodataBuf) > 0 {
		shRodata = nextSh
		nextSh++
	}
	shRelText, shRelData, shRelRodata := 0, 0, 0
	if nrelText > 0 {
		shRelText = nextSh
		nextSh++
	}
	if nrelData > 0 {
		shRelData = nextSh
		nextSh++
	}
	if nrelRodata > 0 {
		shRelRodata = nextSh
		nextSh++
	}
	shSymtab := nextSh
	nextSh++
	shStrtab := nextSh
	nextSh++
	shShstrtab := nextSh
	nextSh++
	numSh := nextSh

	// Build .shstrtab
	shstrtab := []byte{0}
	addStr := func(tbl *[]byte, s string) uint32 {
		off := uint32(len(*tbl))
		*tbl = append(*tbl, s...)
		*tbl = append(*tbl, 0)
		return off
	}
	nmText := addStr(&shstrtab, ".text")
	var nmData, nmBss, nmRodata, nmRelText, nmRelData, nmRelRodata uint32
	if shData != 0 {
		nmData = addStr(&shstrtab, ".data")
	}
	if shBss != 0 {
		nmBss = addStr(&shstrtab, ".bss")
	}
	if shRodata != 0 {
		nmRodata = addStr(&shstrtab, ".rodata")
	}
	if shRelText != 0 {
		nmRelText = addStr(&shstrtab, ".rel.text")
	}
	if shRelData != 0 {
		nmRelData = addStr(&shstrtab, ".rel.data")
	}
	if shRelRodata != 0 {
		nmRelRodata = addStr(&shstrtab, ".rel.rodata")
	}
	nmSymtab := addStr(&shstrtab, ".symtab")
	nmStrtab := addStr(&shstrtab, ".strtab")
	nmShstrtab := addStr(&shstrtab, ".shstrtab")

	// Build .symtab and .strtab
	strtab := []byte{0}
	var syms []sym32
	syms = append(syms, sym32{}) // STN_UNDEF

	secToSh := [5]int{0, shText, shData, shRodata, shBss}
	var secSymIdx [5]int
	for sc := 1; sc <= 4; sc++ {
		if secToSh[sc] == 0 {
			continue
		}
		if opts.StripLocals && !secRefByReloc[sc] {
			continue
		}
		secSymIdx[sc] = len(syms)
		syms = append(syms, sym32{
			Info:  stInfo(stbLocal, sttSection),
			Shndx: uint16(secToSh[sc]),
		})
	}

	progToElfSym := make([]int, len(prog.Syms))

	// Local defined symbols first (ELF requirement: locals precede globals)
	if !opts.StripLocals {
		for i, s := range prog.Syms {
			if s.IsEqu || s.IsGlobal || !s.IsDefined {
				continue
			}
			other := uint8(stvDefault)
			if s.IsHidden {
				other = stvHidden
			}
			progToElfSym[i] = len(syms)
			syms = append(syms, sym32{
				Name:  addStr(&strtab, s.Name),
				Value: s.Value,
				Info:  stInfo(stbLocal, sttNotype),
				Other: other,
				Shndx: uint16(secToSh[s.Section]),
			})
		}
	}
	firstGlobal := uint32(len(syms))

	// Global & undefined symbols
	for i, s := range prog.Syms {
		if s.IsEqu || (!s.IsGlobal && s.IsDefined) {
			continue
		}
		other := uint8(stvDefault)
		if s.IsHidden {
			other = stvHidden
		}
		var val uint32
		var shndx uint16
		if s.IsDefined {
			val = s.Value
			shndx = uint16(secToSh[s.Section])
		}
		progToElfSym[i] = len(syms)
		syms = append(syms, sym32{
			Name:  addStr(&strtab, s.Name),
			Value: val,
			Info:  stInfo(stbGlobal, sttNotype),
			Other: other,
			Shndx: shndx,
		})
	}

	// Build relocation tables and patch in-place REL addends
	var relText, relData, relRodata []rel32
	for _, r := range prog.Relocs {
		s := &prog.Syms[r.SymIdx]
		var elfSym uint32
		addend := r.Addend
		if s.IsDefined && !s.IsGlobal && s.Section != ir.SecNone {
			elfSym = uint32(secSymIdx[s.Section])
			addend += int32(s.Value)
		} else {
			elfSym = uint32(progToElfSym[r.SymIdx])
		}

		var secBuf []byte
		switch r.Section {
		case ir.SecText:
			secBuf = textBuf
		case ir.SecData:
			secBuf = dataBuf
		case ir.SecRodata:
			secBuf = rodataBuf
		}
		if int(r.Offset)+4 <= len(secBuf) {
			binary.LittleEndian.PutUint32(secBuf[r.Offset:], uint32(addend))
		}

		rt := uint8(r386_32)
		if r.Type == ir.RelocPC32 {
			rt = r386_PC32
		}
		er := rel32{Offset: r.Offset, Info: rInfo(elfSym, rt)}
		switch r.Section {
		case ir.SecText:
			relText = append(relText, er)
		case ir.SecData:
			relData = append(relData, er)
		case ir.SecRodata:
			relRodata = append(relRodata, er)
		}
	}

	encodeStructs := func(v any) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.LittleEndian, v)
		return b.Bytes()
	}

	var out bytes.Buffer
	eh := ehdr32{
		Ident:     [16]byte{0x7F, 'E', 'L', 'F', 1, 1, evCurrent},
		Type:      etRel,
		Machine:   em386,
		Version:   evCurrent,
		Ehsize:    52,
		Shentsize: 40,
		Shnum:     uint16(numSh),
		Shstrndx:  uint16(shShstrtab),
	}
	_ = binary.Write(&out, binary.LittleEndian, &eh)

	shdrs := make([]shdr32, numSh)
	emitSec := func(idx int, name, typ, flags uint32, payload []byte, align, link, info, entsize uint32) {
		if align > 1 {
			if rem := out.Len() % int(align); rem != 0 {
				out.Write(make([]byte, int(align)-rem))
			}
		}
		shdrs[idx] = shdr32{
			Name:      name,
			Type:      typ,
			Flags:     flags,
			Offset:    uint32(out.Len()),
			Size:      uint32(len(payload)),
			Link:      link,
			Info:      info,
			Addralign: align,
			Entsize:   entsize,
		}
		out.Write(payload)
	}

	emitSec(shText, nmText, shtProgbit, shfAlloc|shfExecInstr, textBuf, 1, 0, 0, 0)
	if shData != 0 {
		emitSec(shData, nmData, shtProgbit, shfWrite|shfAlloc, dataBuf, 1, 0, 0, 0)
	}
	if shBss != 0 {
		shdrs[shBss] = shdr32{
			Name:      nmBss,
			Type:      shtNobits,
			Flags:     shfWrite | shfAlloc,
			Offset:    uint32(out.Len()),
			Size:      prog.BssSize,
			Addralign: 1,
		}
	}
	if shRodata != 0 {
		emitSec(shRodata, nmRodata, shtProgbit, shfAlloc, rodataBuf, 1, 0, 0, 0)
	}
	if shRelText != 0 {
		emitSec(shRelText, nmRelText, shtRel, 0, encodeStructs(relText), 4, uint32(shSymtab), uint32(shText), 8)
	}
	if shRelData != 0 {
		emitSec(shRelData, nmRelData, shtRel, 0, encodeStructs(relData), 4, uint32(shSymtab), uint32(shData), 8)
	}
	if shRelRodata != 0 {
		emitSec(shRelRodata, nmRelRodata, shtRel, 0, encodeStructs(relRodata), 4, uint32(shSymtab), uint32(shRodata), 8)
	}
	emitSec(shSymtab, nmSymtab, shtSymtab, 0, encodeStructs(syms), 4, uint32(shStrtab), firstGlobal, 16)
	emitSec(shStrtab, nmStrtab, shtStrtab, 0, strtab, 1, 0, 0, 0)
	emitSec(shShstrtab, nmShstrtab, shtStrtab, 0, shstrtab, 1, 0, 0, 0)

	if rem := out.Len() % 4; rem != 0 {
		out.Write(make([]byte, 4-rem))
	}
	shoff := uint32(out.Len())
	_ = binary.Write(&out, binary.LittleEndian, shdrs)

	raw := out.Bytes()
	binary.LittleEndian.PutUint32(raw[32:36], shoff) // e_shoff is at offset 32
	return raw
}

// WriteELF writes the ELF32 relocatable object (.o) to outPath.
func WriteELF(prog *ir.Program, outPath string) error {
	return os.WriteFile(outPath, BuildELF(prog), 0644)
}

// WriteELFWithOptions writes the ELF32 relocatable object (.o) to outPath
// using the specified ELFOptions.
func WriteELFWithOptions(prog *ir.Program, outPath string, opts ELFOptions) error {
	return os.WriteFile(outPath, BuildELFWithOptions(prog, opts), 0644)
}
