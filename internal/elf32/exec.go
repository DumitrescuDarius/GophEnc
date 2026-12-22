package elf32

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"

	"gophenc/internal/ir"
)

const (
	etExec     = 2
	ptLoad     = 1
	pfX        = 1
	pfW        = 2
	pfR        = 4
	execBaseVA = 0x08048000
)

type phdr32 struct {
	Type   uint32
	Offset uint32
	Vaddr  uint32
	Paddr  uint32
	Filesz uint32
	Memsz  uint32
	Flags  uint32
	Align  uint32
}

// CanEmitStandaloneExec reports whether prog has zero external undefined symbols
// and a valid .text entry point (_start or main), so it can be emitted directly
// as a minimal standalone Linux ELF32 executable without libc/CRT overhead.
func CanEmitStandaloneExec(prog *ir.Program) bool {
	hasEntry := false
	for _, s := range prog.Syms {
		if s.IsEqu {
			continue
		}
		if !s.IsDefined {
			return false
		}
		if s.Section == ir.SecText && (s.Name == "_start" || s.Name == "main") {
			hasEntry = true
		}
	}
	return hasEntry
}

// BuildStandaloneExec emits a minimal, directly runnable Linux i386 ELF32
// executable (52-byte ELF header + 32-byte PT_LOAD + sections, no section headers).
func BuildStandaloneExec(prog *ir.Program) ([]byte, error) {
	if !CanEmitStandaloneExec(prog) {
		return nil, fmt.Errorf("program has external symbols or no entry point")
	}

	// Find entry symbol: prefer _start, fall back to main.
	entrySymIdx := -1
	isStart := false
	for i, s := range prog.Syms {
		if s.IsDefined && s.Section == ir.SecText && s.Name == "_start" {
			entrySymIdx = i
			isStart = true
			break
		}
	}
	if entrySymIdx < 0 {
		for i, s := range prog.Syms {
			if s.IsDefined && s.Section == ir.SecText && s.Name == "main" {
				entrySymIdx = i
				break
			}
		}
	}
	if entrySymIdx < 0 {
		return nil, fmt.Errorf("no _start or main symbol in .text")
	}

	// If entry is `main` and the program contains any `ret` instruction,
	// prepend an 11-byte `_start` trampoline that calls `main` and invokes
	// Linux sys_exit(eax) so returning from main exits cleanly.
	needStub := false
	if !isStart {
		for i := range prog.Insns {
			m := prog.Insns[i].Mnemonic
			if m == "ret" || m == "retl" {
				needStub = true
				break
			}
		}
	}

	const hdrSize = 52 + 32 // Elf32_Ehdr + 1 Elf32_Phdr
	stubSize := uint32(0)
	if needStub {
		stubSize = 11
	}

	textBuf := append([]byte(nil), prog.Text...)
	rodataBuf := append([]byte(nil), prog.Rodata...)
	dataBuf := append([]byte(nil), prog.Data...)

	stubVA := uint32(execBaseVA + hdrSize)
	textVA := stubVA + stubSize
	rodataVA := textVA + uint32(len(textBuf))
	dataVA := rodataVA + uint32(len(rodataBuf))
	bssVA := dataVA + uint32(len(dataBuf))

	secVA := [5]uint32{0, textVA, dataVA, rodataVA, bssVA}

	// Resolve all relocations directly in place.
	for _, r := range prog.Relocs {
		s := &prog.Syms[r.SymIdx]
		if !s.IsDefined || s.Section == ir.SecNone {
			return nil, fmt.Errorf("unresolved symbol %q", s.Name)
		}
		targetVA := secVA[s.Section] + s.Value

		var secBuf []byte
		var siteVA uint32
		switch r.Section {
		case ir.SecText:
			secBuf = textBuf
			siteVA = textVA + r.Offset
		case ir.SecData:
			secBuf = dataBuf
			siteVA = dataVA + r.Offset
		case ir.SecRodata:
			secBuf = rodataBuf
			siteVA = rodataVA + r.Offset
		default:
			return nil, fmt.Errorf("unsupported relocation section %d", r.Section)
		}
		if int(r.Offset)+4 > len(secBuf) {
			return nil, fmt.Errorf("relocation offset out of range")
		}

		var val uint32
		switch r.Type {
		case ir.Reloc32:
			val = uint32(int32(targetVA) + r.Addend)
		case ir.RelocPC32:
			val = uint32(int32(targetVA) + r.Addend - int32(siteVA))
		default:
			return nil, fmt.Errorf("unsupported relocation type %d", r.Type)
		}
		binary.LittleEndian.PutUint32(secBuf[r.Offset:], val)
	}

	var stub []byte
	var entryVA uint32
	if needStub {
		mainVA := textVA + prog.Syms[entrySymIdx].Value
		rel := int32(mainVA) - int32(stubVA+5)
		stub = []byte{
			0xE8, byte(rel), byte(rel >> 8), byte(rel >> 16), byte(rel >> 24), // call main
			0x93,       // xchg %eax, %ebx
			0x6A, 0x01, // push $1
			0x58,       // pop %eax
			0xCD, 0x80, // int $0x80
		}
		entryVA = stubVA
	} else {
		entryVA = textVA + prog.Syms[entrySymIdx].Value
	}

	filesz := uint32(hdrSize) + stubSize + uint32(len(textBuf)) + uint32(len(rodataBuf)) + uint32(len(dataBuf))
	memsz := filesz + prog.BssSize

	eh := ehdr32{
		Ident:     [16]byte{0x7F, 'E', 'L', 'F', 1, 1, evCurrent},
		Type:      etExec,
		Machine:   em386,
		Version:   evCurrent,
		Entry:     entryVA,
		Phoff:     52,
		Ehsize:    52,
		Phentsize: 32,
		Phnum:     1,
	}
	ph := phdr32{
		Type:   ptLoad,
		Offset: 0,
		Vaddr:  execBaseVA,
		Paddr:  execBaseVA,
		Filesz: filesz,
		Memsz:  memsz,
		Flags:  pfR | pfW | pfX,
		Align:  0x1000,
	}

	var out bytes.Buffer
	out.Grow(int(filesz))
	_ = binary.Write(&out, binary.LittleEndian, &eh)
	_ = binary.Write(&out, binary.LittleEndian, &ph)
	out.Write(stub)
	out.Write(textBuf)
	out.Write(rodataBuf)
	out.Write(dataBuf)
	return out.Bytes(), nil
}

// WriteStandaloneExec writes a minimal standalone ELF32 executable with mode 0755.
func WriteStandaloneExec(prog *ir.Program, outPath string) error {
	data, err := BuildStandaloneExec(prog)
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, data, 0755)
}
