// Package ir defines the shared Intermediate Representation (IR) for parsed
// 32-bit x86 AT&T assembly programs, encoded sections, symbols, and relocations.
package ir

// SectionID identifies one of the four supported object-file sections.
type SectionID uint8

const (
	SecNone   SectionID = 0
	SecText   SectionID = 1
	SecData   SectionID = 2
	SecRodata SectionID = 3
	SecBss    SectionID = 4
)

// RegID uniquely identifies an x86-32 GP, XMM, or x87 register.
type RegID int

const (
	RegNone RegID = -1

	// 32-bit general-purpose registers (0..7)
	RegEAX RegID = 0
	RegECX RegID = 1
	RegEDX RegID = 2
	RegEBX RegID = 3
	RegESP RegID = 4
	RegEBP RegID = 5
	RegESI RegID = 6
	RegEDI RegID = 7

	// 16-bit general-purpose registers (8..15)
	RegAX RegID = 8
	RegCX RegID = 9
	RegDX RegID = 10
	RegBX RegID = 11
	RegSP RegID = 12
	RegBP RegID = 13
	RegSI RegID = 14
	RegDI RegID = 15

	// 8-bit general-purpose registers (16..23)
	RegAL RegID = 16
	RegCL RegID = 17
	RegDL RegID = 18
	RegBL RegID = 19
	RegAH RegID = 20
	RegCH RegID = 21
	RegDH RegID = 22
	RegBH RegID = 23

	// 128-bit XMM registers (24..31)
	RegXMM0 RegID = 24
	RegXMM1 RegID = 25
	RegXMM2 RegID = 26
	RegXMM3 RegID = 27
	RegXMM4 RegID = 28
	RegXMM5 RegID = 29
	RegXMM6 RegID = 30
	RegXMM7 RegID = 31

	// x87 FPU stack registers (32..39)
	RegST0 RegID = 32
	RegST1 RegID = 33
	RegST2 RegID = 34
	RegST3 RegID = 35
	RegST4 RegID = 36
	RegST5 RegID = 37
	RegST6 RegID = 38
	RegST7 RegID = 39
)

// Code returns the 3-bit hardware register encoding (0..7).
func (r RegID) Code() int  { return int(r) & 7 }
func (r RegID) IsR32() bool { return r >= RegEAX && r <= RegEDI }
func (r RegID) IsR16() bool { return r >= RegAX && r <= RegDI }
func (r RegID) IsR8() bool  { return r >= RegAL && r <= RegBH }
func (r RegID) IsXMM() bool { return r >= RegXMM0 && r <= RegXMM7 }
func (r RegID) IsST() bool  { return r >= RegST0 && r <= RegST7 }

// OperandKind classifies an instruction operand.
type OperandKind uint8

const (
	OpNone OperandKind = iota
	OpReg
	OpImm // $value or $symbol+offset
	OpMem // disp(base, index, scale) or bare symbol/address
)

// Operand represents a single parsed AT&T instruction operand.
type Operand struct {
	Kind      OperandKind
	Reg       RegID  // OpReg
	Imm       int64  // OpImm constant or OpMem displacement
	Sym       string // optional symbol name (empty if none)
	Base      RegID  // OpMem base register (RegNone if absent)
	Index     RegID  // OpMem index register (RegNone if absent)
	Scale     int    // OpMem scale: 1, 2, 4, or 8
	HasParens bool   // true if written with (...)
}

// IsAbsMem reports whether op is a bare memory/symbol operand without base or index.
func (o Operand) IsAbsMem() bool {
	return o.Kind == OpMem && o.Base == RegNone && o.Index == RegNone
}

// Prefix represents an optional legacy x86 instruction prefix.
type Prefix uint8

const (
	PrefixNone  Prefix = 0
	PrefixRep   Prefix = 1 // 0xF3 (rep / repe / repz)
	PrefixRepne Prefix = 2 // 0xF2 (repne / repnz)
	PrefixLock  Prefix = 3 // 0xF0 (lock)
)

// Instruction represents one assembly instruction and its encoded machine bytes.
type Instruction struct {
	Mnemonic string
	Prefix   Prefix
	Ops      []Operand
	Offset   uint32 // byte offset within .text
	Bytes    []byte // encoded machine code bytes
	Line     int
}

// Symbol represents a label, .equ constant, or external symbol.
type Symbol struct {
	Name      string
	Section   SectionID
	Value     uint32 // byte offset in section, or .equ constant
	IsDefined bool
	IsGlobal  bool
	IsHidden  bool
	IsEqu     bool
	InsnIdx   int // for .text labels: index into Program.Insns (-1 otherwise)
}

// RelocType identifies an ELF32 i386 relocation type.
type RelocType uint8

const (
	Reloc32   RelocType = 1 // R_386_32
	RelocPC32 RelocType = 2 // R_386_PC32
)

// Reloc records a 32-bit relocation site inside a section.
type Reloc struct {
	Section SectionID
	Offset  uint32
	Type    RelocType
	SymIdx  int
	Addend  int32
}

// Program holds the complete parsed and/or encoded representation of one assembly unit.
type Program struct {
	Text    []byte
	Data    []byte
	Rodata  []byte
	BssSize uint32

	Insns  []Instruction
	Syms   []Symbol
	Relocs []Reloc

	symIndex map[string]int
}

// NewProgram initializes an empty Program.
func NewProgram() *Program {
	return &Program{symIndex: make(map[string]int)}
}

// FindSym returns the index of name in Syms, or -1 if not present.
func (p *Program) FindSym(name string) int {
	if idx, ok := p.symIndex[name]; ok {
		return idx
	}
	return -1
}

// GetOrAddSym returns the index of name, creating an undefined symbol entry if needed.
func (p *Program) GetOrAddSym(name string) int {
	if idx, ok := p.symIndex[name]; ok {
		return idx
	}
	idx := len(p.Syms)
	p.Syms = append(p.Syms, Symbol{
		Name:    name,
		Section: SecNone,
		InsnIdx: -1,
	})
	p.symIndex[name] = idx
	return idx
}

// AddReloc appends a relocation record to the program.
func (p *Program) AddReloc(sec SectionID, offset uint32, typ RelocType, symIdx int, addend int32) {
	p.Relocs = append(p.Relocs, Reloc{
		Section: sec,
		Offset:  offset,
		Type:    typ,
		SymIdx:  symIdx,
		Addend:  addend,
	})
}
