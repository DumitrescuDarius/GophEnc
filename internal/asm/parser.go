// Package asm parses 32-bit x86 assembly in AT&T syntax into an ir.Program.
package asm

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"

	"gophenc/internal/ir"
)

// Parse parses AT&T assembly source code and returns the populated Program IR.
func Parse(src string, filename string) (*ir.Program, error) {
	p := &parser{
		prog:     ir.NewProgram(),
		filename: filename,
		curSec:   ir.SecText,
	}
	if p.filename == "" {
		p.filename = "<input>"
	}

	cleaned := stripBlockComments(src)
	lines := strings.Split(cleaned, "\n")
	lines = resolveNumericLocalLabels(lines)

	for i, rawLine := range lines {
		p.line = i + 1
		line := strings.TrimSpace(stripComment(rawLine))
		if line == "" {
			continue
		}
		for _, stmt := range splitTopLevelSemicolons(line) {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" {
				continue
			}
			if err := p.parseLine(stmt); err != nil {
				return nil, err
			}
		}
	}
	return p.prog, nil
}

// stripBlockComments removes C-style /* ... */ comments while preserving newlines and quotes.
func stripBlockComments(src string) string {
	var out strings.Builder
	out.Grow(len(src))
	inDQ, inSQ, inBlock := false, false, false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inBlock {
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlock = false
				i++
			} else if c == '\n' {
				out.WriteByte('\n')
			}
			continue
		}
		if c == '\\' && (inDQ || inSQ) && i+1 < len(src) {
			out.WriteByte(c)
			out.WriteByte(src[i+1])
			i++
			continue
		}
		if c == '"' && !inSQ {
			inDQ = !inDQ
			out.WriteByte(c)
		} else if c == '\'' && !inDQ {
			inSQ = !inSQ
			out.WriteByte(c)
		} else if !inDQ && !inSQ && c == '/' && i+1 < len(src) && src[i+1] == '*' {
			inBlock = true
			i++
		} else {
			out.WriteByte(c)
		}
	}
	return out.String()
}

// splitTopLevelSemicolons splits statements separated by ';' outside quotes.
func splitTopLevelSemicolons(line string) []string {
	var out []string
	inDQ, inSQ := false, false
	start := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && (inDQ || inSQ) {
			i++
			continue
		}
		if c == '"' && !inSQ {
			inDQ = !inDQ
		} else if c == '\'' && !inDQ {
			inSQ = !inSQ
		} else if !inDQ && !inSQ && c == ';' {
			out = append(out, line[start:i])
			start = i + 1
		}
	}
	out = append(out, line[start:])
	return out
}

// resolveNumericLocalLabels rewrites GNU as numeric local labels (e.g. `1:`, `1f`, `1b`)
// into unique internal symbol names (`__L_1_0`, `__L_1_1`, ...).
func resolveNumericLocalLabels(lines []string) []string {
	// Pass 1: find if any numeric local label exists (fast path if none)
	hasNumLabel := false
	for _, l := range lines {
		s := strings.TrimSpace(stripComment(l))
		if len(s) >= 2 && s[0] >= '0' && s[0] <= '9' {
			j := 0
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j < len(s) && s[j] == ':' {
				hasNumLabel = true
				break
			}
		}
	}
	if !hasNumLabel {
		return lines
	}

	counts := make(map[string]int)
	out := make([]string, len(lines))
	for i, raw := range lines {
		code := stripComment(raw)
		trimmed := strings.TrimSpace(code)
		prefix := ""
		// Rewrite leading numeric label(s)
		for len(trimmed) >= 2 && trimmed[0] >= '0' && trimmed[0] <= '9' {
			j := 0
			for j < len(trimmed) && trimmed[j] >= '0' && trimmed[j] <= '9' {
				j++
			}
			if j < len(trimmed) && trimmed[j] == ':' {
				num := trimmed[:j]
				counts[num]++
				prefix += fmt.Sprintf("__L_%s_%d: ", num, counts[num])
				trimmed = strings.TrimSpace(trimmed[j+1:])
				continue
			}
			break
		}
		// Rewrite Nf / Nb references outside quotes
		var sb strings.Builder
		sb.WriteString(prefix)
		inDQ, inSQ := false, false
		for k := 0; k < len(trimmed); {
			c := trimmed[k]
			if c == '\\' && (inDQ || inSQ) && k+1 < len(trimmed) {
				sb.WriteByte(c)
				sb.WriteByte(trimmed[k+1])
				k += 2
				continue
			}
			if c == '"' && !inSQ {
				inDQ = !inDQ
				sb.WriteByte(c)
				k++
				continue
			}
			if c == '\'' && !inDQ {
				inSQ = !inSQ
				sb.WriteByte(c)
				k++
				continue
			}
			if !inDQ && !inSQ && c >= '0' && c <= '9' && (k == 0 || !isIdentChar(trimmed[k-1])) {
				j := k
				for j < len(trimmed) && trimmed[j] >= '0' && trimmed[j] <= '9' {
					j++
				}
				if j < len(trimmed) && (trimmed[j] == 'f' || trimmed[j] == 'b') &&
					(j+1 == len(trimmed) || !isIdentChar(trimmed[j+1])) {
					num := trimmed[k:j]
					id := counts[num]
					if trimmed[j] == 'f' {
						id++
					}
					sb.WriteString(fmt.Sprintf("__L_%s_%d", num, id))
					k = j + 1
					continue
				}
			}
			sb.WriteByte(c)
			k++
		}
		out[i] = sb.String()
	}
	return out
}

type parser struct {
	prog     *ir.Program
	filename string
	curSec   ir.SectionID
	line     int
}

// stripComment removes '#' and '//' comments outside of quoted strings/chars.
func stripComment(line string) string {
	inDQ, inSQ := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && (inDQ || inSQ) {
			i++
			continue
		}
		if c == '"' && !inSQ {
			inDQ = !inDQ
		} else if c == '\'' && !inDQ {
			inSQ = !inSQ
		} else if !inDQ && !inSQ {
			if c == '#' || (c == '/' && i+1 < len(line) && line[i+1] == '/') {
				return line[:i]
			}
		}
	}
	return line
}

func (p *parser) currentOffset() uint32 {
	switch p.curSec {
	case ir.SecText:
		return uint32(len(p.prog.Text))
	case ir.SecData:
		return uint32(len(p.prog.Data))
	case ir.SecRodata:
		return uint32(len(p.prog.Rodata))
	case ir.SecBss:
		return p.prog.BssSize
	default:
		return 0
	}
}

func (p *parser) currentBuf() *[]byte {
	switch p.curSec {
	case ir.SecText:
		return &p.prog.Text
	case ir.SecData:
		return &p.prog.Data
	case ir.SecRodata:
		return &p.prog.Rodata
	default:
		return nil
	}
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '.'
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}

func (p *parser) parseLine(line string) error {
	s := strings.TrimSpace(line)

	// 1. Parse one or more leading labels: `label:`
	for s != "" {
		if !isIdentStart(s[0]) {
			break
		}
		j := 0
		for j < len(s) && isIdentChar(s[j]) {
			j++
		}
		rest := strings.TrimLeft(s[j:], " \t\r")
		if len(rest) > 0 && rest[0] == ':' {
			name := s[:j]
			idx := p.prog.GetOrAddSym(name)
			sym := &p.prog.Syms[idx]
			sym.IsDefined = true
			sym.IsEqu = false
			sym.Section = p.curSec
			if p.curSec == ir.SecText {
				sym.InsnIdx = len(p.prog.Insns)
				sym.Value = 0 // resolved during x86 encoding
			} else {
				sym.Value = p.currentOffset()
			}
			s = strings.TrimSpace(rest[1:])
			continue
		}
		break
	}
	if s == "" {
		return nil
	}

	// 2. Check for `symbol = expr` assignment
	if isIdentStart(s[0]) && s[0] != '.' {
		j := 0
		for j < len(s) && isIdentChar(s[j]) {
			j++
		}
		rest := strings.TrimLeft(s[j:], " \t\r")
		if len(rest) > 0 && rest[0] == '=' {
			name := s[:j]
			exprStr := strings.TrimSpace(rest[1:])
			val, _ := p.evalExpr(exprStr)
			idx := p.prog.GetOrAddSym(name)
			sym := &p.prog.Syms[idx]
			sym.IsEqu = true
			sym.IsDefined = true
			sym.Section = ir.SecNone
			sym.Value = uint32(val.val)
			return nil
		}
	}

	// 3. Assembler directive (`.text`, `.asciz`, `.equ`, etc.)
	if s[0] == '.' {
		dir, rest := splitFirstWord(s)
		return p.handleDirective(strings.ToLower(dir), strings.TrimSpace(rest))
	}

	// 4. Instruction (with optional rep/repe/repne/lock prefix)
	pfx := ir.PrefixNone
	mnem, rest := splitFirstWord(s)
	mnem = strings.ToLower(mnem)
	switch mnem {
	case "rep", "repe", "repz":
		pfx = ir.PrefixRep
		mnem, rest = splitFirstWord(strings.TrimSpace(rest))
		mnem = strings.ToLower(mnem)
	case "repne", "repnz":
		pfx = ir.PrefixRepne
		mnem, rest = splitFirstWord(strings.TrimSpace(rest))
		mnem = strings.ToLower(mnem)
	case "lock":
		pfx = ir.PrefixLock
		mnem, rest = splitFirstWord(strings.TrimSpace(rest))
		mnem = strings.ToLower(mnem)
	}
	if mnem == "" {
		return nil
	}

	ins := ir.Instruction{
		Mnemonic: mnem,
		Prefix:   pfx,
		Line:     p.line,
	}
	for _, opStr := range splitTopLevelCommas(rest) {
		if opStr != "" {
			ins.Ops = append(ins.Ops, p.parseOperand(opStr))
		}
	}
	p.prog.Insns = append(p.prog.Insns, ins)
	return nil
}

func splitFirstWord(s string) (string, string) {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && !unicode.IsSpace(rune(s[i])) {
		i++
	}
	return s[:i], strings.TrimSpace(s[i:])
}

func splitTopLevelCommas(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	depth := 0
	inDQ, inSQ := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && (inDQ || inSQ) {
			i++
			continue
		}
		if c == '"' && !inSQ {
			inDQ = !inDQ
		} else if c == '\'' && !inDQ {
			inSQ = !inSQ
		} else if !inDQ && !inSQ {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			case ',':
				if depth == 0 {
					out = append(out, strings.TrimSpace(s[start:i]))
					start = i + 1
				}
			}
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	return out
}

// ---------------- Directive Handling ----------------

func (p *parser) handleDirective(dir, args string) error {
	switch dir {
	case ".text":
		p.curSec = ir.SecText
	case ".data":
		p.curSec = ir.SecData
	case ".rodata":
		p.curSec = ir.SecRodata
	case ".bss":
		p.curSec = ir.SecBss
	case ".section":
		secName, _ := splitFirstWord(strings.Split(args, ",")[0])
		secName = strings.Trim(secName, "\"")
		switch {
		case secName == ".rodata" || strings.HasPrefix(secName, ".rodata."):
			p.curSec = ir.SecRodata
		case secName == ".text" || strings.HasPrefix(secName, ".text."):
			p.curSec = ir.SecText
		case secName == ".data" || strings.HasPrefix(secName, ".data."):
			p.curSec = ir.SecData
		case secName == ".bss" || strings.HasPrefix(secName, ".bss."):
			p.curSec = ir.SecBss
		case strings.HasPrefix(secName, ".note"):
			// Ignore .note.GNU-stack and similar metadata sections
		default:
			return fmt.Errorf("%s:%d: unsupported section %q", p.filename, p.line, secName)
		}
	case ".comm", ".lcomm":
		parts := splitTopLevelCommas(args)
		if len(parts) >= 2 {
			sz, _ := p.evalExpr(parts[1])
			align := uint32(1)
			if len(parts) >= 3 {
				al, _ := p.evalExpr(parts[2])
				if al.val > 0 {
					align = uint32(al.val)
				}
			}
			if rem := p.prog.BssSize % align; rem != 0 {
				p.prog.BssSize += align - rem
			}
			idx := p.prog.GetOrAddSym(parts[0])
			sym := &p.prog.Syms[idx]
			sym.IsDefined = true
			sym.Section = ir.SecBss
			sym.Value = p.prog.BssSize
			if dir == ".comm" {
				sym.IsGlobal = true
			}
			if sz.val > 0 {
				p.prog.BssSize += uint32(sz.val)
			}
		}
	case ".p2align":
		parts := splitTopLevelCommas(args)
		if len(parts) >= 1 {
			pw, _ := p.evalExpr(parts[0])
			if pw.val > 0 && pw.val < 16 {
				align := uint32(1) << uint(pw.val)
				off := p.currentOffset()
				if rem := off % align; rem != 0 {
					pad := align - rem
					if p.curSec == ir.SecBss {
						p.prog.BssSize += pad
					} else if buf := p.currentBuf(); buf != nil {
						*buf = append(*buf, make([]byte, pad)...)
					}
				}
			}
		}
	case ".type", ".size", ".file", ".ident", ".local", ".cfi_startproc", ".cfi_endproc", ".cfi_def_cfa", ".cfi_def_cfa_offset", ".cfi_offset", ".cfi_def_cfa_register", ".cfi_restore":
		// Harmless ELF/DWARF metadata directives
	case ".globl", ".global":
		for _, sym := range splitTopLevelCommas(args) {
			if sym != "" {
				idx := p.prog.GetOrAddSym(sym)
				p.prog.Syms[idx].IsGlobal = true
			}
		}
	case ".hidden":
		for _, sym := range splitTopLevelCommas(args) {
			if sym != "" {
				idx := p.prog.GetOrAddSym(sym)
				p.prog.Syms[idx].IsHidden = true
			}
		}
	case ".equ", ".set":
		parts := splitTopLevelCommas(args)
		if len(parts) >= 2 {
			val, _ := p.evalExpr(parts[1])
			idx := p.prog.GetOrAddSym(parts[0])
			sym := &p.prog.Syms[idx]
			sym.IsEqu = true
			sym.IsDefined = true
			sym.Section = ir.SecNone
			sym.Value = uint32(val.val)
		}
	case ".ascii", ".asciz", ".string":
		buf := p.currentBuf()
		if buf == nil {
			return nil
		}
		addNul := dir != ".ascii"
		for _, lit := range splitTopLevelCommas(args) {
			if decoded, ok := parseStringLiteral(lit); ok {
				*buf = append(*buf, decoded...)
				if addNul {
					*buf = append(*buf, 0)
				}
			}
		}
	case ".byte", ".word", ".short", ".long", ".int", ".quad":
		buf := p.currentBuf()
		if buf == nil {
			return nil
		}
		size := 4
		switch dir {
		case ".byte":
			size = 1
		case ".word", ".short":
			size = 2
		case ".quad":
			size = 8
		}
		for _, item := range splitTopLevelCommas(args) {
			if item == "" {
				continue
			}
			v, _ := p.evalExpr(item)
			if v.sym != "" && size == 4 {
				sidx := p.prog.GetOrAddSym(v.sym)
				p.prog.AddReloc(p.curSec, uint32(len(*buf)), ir.Reloc32, sidx, int32(v.val))
				*buf = binary.LittleEndian.AppendUint32(*buf, uint32(v.val))
			} else {
				switch size {
				case 1:
					*buf = append(*buf, byte(v.val))
				case 2:
					*buf = binary.LittleEndian.AppendUint16(*buf, uint16(v.val))
				case 4:
					*buf = binary.LittleEndian.AppendUint32(*buf, uint32(v.val))
				case 8:
					*buf = binary.LittleEndian.AppendUint64(*buf, uint64(v.val))
				}
			}
		}
	case ".float", ".single":
		buf := p.currentBuf()
		if buf == nil {
			return nil
		}
		for _, item := range splitTopLevelCommas(args) {
			if item == "" {
				continue
			}
			fv, err := strconv.ParseFloat(item, 32)
			if err != nil {
				return fmt.Errorf("%s:%d: invalid float %q", p.filename, p.line, item)
			}
			*buf = binary.LittleEndian.AppendUint32(*buf, math.Float32bits(float32(fv)))
		}
	case ".double":
		buf := p.currentBuf()
		if buf == nil {
			return nil
		}
		for _, item := range splitTopLevelCommas(args) {
			if item == "" {
				continue
			}
			dv, err := strconv.ParseFloat(item, 64)
			if err != nil {
				return fmt.Errorf("%s:%d: invalid double %q", p.filename, p.line, item)
			}
			*buf = binary.LittleEndian.AppendUint64(*buf, math.Float64bits(dv))
		}
	case ".space", ".skip", ".zero":
		parts := splitTopLevelCommas(args)
		cnt, _ := p.evalExpr(parts[0])
		var fill byte
		if len(parts) >= 2 {
			fv, _ := p.evalExpr(parts[1])
			fill = byte(fv.val)
		}
		n := 0
		if cnt.val > 0 {
			n = int(cnt.val)
		}
		if p.curSec == ir.SecBss {
			p.prog.BssSize += uint32(n)
		} else if buf := p.currentBuf(); buf != nil {
			pad := make([]byte, n)
			if fill != 0 {
				for i := range pad {
					pad[i] = fill
				}
			}
			*buf = append(*buf, pad...)
		}
	case ".balign", ".align":
		parts := splitTopLevelCommas(args)
		al, _ := p.evalExpr(parts[0])
		align := uint32(1)
		if al.val > 0 {
			align = uint32(al.val)
		}
		off := p.currentOffset()
		if rem := off % align; rem != 0 {
			pad := align - rem
			if p.curSec == ir.SecBss {
				p.prog.BssSize += pad
			} else if buf := p.currentBuf(); buf != nil {
				*buf = append(*buf, make([]byte, pad)...)
			}
		}
	default:
		return fmt.Errorf("%s:%d: unsupported directive %q", p.filename, p.line, dir)
	}
	return nil
}

func parseEscape(s string, i int) (byte, int) {
	if i >= len(s) {
		return 0, i
	}
	c := s[i]
	i++
	switch c {
	case 'n':
		return '\n', i
	case 't':
		return '\t', i
	case 'r':
		return '\r', i
	case '\\':
		return '\\', i
	case '"':
		return '"', i
	case '\'':
		return '\'', i
	case 'a':
		return '\a', i
	case 'b':
		return '\b', i
	case 'f':
		return '\f', i
	case 'v':
		return '\v', i
	case 'x':
		v := 0
		for i < len(s) {
			d := s[i]
			if d >= '0' && d <= '9' {
				v = v*16 + int(d-'0')
			} else if d >= 'a' && d <= 'f' {
				v = v*16 + int(d-'a'+10)
			} else if d >= 'A' && d <= 'F' {
				v = v*16 + int(d-'A'+10)
			} else {
				break
			}
			i++
		}
		return byte(v), i
	default:
		if c >= '0' && c <= '7' {
			v := int(c - '0')
			for k := 0; k < 2 && i < len(s) && s[i] >= '0' && s[i] <= '7'; k++ {
				v = v*8 + int(s[i]-'0')
				i++
			}
			return byte(v), i
		}
		return c, i
	}
}

func parseStringLiteral(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '"' {
		return nil, false
	}
	var out []byte
	for i := 1; i < len(s); {
		if s[i] == '"' {
			return out, true
		}
		if s[i] == '\\' {
			b, next := parseEscape(s, i+1)
			out = append(out, b)
			i = next
		} else {
			out = append(out, s[i])
			i++
		}
	}
	return out, true
}

// ---------------- Register & Operand Parsing ----------------

var regTable = map[string]ir.RegID{
	"eax": ir.RegEAX, "ecx": ir.RegECX, "edx": ir.RegEDX, "ebx": ir.RegEBX,
	"esp": ir.RegESP, "ebp": ir.RegEBP, "esi": ir.RegESI, "edi": ir.RegEDI,
	"ax": ir.RegAX, "cx": ir.RegCX, "dx": ir.RegDX, "bx": ir.RegBX,
	"sp": ir.RegSP, "bp": ir.RegBP, "si": ir.RegSI, "di": ir.RegDI,
	"al": ir.RegAL, "cl": ir.RegCL, "dl": ir.RegDL, "bl": ir.RegBL,
	"ah": ir.RegAH, "ch": ir.RegCH, "dh": ir.RegDH, "bh": ir.RegBH,
	"xmm0": ir.RegXMM0, "xmm1": ir.RegXMM1, "xmm2": ir.RegXMM2, "xmm3": ir.RegXMM3,
	"xmm4": ir.RegXMM4, "xmm5": ir.RegXMM5, "xmm6": ir.RegXMM6, "xmm7": ir.RegXMM7,
	"st": ir.RegST0, "st(0)": ir.RegST0, "st(1)": ir.RegST1, "st(2)": ir.RegST2,
	"st(3)": ir.RegST3, "st(4)": ir.RegST4, "st(5)": ir.RegST5, "st(6)": ir.RegST6,
	"st(7)": ir.RegST7,
}

func parseReg(tok string) ir.RegID {
	tok = strings.TrimSpace(tok)
	if !strings.HasPrefix(tok, "%") {
		return ir.RegNone
	}
	if id, ok := regTable[strings.ToLower(tok[1:])]; ok {
		return id
	}
	return ir.RegNone
}

func (p *parser) parseOperand(s string) ir.Operand {
	s = strings.TrimSpace(s)
	// Strip indirect call/jmp prefix '*' (e.g. `call *%eax`, `jmp *(%ebx)`)
	if strings.HasPrefix(s, "*") {
		s = strings.TrimSpace(s[1:])
	}
	op := ir.Operand{
		Reg:   ir.RegNone,
		Base:  ir.RegNone,
		Index: ir.RegNone,
		Scale: 1,
	}

	// Immediate: $expr
	if strings.HasPrefix(s, "$") {
		v, _ := p.evalExpr(s[1:])
		op.Kind = ir.OpImm
		op.Imm = v.val
		op.Sym = v.sym
		return op
	}

	// Direct register: %reg
	if strings.HasPrefix(s, "%") {
		op.Kind = ir.OpReg
		op.Reg = parseReg(s)
		return op
	}

	// Memory or bare symbol: [disp][(base[,index[,scale]])]
	op.Kind = ir.OpMem
	addrIdx := findAddrParen(s)
	if addrIdx >= 0 {
		dispStr := strings.TrimSpace(s[:addrIdx])
		if dispStr != "" {
			v, _ := p.evalExpr(dispStr)
			op.Imm = v.val
			op.Sym = v.sym
		}
		op.HasParens = true
		inside := strings.TrimSpace(s[addrIdx+1:])
		if closeIdx := strings.LastIndexByte(inside, ')'); closeIdx >= 0 {
			inside = inside[:closeIdx]
		}
		parts := strings.Split(inside, ",")
		if len(parts) >= 1 && strings.TrimSpace(parts[0]) != "" {
			op.Base = parseReg(parts[0])
		}
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			op.Index = parseReg(parts[1])
		}
		if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
			sc, _ := p.evalExpr(parts[2])
			op.Scale = int(sc.val)
		}
	} else {
		v, _ := p.evalExpr(s)
		op.Imm = v.val
		op.Sym = v.sym
	}
	return op
}

// findAddrParen locates the opening '(' of an AT&T memory operand such as
// `disp(%ebp)` or `tabel(,%edi,4)`, ignoring arithmetic grouping parentheses.
func findAddrParen(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			if depth == 0 {
				after := strings.TrimLeft(s[i+1:], " \t")
				if len(after) > 0 && (after[0] == '%' || after[0] == ',') {
					return i
				}
			}
			depth++
		case ')':
			depth--
		}
	}
	return -1
}

// ---------------- Constant & Symbol+Offset Expression Evaluator ----------------

type exprVal struct {
	val int64
	sym string
}

type exprParser struct {
	p   *parser
	s   string
	pos int
}

func (p *parser) evalExpr(s string) (exprVal, int) {
	ep := &exprParser{p: p, s: s}
	v := ep.parseBit()
	return v, ep.pos
}

func (e *exprParser) skipWS() {
	for e.pos < len(e.s) && (e.s[e.pos] == ' ' || e.s[e.pos] == '\t' || e.s[e.pos] == '\r') {
		e.pos++
	}
}

func (e *exprParser) peek() byte {
	e.skipWS()
	if e.pos >= len(e.s) {
		return 0
	}
	return e.s[e.pos]
}

func (e *exprParser) parseBit() exprVal {
	lhs := e.parseShift()
	for {
		c := e.peek()
		if c != '&' && c != '|' && c != '^' {
			break
		}
		e.pos++
		rhs := e.parseShift()
		switch c {
		case '&':
			lhs.val &= rhs.val
		case '|':
			lhs.val |= rhs.val
		case '^':
			lhs.val ^= rhs.val
		}
	}
	return lhs
}

func (e *exprParser) parseShift() exprVal {
	lhs := e.parseAdd()
	for {
		e.skipWS()
		if e.pos+1 < len(e.s) && e.s[e.pos] == '<' && e.s[e.pos+1] == '<' {
			e.pos += 2
			rhs := e.parseAdd()
			lhs.val <<= rhs.val
		} else if e.pos+1 < len(e.s) && e.s[e.pos] == '>' && e.s[e.pos+1] == '>' {
			e.pos += 2
			rhs := e.parseAdd()
			lhs.val >>= rhs.val
		} else {
			break
		}
	}
	return lhs
}

func (e *exprParser) parseAdd() exprVal {
	lhs := e.parseMul()
	for {
		c := e.peek()
		if c != '+' && c != '-' {
			break
		}
		e.pos++
		rhs := e.parseMul()
		if c == '+' {
			lhs.val += rhs.val
			if lhs.sym == "" && rhs.sym != "" {
				lhs.sym = rhs.sym
			}
		} else {
			// Support `. - sym` and `sym1 - sym2` within the same section
			if lhs.sym == "" && rhs.sym != "" {
				if idx := e.p.prog.FindSym(rhs.sym); idx >= 0 {
					s := &e.p.prog.Syms[idx]
					if s.IsDefined && s.Section == e.p.curSec {
						lhs.val -= int64(s.Value)
						continue
					}
				}
				lhs.val -= rhs.val
			} else if lhs.sym != "" && rhs.sym != "" {
				li := e.p.prog.FindSym(lhs.sym)
				ri := e.p.prog.FindSym(rhs.sym)
				if li >= 0 && ri >= 0 &&
					e.p.prog.Syms[li].IsDefined && e.p.prog.Syms[ri].IsDefined &&
					e.p.prog.Syms[li].Section == e.p.prog.Syms[ri].Section {
					lhs.val = int64(e.p.prog.Syms[li].Value) - int64(e.p.prog.Syms[ri].Value)
					lhs.sym = ""
				} else {
					lhs.val -= rhs.val
				}
			} else {
				lhs.val -= rhs.val
			}
		}
	}
	return lhs
}

func (e *exprParser) parseMul() exprVal {
	lhs := e.parseUnary()
	for {
		c := e.peek()
		if c != '*' && c != '/' && c != '%' {
			break
		}
		e.pos++
		rhs := e.parseUnary()
		switch c {
		case '*':
			lhs.val *= rhs.val
		case '/':
			if rhs.val != 0 {
				lhs.val /= rhs.val
			}
		case '%':
			if rhs.val != 0 {
				lhs.val %= rhs.val
			}
		}
	}
	return lhs
}

func (e *exprParser) parseUnary() exprVal {
	c := e.peek()
	switch c {
	case '+':
		e.pos++
		return e.parseUnary()
	case '-':
		e.pos++
		v := e.parseUnary()
		v.val = -v.val
		return v
	case '~':
		e.pos++
		v := e.parseUnary()
		v.val = ^v.val
		return v
	}
	return e.parsePrimary()
}

func (e *exprParser) parsePrimary() exprVal {
	c := e.peek()
	if c == '(' {
		e.pos++
		v := e.parseBit()
		if e.peek() == ')' {
			e.pos++
		}
		return v
	}
	if c == '\'' {
		e.pos++
		var val byte
		if e.pos < len(e.s) && e.s[e.pos] == '\\' {
			val, e.pos = parseEscape(e.s, e.pos+1)
		} else if e.pos < len(e.s) {
			val = e.s[e.pos]
			e.pos++
		}
		if e.pos < len(e.s) && e.s[e.pos] == '\'' {
			e.pos++
		}
		return exprVal{val: int64(val)}
	}
	if c >= '0' && c <= '9' {
		start := e.pos
		if e.pos+1 < len(e.s) && e.s[e.pos] == '0' && (e.s[e.pos+1] == 'b' || e.s[e.pos+1] == 'B') {
			e.pos += 2
			var v uint64
			for e.pos < len(e.s) && (e.s[e.pos] == '0' || e.s[e.pos] == '1') {
				v = (v << 1) | uint64(e.s[e.pos]-'0')
				e.pos++
			}
			return exprVal{val: int64(v)}
		}
		if e.pos+1 < len(e.s) && e.s[e.pos] == '0' && (e.s[e.pos+1] == 'x' || e.s[e.pos+1] == 'X') {
			e.pos += 2
			for e.pos < len(e.s) && isHexDigit(e.s[e.pos]) {
				e.pos++
			}
			v, _ := strconv.ParseUint(e.s[start:e.pos], 0, 64)
			return exprVal{val: int64(v)}
		}
		for e.pos < len(e.s) && e.s[e.pos] >= '0' && e.s[e.pos] <= '9' {
			e.pos++
		}
		v, _ := strconv.ParseUint(e.s[start:e.pos], 0, 64)
		return exprVal{val: int64(v)}
	}
	if c == '.' && (e.pos+1 >= len(e.s) || !isIdentChar(e.s[e.pos+1])) {
		e.pos++
		return exprVal{val: int64(e.p.currentOffset())}
	}
	if isIdentStart(c) {
		start := e.pos
		for e.pos < len(e.s) && isIdentChar(e.s[e.pos]) {
			e.pos++
		}
		name := e.s[start:e.pos]
		if idx := e.p.prog.FindSym(name); idx >= 0 && e.p.prog.Syms[idx].IsEqu {
			return exprVal{val: int64(int32(e.p.prog.Syms[idx].Value))}
		}
		return exprVal{sym: name}
	}
	return exprVal{}
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
