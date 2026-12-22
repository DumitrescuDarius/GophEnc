package compact

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"

	"gophenc/internal/asm"
	"gophenc/internal/elf32"
	"gophenc/internal/x86"
)

func TestRoundTripAll90AndProfile(t *testing.T) {
	files, err := filepath.Glob("../../data/assembly_to_machine_code/*.asm")
	if err != nil || len(files) == 0 {
		t.Skip("corpus directory not found")
	}

	var st Stats
	rawHits := 0
	totalInsns := 0
	totalCmp := 0
	var rawExamples []string

	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		prog, err := asm.Parse(string(src), f)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		if err := x86.Encode(prog, f); err != nil {
			t.Fatalf("encode %s: %v", f, err)
		}

		cmp := Encode(prog)
		totalCmp += len(cmp)
		dec, err := Decode(cmp)
		if err != nil {
			t.Fatalf("decode %s: %v", f, err)
		}
		if !bytes.Equal(elf32.BuildRaw(dec), elf32.BuildRaw(prog)) {
			t.Fatalf("%s: .text mismatch", filepath.Base(f))
		}
		if !bytes.Equal(dec.Data, prog.Data) {
			t.Fatalf("%s: .data mismatch", filepath.Base(f))
		}
		if !bytes.Equal(dec.Rodata, prog.Rodata) {
			t.Fatalf("%s: .rodata mismatch", filepath.Base(f))
		}
		if dec.BssSize != prog.BssSize {
			t.Fatalf("%s: .bss mismatch", filepath.Base(f))
		}
		if len(dec.Relocs) != len(prog.Relocs) {
			t.Fatalf("%s: reloc count mismatch (%d vs %d)", filepath.Base(f), len(dec.Relocs), len(prog.Relocs))
		}

		CollectStats(prog, &st)
		totalInsns += len(prog.Insns)
	}

	// Count visRaw hits and estimate entropy of each component
	rawHits = int(st.OpGlobal[visRaw])
	entropyBytes := func(counts []float64) float64 {
		tot := 0.0
		for _, c := range counts {
			tot += c
		}
		if tot == 0 {
			return 0
		}
		bits := 0.0
		for _, c := range counts {
			if c > 0 {
				bits -= c * math.Log2(c/tot)
			}
		}
		return bits / 8.0
	}
	opCtxBytes := 0.0
	for c := range st.OpCtx {
		opCtxBytes += entropyBytes(st.OpCtx[c][:])
	}
	roBytes := 0.0
	for c := range st.RodataCtx {
		roBytes += entropyBytes(st.RodataCtx[c][:])
	}
	daBytes := 0.0
	for c := range st.DataCtx {
		daBytes += entropyBytes(st.DataCtx[c][:])
	}

	t.Logf("Total .cmp=%d B across %d files (%d insns, visRaw=%d)", totalCmp, len(files), totalInsns, rawHits)
	t.Logf("Approx entropy breakdown:")
	t.Logf("  OpCtx:      %6.1f B", opCtxBytes)
	t.Logf("  Reg:        %6.1f B (n=%.0f)", entropyBytes(st.RegGlobal[:]), sumF(st.RegGlobal[:]))
	t.Logf("  Alu:        %6.1f B (n=%.0f)", entropyBytes(st.Alu[:]), sumF(st.Alu[:]))
	t.Logf("  CC:         %6.1f B (n=%.0f)", entropyBytes(st.CC[:]), sumF(st.CC[:]))
	t.Logf("  IntClass:   %6.1f B (n=%.0f)", entropyBytes(st.IntClassGlob[:]), sumF(st.IntClassGlob[:]))
	t.Logf("  DeltaClass: %6.1f B (n=%.0f)", entropyBytes(st.DeltaClass[:]), sumF(st.DeltaClass[:]))
	t.Logf("  StdSym:     %6.1f B (n=%.0f)", entropyBytes(st.StdSym[:]), sumF(st.StdSym[:]))
	t.Logf("  MemMode:    %6.1f B (n=%.0f)", entropyBytes(st.MemMode[:]), sumF(st.MemMode[:]))
	t.Logf("  RodataCtx:  %6.1f B", roBytes)
	t.Logf("  DataCtx:    %6.1f B", daBytes)
	t.Logf("  RawByte:    %6.1f B (n=%.0f)", entropyBytes(st.RawByte[:]), sumF(st.RawByte[:]))
	_ = rawExamples
}

func sumF(a []float64) float64 {
	s := 0.0
	for _, v := range a {
		s += v
	}
	return s
}
