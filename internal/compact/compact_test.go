package compact

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gophenc/internal/asm"
	"gophenc/internal/elf32"
	"gophenc/internal/ir"
	"gophenc/internal/x86"
)

func loadAsmCorpus(t *testing.T, dir string) ([]string, []*ir.Program) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.asm"))
	if err != nil || len(files) == 0 {
		t.Skipf("corpus directory %q not found", dir)
	}
	sort.Slice(files, func(i, j int) bool {
		bi := strings.TrimSuffix(filepath.Base(files[i]), ".asm")
		bj := strings.TrimSuffix(filepath.Base(files[j]), ".asm")
		ni, ei := strconv.Atoi(bi)
		nj, ej := strconv.Atoi(bj)
		if ei == nil && ej == nil {
			return ni < nj
		}
		return bi < bj
	})
	progs := make([]*ir.Program, len(files))
	for i, f := range files {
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
		progs[i] = prog
	}
	return files, progs
}

func assertLosslessRoundTrip(t *testing.T, name string, prog *ir.Program, m *Model) int {
	t.Helper()
	cmp := EncodeWithModel(prog, m)
	dec, err := DecodeWithModel(cmp, m)
	if err != nil {
		t.Fatalf("%s: decode error: %v", name, err)
	}
	if !bytes.Equal(elf32.BuildRaw(dec), elf32.BuildRaw(prog)) {
		t.Fatalf("%s: .text mismatch", name)
	}
	if !bytes.Equal(dec.Data, prog.Data) {
		t.Fatalf("%s: .data mismatch", name)
	}
	if !bytes.Equal(dec.Rodata, prog.Rodata) {
		t.Fatalf("%s: .rodata mismatch", name)
	}
	if dec.BssSize != prog.BssSize {
		t.Fatalf("%s: .bss mismatch (%d vs %d)", name, dec.BssSize, prog.BssSize)
	}
	if len(dec.Relocs) != len(prog.Relocs) {
		t.Fatalf("%s: reloc count mismatch (%d vs %d)", name, len(dec.Relocs), len(prog.Relocs))
	}
	return len(cmp)
}

func TestRoundTripAll90AndCVUnder40(t *testing.T) {
	files, progs := loadAsmCorpus(t, "../../data/assembly_to_machine_code")

	totSec := 0
	totDefault := 0
	for i, p := range progs {
		totSec += len(p.Text) + len(p.Data) + len(p.Rodata)
		totDefault += assertLosslessRoundTrip(t, filepath.Base(files[i]), p, &DefaultModel)
	}

	// Pure 2-pass EM 5-fold cross-validation (zero leakage from DefaultModel).
	totCV := 0
	for fold := 0; fold < 5; fold++ {
		var trainFold []*ir.Program
		for i, p := range progs {
			if i%5 != fold {
				trainFold = append(trainFold, p)
			}
		}
		fm := TrainModel(trainFold)
		for i, p := range progs {
			if i%5 == fold {
				totCV += assertLosslessRoundTrip(t, filepath.Base(files[i]), p, fm)
			}
		}
	}

	pctDefault := float64(totDefault) * 100.0 / float64(totSec)
	pctCV := float64(totCV) * 100.0 / float64(totSec)
	t.Logf("90-file benchmark (%d B raw sections): DefaultModel=%d B (%.2f%%), Pure 5-fold CV=%d B (%.2f%%)",
		totSec, totDefault, pctDefault, totCV, pctCV)

	if pctDefault >= 40.0 {
		t.Fatalf("DefaultModel compression %.2f%% >= 40.0%% target", pctDefault)
	}
	if pctCV >= 40.0 {
		t.Fatalf("Pure 5-fold CV compression %.2f%% >= 40.0%% target", pctCV)
	}
}

func TestRoundTripScrapedCorpus(t *testing.T) {
	for _, split := range []string{"train", "test"} {
		dir := filepath.Join("../../data/scraped_dataset", split)
		if _, err := os.Stat(dir); err != nil {
			t.Skipf("scraped split %s not present", split)
		}
		files, progs := loadAsmCorpus(t, dir)
		totSec := 0
		totCmp := 0
		for i, p := range progs {
			totSec += len(p.Text) + len(p.Data) + len(p.Rodata)
			totCmp += assertLosslessRoundTrip(t, filepath.Base(files[i]), p, &DefaultModel)
		}
		pct := float64(totCmp) * 100.0 / float64(totSec)
		t.Logf("Scraped %s (%d files, %d B raw sections): DefaultModel=%d B (%.2f%%)",
			split, len(files), totSec, totCmp, pct)
		if pct >= 40.0 {
			t.Fatalf("scraped %s compression %.2f%% >= 40.0%% target", split, pct)
		}
	}
}
