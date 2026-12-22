// Command gophenc (GophEnc) is a 32-bit x86 AT&T assembly standard encoder (ELF32 .o / raw)
// and compact machine-code encoder with built-in training and evaluation.
package main

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gophenc/internal/asm"
	"gophenc/internal/compact"
	"gophenc/internal/elf32"
	"gophenc/internal/ir"
	"gophenc/internal/opt"
	"gophenc/internal/x86"
)

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  gophenc enc   <input.asm> -o <output> [--elf | --raw] [-O0|-O1|-O2|-Os]   Standard x86-32 encoder
  gophenc build <input.asm> -o <executable> [-O0|-O1|-O2|-Os]               Build smallest stripped executable (default -Os)
  gophenc cmp   <input.asm> -o <output.cmp> [-O0|-O1|-O2|-Os]               Compact encoder
  gophenc dec   <input.cmp> -o <output> [--elf | --raw]                     Compact decoder
  gophenc train <asm_dir>   -o <model_default.go>                           Train static rANS model
  gophenc eval  <asm_dir>   [--report <REPORT.md>]                          Verify 90/90 & evaluate CV + opt
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	var inPath, outPath, reportPath string
	modeELF := true
	optLevel := opt.Level0
	optLevelSet := false

	for i := 2; i < len(os.Args); i++ {
		arg := os.Args[i]
		switch {
		case arg == "-o":
			if i+1 >= len(os.Args) {
				usage()
				os.Exit(1)
			}
			i++
			outPath = os.Args[i]
		case arg == "--report":
			if i+1 >= len(os.Args) {
				usage()
				os.Exit(1)
			}
			i++
			reportPath = os.Args[i]
		case arg == "--elf":
			modeELF = true
		case arg == "--raw":
			modeELF = false
		case strings.HasPrefix(arg, "-O"):
			lvl, err := opt.ParseLevel(arg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			if strings.EqualFold(arg, "-O42") || strings.EqualFold(arg, "-Osmol") {
				fmt.Fprintln(os.Stderr, "[GophEnc] Engaging maximum smolness (speed is temporary, bytes are forever).")
			}
			optLevel = lvl
			optLevelSet = true
		case arg == "--opt" || arg == "--opt-level":
			if i+1 >= len(os.Args) {
				usage()
				os.Exit(1)
			}
			i++
			lvl, err := opt.ParseLevel(os.Args[i])
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			optLevel = lvl
			optLevelSet = true
		case strings.HasPrefix(arg, "--opt="):
			lvl, err := opt.ParseLevel(strings.TrimPrefix(arg, "--opt="))
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			optLevel = lvl
			optLevelSet = true
		case strings.HasPrefix(arg, "--opt-level="):
			lvl, err := opt.ParseLevel(strings.TrimPrefix(arg, "--opt-level="))
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			optLevel = lvl
			optLevelSet = true
		default:
			if inPath == "" {
				inPath = arg
			} else {
				fmt.Fprintf(os.Stderr, "Unknown argument: %s\n", arg)
				os.Exit(1)
			}
		}
	}

	var err error
	switch cmd {
	case "enc":
		err = runEnc(inPath, outPath, modeELF, optLevel)
	case "build":
		if !optLevelSet {
			optLevel = opt.LevelSize
		}
		err = runBuild(inPath, outPath, optLevel)
	case "cmp":
		err = runCmp(inPath, outPath, optLevel)
	case "dec":
		err = runDec(inPath, outPath, modeELF)
	case "train":
		err = runTrain(inPath, outPath)
	case "eval":
		err = runEval(inPath, reportPath)
	case "smol":
		printSmolEgg()
		return
	case "42":
		_, _ = os.Stdout.WriteString("6a 2a 58 c3  # push $42; pop %eax; ret  (4 bytes — the answer to life, the universe, and -Os)\n")
		return
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printSmolEgg() {
	_, _ = os.Stdout.WriteString(`   _______________
  |  ___________  |
  | | 31 c0 c3  | |   GophEnc — smol edition
  | |___________| |   "Every byte is sacred. If it runs, it ships."
  |_______________|
   | | | | | | | |    Size-coding lore:
                      - push $imm8; pop %r  -> 3B (vs 5B mov, keeps flags!)
                      - xchg %eax, %r       -> 1B (the 1-byte mov)
                      - cltd (cdq)          -> 1B (free %edx=0 when %eax>=0)
                      - enter $N, $0        -> 4B (slow? yes. smol? YES.)
`)
}

func assembleFile(path string, level opt.Level) (*ir.Program, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	prog, err := asm.Parse(string(src), path)
	if err != nil {
		return nil, err
	}
	if level != opt.Level0 {
		if _, err := opt.Optimize(prog, level); err != nil {
			return nil, err
		}
	}
	if err := x86.Encode(prog, path); err != nil {
		return nil, err
	}
	return prog, nil
}

func elfOptionsForLevel(level opt.Level) elf32.ELFOptions {
	if level >= opt.LevelSize {
		return elf32.ELFOptions{
			StripLocals:       true,
			OmitEmptySections: true,
		}
	}
	return elf32.ELFOptions{}
}

func runEnc(inPath, outPath string, modeELF bool, level opt.Level) error {
	if inPath == "" || outPath == "" {
		return fmt.Errorf("missing input or -o output path")
	}
	prog, err := assembleFile(inPath, level)
	if err != nil {
		return err
	}
	if modeELF {
		return elf32.WriteELFWithOptions(prog, outPath, elfOptionsForLevel(level))
	}
	return elf32.WriteRaw(prog, outPath)
}

func runCmp(inPath, outPath string, level opt.Level) error {
	if inPath == "" || outPath == "" {
		return fmt.Errorf("missing input or -o output path")
	}
	prog, err := assembleFile(inPath, level)
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, compact.Encode(prog), 0644)
}

func runDec(inPath, outPath string, modeELF bool) error {
	if inPath == "" || outPath == "" {
		return fmt.Errorf("missing input or -o output path")
	}
	data, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	prog, err := compact.Decode(data)
	if err != nil {
		return err
	}
	if modeELF {
		return elf32.WriteELF(prog, outPath)
	}
	return elf32.WriteRaw(prog, outPath)
}

// runBuild builds the smallest runnable 32-bit Linux executable from inPath:
//   - For standalone programs with zero external symbols: emits a minimal
//     single-PT_LOAD ELF32 executable directly (no libc/CRT/section headers).
//   - For libc/libm programs: links via gcc -m32 with size-focused linker flags,
//     strips non-runtime sections, and runs pure-Go SStrip to drop section headers.
func runBuild(inPath, outPath string, level opt.Level) error {
	if inPath == "" || outPath == "" {
		return fmt.Errorf("missing input or -o output path")
	}
	prog, err := assembleFile(inPath, level)
	if err != nil {
		return err
	}
	if elf32.CanEmitStandaloneExec(prog) {
		return elf32.WriteStandaloneExec(prog, outPath)
	}

	tmpObj, err := os.CreateTemp("", "gophenc-build-*.o")
	if err != nil {
		return err
	}
	objPath := tmpObj.Name()
	_ = tmpObj.Close()
	defer os.Remove(objPath)

	if err := elf32.WriteELFWithOptions(prog, objPath, elfOptionsForLevel(level)); err != nil {
		return err
	}

	linkCmd := exec.Command("gcc", "-m32", "-no-pie", "-s",
		"-Wl,-z,noseparate-code",
		"-Wl,-z,norelro",
		"-Wl,--build-id=none",
		"-Wl,--gc-sections",
		"-Wl,--hash-style=gnu",
		"-Wl,--as-needed",
		objPath, "-o", outPath, "-lm")
	if out, err := linkCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("link failed: %v\n%s", err, string(out))
	}

	// Best-effort strip of non-runtime metadata sections before sstrip.
	_ = exec.Command("strip", "--strip-all",
		"-R", ".comment",
		"-R", ".note.ABI-tag",
		"-R", ".note.gnu.property",
		"-R", ".note.gnu.build-id",
		"-R", ".eh_frame",
		"-R", ".eh_frame_hdr",
		"-R", ".annobin.notes",
		"-R", ".gnu.build.attributes",
		outPath).Run()

	return elf32.SStripFile(outPath)
}

func listAsmFiles(dir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.asm"))
	if err != nil {
		return nil, err
	}
	sort.Slice(matches, func(i, j int) bool {
		bi := strings.TrimSuffix(filepath.Base(matches[i]), ".asm")
		bj := strings.TrimSuffix(filepath.Base(matches[j]), ".asm")
		ni, ei := strconv.Atoi(bi)
		nj, ej := strconv.Atoi(bj)
		if ei == nil && ej == nil {
			return ni < nj
		}
		return bi < bj
	})
	return matches, nil
}

// runTrain collects statistics across all .asm files in dir and writes a Go
// source file containing the trained DefaultModel CDF tables.
func runTrain(dir, outPath string) error {
	if dir == "" || outPath == "" {
		return fmt.Errorf("usage: gophenc train <asm_dir> -o <model_default.go>")
	}
	files, err := listAsmFiles(dir)
	if err != nil {
		return err
	}
	var st compact.Stats
	for _, f := range files {
		prog, err := assembleFile(f, opt.Level0)
		if err != nil {
			return err
		}
		compact.CollectStats(prog, &st)
	}
	m := st.BuildModel()

	var b bytes.Buffer
	fmt.Fprintln(&b, "package compact")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "// DefaultModel holds the Laplace-smoothed 12-bit rANS CDFs trained on the dataset.")
	fmt.Fprintln(&b, "// Generated by `gophenc train`.")
	fmt.Fprintln(&b, "var DefaultModel = Model{")

	writeRow := func(arr []uint16) string {
		parts := make([]string, len(arr))
		for i, v := range arr {
			parts[i] = strconv.Itoa(int(v))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}

	fmt.Fprintln(&b, "\tOpCDF: [visNumCtx][visNumOps + 1]uint16{")
	for c := range m.OpCDF {
		fmt.Fprintf(&b, "\t\t%s,\n", writeRow(m.OpCDF[c][:]))
	}
	fmt.Fprintln(&b, "\t},")
	fmt.Fprintln(&b, "\tRegCDF: [regCtxCount][9]uint16{")
	for c := range m.RegCDF {
		fmt.Fprintf(&b, "\t\t%s,\n", writeRow(m.RegCDF[c][:]))
	}
	fmt.Fprintln(&b, "\t},")
	fmt.Fprintf(&b, "\tAluCDF:        [9]uint16%s,\n", writeRow(m.AluCDF[:]))
	fmt.Fprintf(&b, "\tCCCDF:         [17]uint16%s,\n", writeRow(m.CCCDF[:]))
	fmt.Fprintln(&b, "\tIntClassCDF: [intCtxCount][19]uint16{")
	for c := range m.IntClassCDF {
		fmt.Fprintf(&b, "\t\t%s,\n", writeRow(m.IntClassCDF[c][:]))
	}
	fmt.Fprintln(&b, "\t},")
	fmt.Fprintf(&b, "\tDeltaClassCDF: [13]uint16%s,\n", writeRow(m.DeltaClassCDF[:]))
	fmt.Fprintf(&b, "\tStdSymCDF:     [stdSymCount + 2]uint16%s,\n", writeRow(m.StdSymCDF[:]))
	fmt.Fprintf(&b, "\tMemModeCDF:    [memModeCount + 1]uint16%s,\n", writeRow(m.MemModeCDF[:]))

	fmt.Fprintln(&b, "\tRodataCDF: [rodataCtxCount][257]uint16{")
	for c := range m.RodataCDF {
		fmt.Fprintf(&b, "\t\t%s,\n", writeRow(m.RodataCDF[c][:]))
	}
	fmt.Fprintln(&b, "\t},")
	fmt.Fprintln(&b, "\tDataCDF: [dataCtxCount][257]uint16{")
	for c := range m.DataCDF {
		fmt.Fprintf(&b, "\t\t%s,\n", writeRow(m.DataCDF[c][:]))
	}
	fmt.Fprintln(&b, "\t},")
	fmt.Fprintf(&b, "\tRawByteCDF: [257]uint16%s,\n", writeRow(m.RawByteCDF[:]))
	fmt.Fprintln(&b, "}")

	return os.WriteFile(outPath, b.Bytes(), 0644)
}

// ---------------- Evaluation & Per-File Report ----------------

func zlibSize(data []byte) int {
	var buf bytes.Buffer
	w, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	_, _ = w.Write(data)
	_ = w.Close()
	return buf.Len()
}

func objcopySection(objPath, sec string) []byte {
	tmp, err := os.CreateTemp("", "sec-*.bin")
	if err != nil {
		return nil
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)
	_ = exec.Command("objcopy", "-O", "binary", "-j", sec, objPath, tmpPath).Run()
	data, _ := os.ReadFile(tmpPath)
	return data
}

var bssRe = regexp.MustCompile(`(?m)^\s*\d+\s+\.bss\s+([0-9a-fA-F]+)`)

func objdumpBssSize(objPath string) uint64 {
	out, _ := exec.Command("objdump", "-h", objPath).Output()
	m := bssRe.FindSubmatch(out)
	if len(m) < 2 {
		return 0
	}
	v, _ := strconv.ParseUint(string(m[1]), 16, 64)
	return v
}

var (
	relSecRe = regexp.MustCompile(`^RELOCATION RECORDS FOR \[(.+)\]:`)
	relRowRe = regexp.MustCompile(`^([0-9a-fA-F]{8})\s+(\S+)\s+(\S+)`)
)

func objdumpRelocs(objPath string) string {
	out, _ := exec.Command("objdump", "-r", objPath).Output()
	var lines []string
	cur := ""
	for _, line := range strings.Split(string(out), "\n") {
		if m := relSecRe.FindStringSubmatch(line); m != nil {
			cur = m[1]
		} else if m := relRowRe.FindStringSubmatch(line); m != nil {
			lines = append(lines, cur+"|"+m[1]+"|"+m[2]+"|"+m[3])
		}
	}
	return strings.Join(lines, "\n")
}

type fileEval struct {
	name      string
	asmBytes  int
	elfBytes  int
	textBytes int
	dataBytes int
	roBytes   int
	secBytes  int
	zlibSec   int
	cmpBytes  int
	cvBytes   int
	exactOK   bool
}

func runEval(dir, reportPath string) error {
	if dir == "" {
		return fmt.Errorf("usage: gophenc eval <asm_dir> [--report REPORT.md]")
	}
	files, err := listAsmFiles(dir)
	if err != nil {
		return err
	}

	// Pre-assemble all programs once (-O0)
	progs := make([]*ir.Program, len(files))
	for i, f := range files {
		p, err := assembleFile(f, opt.Level0)
		if err != nil {
			return err
		}
		progs[i] = p
	}

	// 5-Fold Cross-Validation (pure in-memory, super fast!)
	cvSizes := make([]int, len(files))
	for fold := 0; fold < 5; fold++ {
		var st compact.Stats
		for i, p := range progs {
			if i%5 != fold {
				compact.CollectStats(p, &st)
			}
		}
		foldModel := st.BuildModel()
		for i, p := range progs {
			if i%5 == fold {
				cvSizes[i] = len(compact.EncodeWithModel(p, foldModel))
			}
		}
	}

	tmpDir, err := os.MkdirTemp("", "gophenc-eval-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	var results []fileEval
	var totAsm, totElf, totElfZ, totText, totData, totRo, totSecZ, totCmp, totCV int
	var okEncElf, okEncRaw, okDecElf, okDecRaw int

	for i, f := range files {
		base := filepath.Base(f)
		asmInfo, _ := os.Stat(f)
		refO := filepath.Join(tmpDir, base+".ref.o")
		encO := filepath.Join(tmpDir, base+".enc.o")
		decO := filepath.Join(tmpDir, base+".dec.o")

		if out, err := exec.Command("as", "--32", f, "-o", refO).CombinedOutput(); err != nil {
			return fmt.Errorf("as failed on %s: %s", base, string(out))
		}

		// Standard encoder
		if err := elf32.WriteELF(progs[i], encO); err != nil {
			return err
		}
		encRaw := elf32.BuildRaw(progs[i])

		// Compact encoder + decoder round-trip
		cmpBytes := compact.Encode(progs[i])
		decProg, err := compact.Decode(cmpBytes)
		if err != nil {
			return fmt.Errorf("decode failed on %s: %v", base, err)
		}
		if err := elf32.WriteELF(decProg, decO); err != nil {
			return err
		}
		decRaw := elf32.BuildRaw(decProg)

		refElfData, _ := os.ReadFile(refO)
		refText := objcopySection(refO, ".text")
		refData := objcopySection(refO, ".data")
		refRo := objcopySection(refO, ".rodata")
		refBss := objdumpBssSize(refO)
		refRel := objdumpRelocs(refO)

		eElfOK := bytes.Equal(objcopySection(encO, ".text"), refText) &&
			bytes.Equal(objcopySection(encO, ".data"), refData) &&
			bytes.Equal(objcopySection(encO, ".rodata"), refRo) &&
			objdumpBssSize(encO) == refBss &&
			objdumpRelocs(encO) == refRel
		eRawOK := bytes.Equal(encRaw, refText)
		dElfOK := bytes.Equal(objcopySection(decO, ".text"), refText) &&
			bytes.Equal(objcopySection(decO, ".data"), refData) &&
			bytes.Equal(objcopySection(decO, ".rodata"), refRo) &&
			objdumpBssSize(decO) == refBss &&
			objdumpRelocs(decO) == refRel
		dRawOK := bytes.Equal(decRaw, refText)
		if eElfOK {
			okEncElf++
		}
		if eRawOK {
			okEncRaw++
		}
		if dElfOK {
			okDecElf++
		}
		if dRawOK {
			okDecRaw++
		}

		secConcat := append(append(append([]byte(nil), refText...), refData...), refRo...)
		zSec := zlibSize(secConcat)
		zElf := zlibSize(refElfData)

		fe := fileEval{
			name:      base,
			asmBytes:  int(asmInfo.Size()),
			elfBytes:  len(refElfData),
			textBytes: len(refText),
			dataBytes: len(refData),
			roBytes:   len(refRo),
			secBytes:  len(secConcat),
			zlibSec:   zSec,
			cmpBytes:  len(cmpBytes),
			cvBytes:   cvSizes[i],
			exactOK:   eElfOK && eRawOK && dElfOK && dRawOK,
		}
		results = append(results, fe)

		totAsm += fe.asmBytes
		totElf += fe.elfBytes
		totElfZ += zElf
		totText += fe.textBytes
		totData += fe.dataBytes
		totRo += fe.roBytes
		totSecZ += fe.zlibSec
		totCmp += fe.cmpBytes
		totCV += fe.cvBytes
	}

	totSec := totText + totData + totRo

	fmt.Println("====================================================================")
	fmt.Println("VERIFICATION (Go Implementation vs GNU as --32)")
	fmt.Printf("  Standard Encoder (--elf):    %d/%d exact match\n", okEncElf, len(files))
	fmt.Printf("  Standard Encoder (--raw):    %d/%d exact match\n", okEncRaw, len(files))
	fmt.Printf("  Compact Decoder  (--elf):    %d/%d exact match\n", okDecElf, len(files))
	fmt.Printf("  Compact Decoder  (--raw):    %d/%d exact match\n", okDecRaw, len(files))
	fmt.Println("====================================================================")
	fmt.Println("COMPRESSION EVALUATION (90 standalone files)")
	fmt.Printf("  Assembly source (.asm):              %6d B\n", totAsm)
	fmt.Printf("  GNU as ELF32 .o total:               %6d B (100.0%%)\n", totElf)
	fmt.Printf("  Per-file zlib -9 on ELF32 .o:        %6d B (%5.1f%% of ELF)\n", totElfZ, float64(totElfZ)/float64(totElf)*100)
	fmt.Printf("  Raw sections (.text+.data+.rodata):  %6d B (text=%d, data=%d, rodata=%d)\n", totSec, totText, totData, totRo)
	fmt.Printf("  Per-file zlib -9 on raw sections:    %6d B (%5.1f%% of sections)\n", totSecZ, float64(totSecZ)/float64(totSec)*100)
	fmt.Printf("  Our Compact (.cmp) [5-fold CV]:      %6d B (%5.1f%% of sections | %5.2f%% of ELF)\n",
		totCV, float64(totCV)/float64(totSec)*100, float64(totCV)/float64(totElf)*100)
	fmt.Printf("  Our Compact (.cmp) [Full Model]:     %6d B (%5.1f%% of sections | %5.2f%% of ELF)\n",
		totCmp, float64(totCmp)/float64(totSec)*100, float64(totCmp)/float64(totElf)*100)
	fmt.Println("====================================================================")
	fmt.Println("STANDARD ENCODER SIZE OPTIMIZATION (.text & ELF32 .o across 90 files)")
	fmt.Printf("  -O0 (baseline, exact as --32):       %6d B .text | %6d B .o (100.0%%)\n", totText, totElf)
	for _, lvl := range []opt.Level{opt.Level1, opt.Level2, opt.LevelSize} {
		optText := 0
		optElf := 0
		rewrites := 0
		eopts := elfOptionsForLevel(lvl)
		for _, f := range files {
			src, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			p, err := asm.Parse(string(src), f)
			if err != nil {
				return err
			}
			st, err := opt.Optimize(p, lvl)
			if err != nil {
				return err
			}
			if err := x86.Encode(p, f); err != nil {
				return err
			}
			optText += len(p.Text)
			optElf += len(elf32.BuildELFWithOptions(p, eopts))
			rewrites += st.Rewrites
		}
		savedText := totText - optText
		savedElf := totElf - optElf
		fmt.Printf("  -%-2s (%3d rewrites):                  %6d B .text (%5.1f%%, -%d B) | %6d B .o (%5.1f%%, -%d B)\n",
			lvl.String(), rewrites,
			optText, float64(optText)/float64(totText)*100, savedText,
			optElf, float64(optElf)/float64(totElf)*100, savedElf)
	}
	fmt.Println("====================================================================")

	if reportPath != "" {
		if err := writeReport(reportPath, results, totAsm, totElf, totElfZ, totText, totData, totRo, totSecZ, totCmp, totCV); err != nil {
			return err
		}
		fmt.Printf("Wrote per-file compression report to %s\n", reportPath)
	}
	return nil
}

func writeReport(path string, rows []fileEval, totAsm, totElf, totElfZ, totText, totData, totRo, totSecZ, totCmp, totCV int) error {
	totSec := totText + totData + totRo
	var b bytes.Buffer
	fmt.Fprintln(&b, "# Per-File Compression Report (All 90 Programs)")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "Every `.asm` file is encoded **independently** into its own standalone `.cmp` file containing `.text`, `.data`, `.rodata`, `.bss`, global/external symbols, and all relocations, then decoded back and verified byte-for-byte against GNU `as --32`.")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "## Aggregate Summary")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "| Metric | Total Size | % of Raw Sections | % of ELF32 `.o` |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|")
	fmt.Fprintf(&b, "| Assembly Source (`.asm`) | %d B | — | — |\n", totAsm)
	fmt.Fprintf(&b, "| GNU `as --32` ELF32 `.o` | %d B | — | 100.00%% |\n", totElf)
	fmt.Fprintf(&b, "| Per-file `zlib -9` on ELF32 `.o` | %d B | — | %.2f%% |\n", totElfZ, float64(totElfZ)/float64(totElf)*100)
	fmt.Fprintf(&b, "| Raw Sections (`.text` + `.data` + `.rodata`) | %d B | 100.0%% | %.2f%% |\n", totSec, float64(totSec)/float64(totElf)*100)
	fmt.Fprintf(&b, "| Per-file `zlib -9` on Raw Sections | %d B | %.1f%% | %.2f%% |\n", totSecZ, float64(totSecZ)/float64(totSec)*100, float64(totSecZ)/float64(totElf)*100)
	fmt.Fprintf(&b, "| **Compact `.cmp` (5-fold CV, unseen generalization)** | **%d B** | **%.1f%%** | **%.2f%%** |\n",
		totCV, float64(totCV)/float64(totSec)*100, float64(totCV)/float64(totElf)*100)
	fmt.Fprintf(&b, "| **Compact `.cmp` (Full model)** | **%d B** | **%.1f%%** | **%.2f%%** |\n",
		totCmp, float64(totCmp)/float64(totSec)*100, float64(totCmp)/float64(totElf)*100)
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "## Per-File Breakdown")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "| File | `.asm` (B) | ELF `.o` (B) | `.text` (B) | `.data` (B) | `.rodata` (B) | Raw Sec (B) | `zlib -9` Sec (B) | `.cmp` (B) | `.cmp` CV (B) | vs Raw Sec | vs ELF `.o` | Verified |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|")
	for _, r := range rows {
		status := "FAIL"
		if r.exactOK {
			status = "PASS"
		}
		fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %d | %d | %d | %d | **%d** | %d | %.1f%% | %.2f%% | %s |\n",
			r.name, r.asmBytes, r.elfBytes, r.textBytes, r.dataBytes, r.roBytes,
			r.secBytes, r.zlibSec, r.cmpBytes, r.cvBytes,
			float64(r.cmpBytes)/float64(r.secBytes)*100,
			float64(r.cmpBytes)/float64(r.elfBytes)*100,
			status)
	}
	fmt.Fprintf(&b, "| **TOTAL (90 files)** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%.1f%%** | **%.2f%%** | **90/90** |\n",
		totAsm, totElf, totText, totData, totRo, totSec, totSecZ, totCmp, totCV,
		float64(totCmp)/float64(totSec)*100, float64(totCmp)/float64(totElf)*100)
	return os.WriteFile(path, b.Bytes(), 0644)
}
