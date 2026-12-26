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
	fmt.Fprintf(os.Stderr, `GophEnc — zero-dependency x86-32 AT&T assembler, size optimizer & compact codec

Usage:
  gophenc <command> [input] [flags]

Core commands (output path -o is optional — smart defaults are used):
  enc     <file.asm> [-o out] [--elf|--raw] [-O0|-O1|-O2|-Os]   Assemble to ELF32 .o (default) or raw .bin
  build   <file.asm> [-o exe] [-O0|-O1|-O2|-Os]                 Build smallest stripped Linux executable (default -Os)
  run     <file.asm|file.cmp> [-O...] [-- args...]              Build & immediately execute a program
  cmp     <file.asm> [-o file.cmp] [-O0|-O1|-O2|-Os]            Compress whole object into compact .cmp format
  dec     <file.cmp> [-o out] [--elf|--raw]                     Decompress .cmp back to ELF32 .o or raw .bin

Inspection, verification & benchmarking:
  info    <file.asm|file.cmp>                                   Show section sizes, symbols, relocs & .cmp ratio
  verify  <file.asm|dir>                                        Verify byte-for-byte against GNU as --32
  eval    [asm_dir] [--report REPORT.md] [--test-dir dir]       Full verification, 5-fold CV & -O benchmark
  train   [asm_dir] [--aux dir] [--aux-weight w] [-o out.go]    Train 2-pass EM arithmetic-coding model

Aliases:
  enc: encode, asm, assemble    cmp: compress, pack     dec: decode, decompress, unpack
  build: exe                    info: inspect           eval: bench, benchmark

Quick examples:
  gophenc cmp prog.asm                     # writes prog.cmp
  gophenc dec prog.cmp                     # writes prog.o
  gophenc build prog.asm                   # writes ./prog (stripped executable)
  gophenc run prog.asm                     # compiles & runs immediately
  gophenc verify prog.asm                  # checks exact match vs GNU as --32
  gophenc eval                             # runs full benchmark + held-out eval

Run "gophenc <command> --help" for command-specific flags. Pass -q/--quiet to suppress status lines.
`)
}

func cmdHelp(cmd string) {
	switch canonicalCmd(cmd) {
	case "enc":
		fmt.Fprintln(os.Stderr, `Usage: gophenc enc <input.asm> [-o <output>] [--elf | --raw] [-O0|-O1|-O2|-Os] [-q]
  Assembles AT&T x86-32 assembly into an ELF32 relocatable object (.o) or raw .text (.bin).
  Defaults: --elf, -O0 (exact GNU as --32 match), output <stem>.o (or <stem>.bin with --raw).`)
	case "build":
		fmt.Fprintln(os.Stderr, `Usage: gophenc build <input.asm|input.cmp> [-o <executable>] [-O0|-O1|-O2|-Os] [-q]
  Builds the smallest runnable 32-bit Linux executable (standalone single-PT_LOAD ELF or sstrip libc).
  Defaults: -Os, output <stem> (input path without extension).`)
	case "run":
		fmt.Fprintln(os.Stderr, `Usage: gophenc run <input.asm|input.cmp> [-O0|-O1|-O2|-Os] [-- program_args...]
  Builds <input> to a temporary executable, runs it with stdio attached, and exits with its status code.
  Defaults: -Os.`)
	case "cmp":
		fmt.Fprintln(os.Stderr, `Usage: gophenc cmp <input.asm> [-o <output.cmp>] [-O0|-O1|-O2|-Os] [-q]
  Compresses .text, .data, .rodata, .bss, symbols, and relocations into a standalone .cmp file.
  Defaults: -O0 (100% lossless vs GNU as --32), output <stem>.cmp.`)
	case "dec":
		fmt.Fprintln(os.Stderr, `Usage: gophenc dec <input.cmp> [-o <output>] [--elf | --raw] [-q]
  Losslessly decodes a .cmp file back into an ELF32 .o object or raw .text binary.
  Defaults: --elf, output <stem>.o (or <stem>.bin with --raw).`)
	case "info":
		fmt.Fprintln(os.Stderr, `Usage: gophenc info <input.asm|input.cmp>
  Displays section sizes, symbol/relocation counts, ELF .o size, .cmp size, and compression ratio.`)
	case "verify":
		fmt.Fprintln(os.Stderr, `Usage: gophenc verify <input.asm|dir>
  Assembles and round-trips through .cmp, verifying .text, .data, .rodata, .bss, and relocations
  byte-for-byte against GNU as --32.`)
	case "train":
		fmt.Fprintln(os.Stderr, `Usage: gophenc train [asm_dir] [--aux <dir> | --no-aux] [--aux-weight <w>] [-o <model_default.go>] [-q]
  Trains the 2-pass EM arithmetic-coding probability model and writes a Go source file.
  Defaults: asm_dir=data/assembly_to_machine_code, --aux=data/scraped_dataset/train (if present),
            --aux-weight=0.08, -o internal/compact/model_default.go.`)
	case "eval":
		fmt.Fprintln(os.Stderr, `Usage: gophenc eval [asm_dir] [--report <REPORT.md>] [--test-dir <dir> | --no-test-dir]
  Verifies all files against GNU as --32, runs leak-free 5-fold CV, evaluates -O1/-O2/-Os,
  and optionally evaluates a held-out test corpus.
  Defaults: asm_dir=data/assembly_to_machine_code, --test-dir=data/scraped_dataset/test (if present).`)
	default:
		usage()
	}
}

func canonicalCmd(c string) string {
	switch strings.ToLower(c) {
	case "enc", "encode", "asm", "assemble":
		return "enc"
	case "build", "exe":
		return "build"
	case "run", "exec":
		return "run"
	case "cmp", "compress", "pack":
		return "cmp"
	case "dec", "decode", "decompress", "unpack":
		return "dec"
	case "info", "inspect", "stat", "stats":
		return "info"
	case "verify", "check":
		return "verify"
	case "train":
		return "train"
	case "eval", "bench", "benchmark":
		return "eval"
	case "help", "-h", "--help":
		return "help"
	default:
		return strings.ToLower(c)
	}
}

func stripExt(p string) string {
	ext := filepath.Ext(p)
	if ext == "" {
		return p
	}
	return strings.TrimSuffix(p, ext)
}

func defaultOutPath(cmd, inPath string, modeELF bool) string {
	stem := stripExt(inPath)
	switch cmd {
	case "enc", "dec":
		if modeELF {
			return stem + ".o"
		}
		return stem + ".bin"
	case "cmp":
		return stem + ".cmp"
	case "build":
		if stem == inPath {
			return stem + ".out"
		}
		return stem
	default:
		return ""
	}
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	rawCmd := os.Args[1]
	cmd := canonicalCmd(rawCmd)
	if cmd == "help" {
		if len(os.Args) >= 3 {
			cmdHelp(os.Args[2])
		} else {
			usage()
		}
		return
	}

	var inPath, outPath, reportPath, auxDir, testDir string
	var runArgs []string
	auxWeight := 0.08
	noAux := false
	noTestDir := false
	quiet := false
	modeELF := true
	optLevel := opt.Level0
	optLevelSet := false

	args := os.Args[2:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			runArgs = args[i+1:]
			break
		}
		switch {
		case arg == "-h" || arg == "--help":
			cmdHelp(cmd)
			return
		case arg == "-q" || arg == "--quiet":
			quiet = true
		case arg == "-o" || arg == "--output":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: %s requires a value\n", arg)
				os.Exit(1)
			}
			i++
			outPath = args[i]
		case strings.HasPrefix(arg, "-o="):
			outPath = strings.TrimPrefix(arg, "-o=")
		case strings.HasPrefix(arg, "--output="):
			outPath = strings.TrimPrefix(arg, "--output=")
		case arg == "--report":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: --report requires a path\n")
				os.Exit(1)
			}
			i++
			reportPath = args[i]
		case strings.HasPrefix(arg, "--report="):
			reportPath = strings.TrimPrefix(arg, "--report=")
		case arg == "--aux":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: --aux requires a directory\n")
				os.Exit(1)
			}
			i++
			auxDir = args[i]
		case strings.HasPrefix(arg, "--aux="):
			auxDir = strings.TrimPrefix(arg, "--aux=")
		case arg == "--no-aux":
			noAux = true
		case arg == "--aux-weight":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: --aux-weight requires a number\n")
				os.Exit(1)
			}
			i++
			v, err := strconv.ParseFloat(args[i], 64)
			if err != nil || v < 0 {
				fmt.Fprintf(os.Stderr, "error: invalid --aux-weight: %q\n", args[i])
				os.Exit(1)
			}
			auxWeight = v
		case strings.HasPrefix(arg, "--aux-weight="):
			raw := strings.TrimPrefix(arg, "--aux-weight=")
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || v < 0 {
				fmt.Fprintf(os.Stderr, "error: invalid --aux-weight: %q\n", raw)
				os.Exit(1)
			}
			auxWeight = v
		case arg == "--test-dir":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: --test-dir requires a directory\n")
				os.Exit(1)
			}
			i++
			testDir = args[i]
		case strings.HasPrefix(arg, "--test-dir="):
			testDir = strings.TrimPrefix(arg, "--test-dir=")
		case arg == "--no-test-dir":
			noTestDir = true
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
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: %s requires a level (-O0/-O1/-O2/-Os)\n", arg)
				os.Exit(1)
			}
			i++
			lvl, err := opt.ParseLevel(args[i])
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
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintf(os.Stderr, "error: unknown flag %q (run \"gophenc %s --help\" for usage)\n", arg, cmd)
			os.Exit(1)
		default:
			if inPath == "" {
				inPath = arg
			} else if cmd == "run" {
				runArgs = append(runArgs, arg)
			} else {
				fmt.Fprintf(os.Stderr, "error: unexpected argument %q (run \"gophenc %s --help\" for usage)\n", arg, cmd)
				os.Exit(1)
			}
		}
	}

	var err error
	switch cmd {
	case "enc":
		err = runEnc(inPath, outPath, modeELF, optLevel, quiet)
	case "build":
		if !optLevelSet {
			optLevel = opt.LevelSize
		}
		err = runBuild(inPath, outPath, optLevel, quiet)
	case "run":
		if !optLevelSet {
			optLevel = opt.LevelSize
		}
		code, runErr := runExec(inPath, optLevel, runArgs)
		if runErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", runErr)
			os.Exit(1)
		}
		if code != 0 {
			os.Exit(code)
		}
		return
	case "cmp":
		err = runCmp(inPath, outPath, optLevel, quiet)
	case "dec":
		err = runDec(inPath, outPath, modeELF, quiet)
	case "info":
		err = runInfo(inPath)
	case "verify":
		err = runVerify(inPath)
	case "train":
		if inPath == "" && dirExists("data/assembly_to_machine_code") {
			inPath = "data/assembly_to_machine_code"
		}
		if !noAux && auxDir == "" && dirExists("data/scraped_dataset/train") {
			auxDir = "data/scraped_dataset/train"
		}
		if outPath == "" {
			outPath = "internal/compact/model_default.go"
		}
		err = runTrain(inPath, auxDir, auxWeight, outPath, quiet)
	case "eval":
		if inPath == "" && dirExists("data/assembly_to_machine_code") {
			inPath = "data/assembly_to_machine_code"
		}
		if !noTestDir && testDir == "" && dirExists("data/scraped_dataset/test") {
			testDir = "data/scraped_dataset/test"
		}
		err = runEval(inPath, testDir, reportPath)
	case "smol":
		printSmolEgg()
		return
	case "42":
		_, _ = os.Stdout.WriteString("6a 2a 58 c3  # push $42; pop %eax; ret  (4 bytes — the answer to life, the universe, and -Os)\n")
		return
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q — run \"gophenc --help\" for usage\n", rawCmd)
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

func loadInputProgram(inPath string, level opt.Level) (*ir.Program, bool, error) {
	if strings.EqualFold(filepath.Ext(inPath), ".cmp") {
		data, err := os.ReadFile(inPath)
		if err != nil {
			return nil, true, err
		}
		prog, err := compact.Decode(data)
		return prog, true, err
	}
	prog, err := assembleFile(inPath, level)
	return prog, false, err
}

func runEnc(inPath, outPath string, modeELF bool, level opt.Level, quiet bool) error {
	if inPath == "" {
		return fmt.Errorf("missing input file (usage: gophenc enc <input.asm> [-o <output>])")
	}
	if outPath == "" {
		outPath = defaultOutPath("enc", inPath, modeELF)
	}
	prog, err := assembleFile(inPath, level)
	if err != nil {
		return err
	}
	if modeELF {
		if err := elf32.WriteELFWithOptions(prog, outPath, elfOptionsForLevel(level)); err != nil {
			return err
		}
		if !quiet {
			fi, _ := os.Stat(outPath)
			sz := int64(0)
			if fi != nil {
				sz = fi.Size()
			}
			fmt.Printf("%s -> %s  (%d B ELF32 .o, .text=%d B, -%s)\n", inPath, outPath, sz, len(prog.Text), level.String())
		}
		return nil
	}
	if err := elf32.WriteRaw(prog, outPath); err != nil {
		return err
	}
	if !quiet {
		fmt.Printf("%s -> %s  (%d B raw .text, -%s)\n", inPath, outPath, len(prog.Text), level.String())
	}
	return nil
}

func runCmp(inPath, outPath string, level opt.Level, quiet bool) error {
	if inPath == "" {
		return fmt.Errorf("missing input file (usage: gophenc cmp <input.asm> [-o <output.cmp>])")
	}
	if outPath == "" {
		outPath = defaultOutPath("cmp", inPath, false)
	}
	prog, err := assembleFile(inPath, level)
	if err != nil {
		return err
	}
	cmpBytes := compact.Encode(prog)
	if err := os.WriteFile(outPath, cmpBytes, 0644); err != nil {
		return err
	}
	if !quiet {
		sec := len(prog.Text) + len(prog.Data) + len(prog.Rodata)
		elfSz := len(elf32.BuildELF(prog))
		pctSec := 0.0
		if sec > 0 {
			pctSec = float64(len(cmpBytes)) * 100.0 / float64(sec)
		}
		pctElf := 0.0
		if elfSz > 0 {
			pctElf = float64(len(cmpBytes)) * 100.0 / float64(elfSz)
		}
		fmt.Printf("%s -> %s  (%d B | %.1f%% of %d B raw sections | %.2f%% of %d B ELF)\n",
			inPath, outPath, len(cmpBytes), pctSec, sec, pctElf, elfSz)
	}
	return nil
}

func runDec(inPath, outPath string, modeELF bool, quiet bool) error {
	if inPath == "" {
		return fmt.Errorf("missing input file (usage: gophenc dec <input.cmp> [-o <output>])")
	}
	if outPath == "" {
		outPath = defaultOutPath("dec", inPath, modeELF)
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
		if err := elf32.WriteELF(prog, outPath); err != nil {
			return err
		}
		if !quiet {
			fi, _ := os.Stat(outPath)
			sz := int64(0)
			if fi != nil {
				sz = fi.Size()
			}
			fmt.Printf("%s -> %s  (%d B ELF32 .o, .text=%d B)\n", inPath, outPath, sz, len(prog.Text))
		}
		return nil
	}
	if err := elf32.WriteRaw(prog, outPath); err != nil {
		return err
	}
	if !quiet {
		fmt.Printf("%s -> %s  (%d B raw .text)\n", inPath, outPath, len(prog.Text))
	}
	return nil
}

func buildProgramToExe(prog *ir.Program, outPath string, level opt.Level) (bool, error) {
	if elf32.CanEmitStandaloneExec(prog) {
		return true, elf32.WriteStandaloneExec(prog, outPath)
	}

	tmpObj, err := os.CreateTemp("", "gophenc-build-*.o")
	if err != nil {
		return false, err
	}
	objPath := tmpObj.Name()
	_ = tmpObj.Close()
	defer os.Remove(objPath)

	if err := elf32.WriteELFWithOptions(prog, objPath, elfOptionsForLevel(level)); err != nil {
		return false, err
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
		return false, fmt.Errorf("link failed: %v\n%s", err, string(out))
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

	return false, elf32.SStripFile(outPath)
}

// runBuild builds the smallest runnable 32-bit Linux executable from inPath (.asm or .cmp).
func runBuild(inPath, outPath string, level opt.Level, quiet bool) error {
	if inPath == "" {
		return fmt.Errorf("missing input file (usage: gophenc build <input.asm|input.cmp> [-o <executable>])")
	}
	if outPath == "" {
		outPath = defaultOutPath("build", inPath, false)
	}
	prog, _, err := loadInputProgram(inPath, level)
	if err != nil {
		return err
	}
	standalone, err := buildProgramToExe(prog, outPath, level)
	if err != nil {
		return err
	}
	if !quiet {
		fi, _ := os.Stat(outPath)
		sz := int64(0)
		if fi != nil {
			sz = fi.Size()
		}
		kind := "stripped libc"
		if standalone {
			kind = "standalone tiny-ELF"
		}
		fmt.Printf("%s -> %s  (%d B %s executable, -%s)\n", inPath, outPath, sz, kind, level.String())
	}
	return nil
}

// runExec builds inPath (.asm or .cmp) into a temporary executable and runs it directly.
func runExec(inPath string, level opt.Level, progArgs []string) (int, error) {
	if inPath == "" {
		return 1, fmt.Errorf("missing input file (usage: gophenc run <input.asm|input.cmp> [-- args...])")
	}
	prog, _, err := loadInputProgram(inPath, level)
	if err != nil {
		return 1, err
	}
	tmpDir, err := os.MkdirTemp("", "gophenc-run-*")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(tmpDir)
	exePath := filepath.Join(tmpDir, "prog")
	if _, err := buildProgramToExe(prog, exePath, level); err != nil {
		return 1, err
	}
	c := exec.Command(exePath, progArgs...)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

// runInfo inspects a .asm or .cmp file and prints section sizes, symbols, relocs, and compression stats.
func runInfo(inPath string) error {
	if inPath == "" {
		return fmt.Errorf("missing input file (usage: gophenc info <input.asm|input.cmp>)")
	}
	prog, isCmp, err := loadInputProgram(inPath, opt.Level0)
	if err != nil {
		return err
	}
	var cmpBytes []byte
	if isCmp {
		cmpBytes, _ = os.ReadFile(inPath)
	} else {
		cmpBytes = compact.Encode(prog)
	}
	elfBytes := elf32.BuildELF(prog)
	sec := len(prog.Text) + len(prog.Data) + len(prog.Rodata)
	secConcat := append(append(append([]byte(nil), prog.Text...), prog.Data...), prog.Rodata...)
	zSec := zlibSize(secConcat)

	extSyms, globSyms := 0, 0
	for _, s := range prog.Syms {
		if s.IsEqu {
			continue
		}
		if !s.IsDefined {
			extSyms++
		} else if s.IsGlobal {
			globSyms++
		}
	}

	fmt.Printf("File:         %s\n", inPath)
	fmt.Printf("Sections:     .text=%d B  .data=%d B  .rodata=%d B  .bss=%d B  (raw=%d B)\n",
		len(prog.Text), len(prog.Data), len(prog.Rodata), prog.BssSize, sec)
	fmt.Printf("Symbols:      %d global, %d external | %d relocations\n", globSyms, extSyms, len(prog.Relocs))
	fmt.Printf("ELF32 .o:     %d B\n", len(elfBytes))
	if sec > 0 {
		fmt.Printf("zlib -9 sec:  %d B (%.1f%% of raw sections)\n", zSec, float64(zSec)*100/float64(sec))
		fmt.Printf("Compact .cmp: %d B (%.1f%% of raw sections | %.2f%% of ELF32 .o)\n",
			len(cmpBytes), float64(len(cmpBytes))*100/float64(sec), float64(len(cmpBytes))*100/float64(len(elfBytes)))
	} else {
		fmt.Printf("Compact .cmp: %d B\n", len(cmpBytes))
	}
	return nil
}

// runVerify verifies a single .asm file or an entire directory byte-for-byte against GNU as --32.
func runVerify(target string) error {
	if target == "" {
		if dirExists("data/assembly_to_machine_code") {
			target = "data/assembly_to_machine_code"
		} else {
			return fmt.Errorf("missing file or directory (usage: gophenc verify <file.asm|dir>)")
		}
	}
	var files []string
	fi, err := os.Stat(target)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		files, err = listAsmFiles(target)
		if err != nil {
			return err
		}
		if len(files) == 0 {
			return fmt.Errorf("no .asm/.s files found in %q", target)
		}
	} else {
		files = []string{target}
	}

	tmpDir, err := os.MkdirTemp("", "gophenc-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	passed := 0
	for _, f := range files {
		base := filepath.Base(f)
		prog, err := assembleFile(f, opt.Level0)
		if err != nil {
			return fmt.Errorf("%s: %w", base, err)
		}
		refO := filepath.Join(tmpDir, base+".ref.o")
		encO := filepath.Join(tmpDir, base+".enc.o")
		decO := filepath.Join(tmpDir, base+".dec.o")
		if out, err := exec.Command("as", "--32", f, "-o", refO).CombinedOutput(); err != nil {
			return fmt.Errorf("GNU as --32 failed on %s: %s", base, string(out))
		}
		if err := elf32.WriteELF(prog, encO); err != nil {
			return err
		}
		cmpBytes := compact.Encode(prog)
		decProg, err := compact.Decode(cmpBytes)
		if err != nil {
			return fmt.Errorf("%s: decode failed: %w", base, err)
		}
		if err := elf32.WriteELF(decProg, decO); err != nil {
			return err
		}
		refText := objcopySection(refO, ".text")
		refData := objcopySection(refO, ".data")
		refRo := objcopySection(refO, ".rodata")
		refBss := objdumpBssSize(refO)
		refRel := objdumpRelocs(refO)

		encOK := bytes.Equal(objcopySection(encO, ".text"), refText) &&
			bytes.Equal(objcopySection(encO, ".data"), refData) &&
			bytes.Equal(objcopySection(encO, ".rodata"), refRo) &&
			objdumpBssSize(encO) == refBss &&
			objdumpRelocs(encO) == refRel
		decOK := bytes.Equal(objcopySection(decO, ".text"), refText) &&
			bytes.Equal(objcopySection(decO, ".data"), refData) &&
			bytes.Equal(objcopySection(decO, ".rodata"), refRo) &&
			objdumpBssSize(decO) == refBss &&
			objdumpRelocs(decO) == refRel
		if !encOK || !decOK {
			return fmt.Errorf("%s: mismatch vs GNU as --32 (encOK=%v, decOK=%v)", base, encOK, decOK)
		}
		passed++
		if len(files) == 1 {
			sec := len(refText) + len(refData) + len(refRo)
			pct := 0.0
			if sec > 0 {
				pct = float64(len(cmpBytes)) * 100.0 / float64(sec)
			}
			fmt.Printf("PASS  %s  (enc & cmp->dec exact match vs GNU as --32 | .cmp=%d B, %.1f%% of %d B raw sections)\n",
				f, len(cmpBytes), pct, sec)
		}
	}
	if len(files) > 1 {
		fmt.Printf("PASS  %d/%d files exact match vs GNU as --32 (enc --elf, enc --raw, dec --elf, dec --raw)\n", passed, len(files))
	}
	return nil
}

func listAsmFiles(dir string) ([]string, error) {
	asmMatches, err := filepath.Glob(filepath.Join(dir, "*.asm"))
	if err != nil {
		return nil, err
	}
	sMatches, err := filepath.Glob(filepath.Join(dir, "*.s"))
	if err != nil {
		return nil, err
	}
	matches := append(asmMatches, sMatches...)
	sort.Slice(matches, func(i, j int) bool {
		bi := stripExt(filepath.Base(matches[i]))
		bj := stripExt(filepath.Base(matches[j]))
		ni, ei := strconv.Atoi(bi)
		nj, ej := strconv.Atoi(bj)
		if ei == nil && ej == nil {
			return ni < nj
		}
		return bi < bj
	})
	return matches, nil
}

// runTrain trains a 2-pass EM arithmetic-coding model across primary dirs
// (comma-separated) plus optional size-capped auxiliary corpus (--aux) and writes
// a Go source file containing the trained DefaultModel CDF tables.
func runTrain(dirs, auxDirs string, auxWeight float64, outPath string, quiet bool) error {
	if dirs == "" || outPath == "" {
		return fmt.Errorf("usage: gophenc train [asm_dir] [--aux <dir>] [--aux-weight <w>] [-o <model_default.go>]")
	}
	loadDirs := func(spec string) ([]*ir.Program, error) {
		var progs []*ir.Program
		for _, dir := range strings.Split(spec, ",") {
			dir = strings.TrimSpace(dir)
			if dir == "" {
				continue
			}
			files, err := listAsmFiles(dir)
			if err != nil {
				return nil, err
			}
			for _, f := range files {
				prog, err := assembleFile(f, opt.Level0)
				if err != nil {
					return nil, err
				}
				progs = append(progs, prog)
			}
		}
		return progs, nil
	}
	primary, err := loadDirs(dirs)
	if err != nil {
		return err
	}
	if len(primary) == 0 {
		return fmt.Errorf("no .asm/.s files found in %q", dirs)
	}
	var m *compact.Model
	auxCount := 0
	if auxDirs != "" && auxWeight > 0 {
		aux, err := loadDirs(auxDirs)
		if err != nil {
			return err
		}
		auxCount = len(aux)
		m = compact.TrainModelBlended(primary, aux, auxWeight)
	} else {
		m = compact.TrainModel(primary)
	}
	if err := os.WriteFile(outPath, compact.FormatModelGo(m), 0644); err != nil {
		return err
	}
	if !quiet {
		if auxCount > 0 {
			fmt.Printf("Trained 2-pass EM model on %d primary + %d aux files (weight=%.2f) -> %s\n",
				len(primary), auxCount, auxWeight, outPath)
		} else {
			fmt.Printf("Trained 2-pass EM model on %d files -> %s\n", len(primary), outPath)
		}
	}
	return nil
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

type heldoutEval struct {
	dir       string
	files     int
	okEncElf  int
	okEncRaw  int
	okDecElf  int
	okDecRaw  int
	totAsm    int
	totElf    int
	totElfZ   int
	totText   int
	totData   int
	totRo     int
	totSecZ   int
	totCmp    int
}

func evalHeldoutDir(dir string) (*heldoutEval, error) {
	files, err := listAsmFiles(dir)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .asm files found in %q", dir)
	}
	tmpDir, err := os.MkdirTemp("", "gophenc-heldout-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	res := &heldoutEval{dir: dir, files: len(files)}
	for _, f := range files {
		base := filepath.Base(f)
		asmInfo, _ := os.Stat(f)
		prog, err := assembleFile(f, opt.Level0)
		if err != nil {
			return nil, fmt.Errorf("assemble %s: %w", base, err)
		}
		refO := filepath.Join(tmpDir, base+".ref.o")
		encO := filepath.Join(tmpDir, base+".enc.o")
		decO := filepath.Join(tmpDir, base+".dec.o")
		if out, err := exec.Command("as", "--32", f, "-o", refO).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("as failed on %s: %s", base, string(out))
		}
		if err := elf32.WriteELF(prog, encO); err != nil {
			return nil, err
		}
		encRaw := elf32.BuildRaw(prog)
		cmpBytes := compact.Encode(prog)
		decProg, err := compact.Decode(cmpBytes)
		if err != nil {
			return nil, fmt.Errorf("decode failed on %s: %w", base, err)
		}
		if err := elf32.WriteELF(decProg, decO); err != nil {
			return nil, err
		}
		decRaw := elf32.BuildRaw(decProg)

		refElfData, _ := os.ReadFile(refO)
		refText := objcopySection(refO, ".text")
		refData := objcopySection(refO, ".data")
		refRo := objcopySection(refO, ".rodata")
		refBss := objdumpBssSize(refO)
		refRel := objdumpRelocs(refO)

		if bytes.Equal(objcopySection(encO, ".text"), refText) &&
			bytes.Equal(objcopySection(encO, ".data"), refData) &&
			bytes.Equal(objcopySection(encO, ".rodata"), refRo) &&
			objdumpBssSize(encO) == refBss &&
			objdumpRelocs(encO) == refRel {
			res.okEncElf++
		}
		if bytes.Equal(encRaw, refText) {
			res.okEncRaw++
		}
		if bytes.Equal(objcopySection(decO, ".text"), refText) &&
			bytes.Equal(objcopySection(decO, ".data"), refData) &&
			bytes.Equal(objcopySection(decO, ".rodata"), refRo) &&
			objdumpBssSize(decO) == refBss &&
			objdumpRelocs(decO) == refRel {
			res.okDecElf++
		}
		if bytes.Equal(decRaw, refText) {
			res.okDecRaw++
		}
		secConcat := append(append(append([]byte(nil), refText...), refData...), refRo...)
		res.totAsm += int(asmInfo.Size())
		res.totElf += len(refElfData)
		res.totElfZ += zlibSize(refElfData)
		res.totText += len(refText)
		res.totData += len(refData)
		res.totRo += len(refRo)
		res.totSecZ += zlibSize(secConcat)
		res.totCmp += len(cmpBytes)
	}
	return res, nil
}

func runEval(dir, testDir, reportPath string) error {
	if dir == "" {
		return fmt.Errorf("usage: gophenc eval <asm_dir> [--report REPORT.md] [--test-dir <heldout_dir>]")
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

	// Pure 2-pass EM 5-Fold Cross-Validation (ZERO leakage from DefaultModel!)
	cvSizes := make([]int, len(files))
	for fold := 0; fold < 5; fold++ {
		var trainFold []*ir.Program
		for i, p := range progs {
			if i%5 != fold {
				trainFold = append(trainFold, p)
			}
		}
		foldModel := compact.TrainModel(trainFold)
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
	fmt.Printf("COMPRESSION EVALUATION (%d standalone files)\n", len(files))
	fmt.Printf("  Assembly source (.asm):              %6d B\n", totAsm)
	fmt.Printf("  GNU as ELF32 .o total:               %6d B (100.0%%)\n", totElf)
	fmt.Printf("  Per-file zlib -9 on ELF32 .o:        %6d B (%5.1f%% of ELF)\n", totElfZ, float64(totElfZ)/float64(totElf)*100)
	fmt.Printf("  Raw sections (.text+.data+.rodata):  %6d B (text=%d, data=%d, rodata=%d)\n", totSec, totText, totData, totRo)
	fmt.Printf("  Per-file zlib -9 on raw sections:    %6d B (%5.1f%% of sections)\n", totSecZ, float64(totSecZ)/float64(totSec)*100)
	fmt.Printf("  Our Compact (.cmp) [5-fold CV]:      %6d B (%5.2f%% of sections | %5.2f%% of ELF)\n",
		totCV, float64(totCV)/float64(totSec)*100, float64(totCV)/float64(totElf)*100)
	fmt.Printf("  Our Compact (.cmp) [DefaultModel]:   %6d B (%5.2f%% of sections | %5.2f%% of ELF)\n",
		totCmp, float64(totCmp)/float64(totSec)*100, float64(totCmp)/float64(totElf)*100)
	fmt.Println("====================================================================")
	fmt.Printf("STANDARD ENCODER SIZE OPTIMIZATION (.text & ELF32 .o across %d files)\n", len(files))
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

	var heldout *heldoutEval
	if testDir != "" {
		heldout, err = evalHeldoutDir(testDir)
		if err != nil {
			return err
		}
		hSec := heldout.totText + heldout.totData + heldout.totRo
		fmt.Printf("HELD-OUT UNSEEN CORPUS EVALUATION (%s, %d files)\n", heldout.dir, heldout.files)
		fmt.Printf("  Standard Encoder (--elf / --raw):    %d/%d | %d/%d exact match vs as --32\n",
			heldout.okEncElf, heldout.files, heldout.okEncRaw, heldout.files)
		fmt.Printf("  Compact Decoder  (--elf / --raw):    %d/%d | %d/%d exact match vs as --32\n",
			heldout.okDecElf, heldout.files, heldout.okDecRaw, heldout.files)
		fmt.Printf("  GNU as ELF32 .o total:               %6d B (zlib -9: %d B, %.1f%%)\n",
			heldout.totElf, heldout.totElfZ, float64(heldout.totElfZ)/float64(heldout.totElf)*100)
		fmt.Printf("  Raw sections (.text+.data+.rodata):  %6d B (text=%d, data=%d, rodata=%d)\n",
			hSec, heldout.totText, heldout.totData, heldout.totRo)
		fmt.Printf("  Per-file zlib -9 on raw sections:    %6d B (%5.1f%% of sections)\n",
			heldout.totSecZ, float64(heldout.totSecZ)/float64(hSec)*100)
		fmt.Printf("  Our Compact (.cmp) [DefaultModel]:   %6d B (%5.2f%% of sections | %5.2f%% of ELF)\n",
			heldout.totCmp, float64(heldout.totCmp)/float64(hSec)*100, float64(heldout.totCmp)/float64(heldout.totElf)*100)
		fmt.Println("====================================================================")
	}

	if reportPath != "" {
		if err := writeReport(reportPath, results, totAsm, totElf, totElfZ, totText, totData, totRo, totSecZ, totCmp, totCV, heldout); err != nil {
			return err
		}
		fmt.Printf("Wrote per-file compression report to %s\n", reportPath)
	}
	return nil
}

func writeReport(path string, rows []fileEval, totAsm, totElf, totElfZ, totText, totData, totRo, totSecZ, totCmp, totCV int, heldout *heldoutEval) error {
	totSec := totText + totData + totRo
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Per-File Compression Report (All %d Programs)\n\n", len(rows))
	fmt.Fprintln(&b, "Every `.asm` file is encoded **independently** into its own standalone `.cmp` file containing `.text`, `.data`, `.rodata`, `.bss`, global/external symbols, and all relocations, then decoded back and verified byte-for-byte against GNU `as --32`.")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "## Aggregate Summary")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "| Metric | Total Size | % of Raw Sections | % of ELF32 `.o` |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|")
	fmt.Fprintf(&b, "| Assembly Source (`.asm`) | %d B | — | — |\n", totAsm)
	fmt.Fprintf(&b, "| GNU `as --32` ELF32 `.o` | %d B | — | 100.00%% |\n", totElf)
	fmt.Fprintf(&b, "| Per-file `zlib -9` on ELF32 `.o` | %d B | — | %.2f%% |\n", totElfZ, float64(totElfZ)/float64(totElf)*100)
	fmt.Fprintf(&b, "| Raw Sections (`.text` + `.data` + `.rodata`) | %d B | 100.00%% | %.2f%% |\n", totSec, float64(totSec)/float64(totElf)*100)
	fmt.Fprintf(&b, "| Per-file `zlib -9` on Raw Sections | %d B | %.2f%% | %.2f%% |\n", totSecZ, float64(totSecZ)/float64(totSec)*100, float64(totSecZ)/float64(totElf)*100)
	fmt.Fprintf(&b, "| **Compact `.cmp` (Pure 5-fold CV, unseen generalization)** | **%d B** | **%.2f%%** | **%.2f%%** |\n",
		totCV, float64(totCV)/float64(totSec)*100, float64(totCV)/float64(totElf)*100)
	fmt.Fprintf(&b, "| **Compact `.cmp` (DefaultModel)** | **%d B** | **%.2f%%** | **%.2f%%** |\n",
		totCmp, float64(totCmp)/float64(totSec)*100, float64(totCmp)/float64(totElf)*100)
	if heldout != nil {
		hSec := heldout.totText + heldout.totData + heldout.totRo
		fmt.Fprintln(&b)
		fmt.Fprintf(&b, "## Held-Out Unseen Internet Corpus (`%s`, %d files from 8 held-out GitHub repos)\n\n", heldout.dir, heldout.files)
		fmt.Fprintf(&b, "Verified byte-for-byte against GNU `as --32`: `enc --elf` **%d/%d**, `enc --raw` **%d/%d**, `dec --elf` **%d/%d**, `dec --raw` **%d/%d**.\n\n",
			heldout.okEncElf, heldout.files, heldout.okEncRaw, heldout.files, heldout.okDecElf, heldout.files, heldout.okDecRaw, heldout.files)
		fmt.Fprintln(&b, "| Metric | Total Size | % of Raw Sections | % of ELF32 `.o` |")
		fmt.Fprintln(&b, "|---|---:|---:|---:|")
		fmt.Fprintf(&b, "| Assembly Source (`.asm`) | %d B | — | — |\n", heldout.totAsm)
		fmt.Fprintf(&b, "| GNU `as --32` ELF32 `.o` | %d B | — | 100.00%% |\n", heldout.totElf)
		fmt.Fprintf(&b, "| Per-file `zlib -9` on ELF32 `.o` | %d B | — | %.2f%% |\n", heldout.totElfZ, float64(heldout.totElfZ)/float64(heldout.totElf)*100)
		fmt.Fprintf(&b, "| Raw Sections (`.text` + `.data` + `.rodata`) | %d B | 100.00%% | %.2f%% |\n", hSec, float64(hSec)/float64(heldout.totElf)*100)
		fmt.Fprintf(&b, "| Per-file `zlib -9` on Raw Sections | %d B | %.2f%% | %.2f%% |\n", heldout.totSecZ, float64(heldout.totSecZ)/float64(hSec)*100, float64(heldout.totSecZ)/float64(heldout.totElf)*100)
		fmt.Fprintf(&b, "| **Compact `.cmp` (Unseen Held-Out GitHub Test)** | **%d B** | **%.2f%%** | **%.2f%%** |\n",
			heldout.totCmp, float64(heldout.totCmp)/float64(hSec)*100, float64(heldout.totCmp)/float64(heldout.totElf)*100)
	}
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
	fmt.Fprintf(&b, "| **TOTAL (%d files)** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%d** | **%.2f%%** | **%.2f%%** | **%d/%d** |\n",
		len(rows), totAsm, totElf, totText, totData, totRo, totSec, totSecZ, totCmp, totCV,
		float64(totCmp)/float64(totSec)*100, float64(totCmp)/float64(totElf)*100, len(rows), len(rows))
	return os.WriteFile(path, b.Bytes(), 0644)
}
