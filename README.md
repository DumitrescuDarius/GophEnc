<p align="center">
  <img src="logo.png" alt="GophEnc logo" width="280" />
</p>

# GophEnc — x86-32 Assembler, Size Optimizer & Compact Machine-Code Codec

> **Team Members:**
> - Dumitrescu Darius - Ioan
> - Varia Ana - Maria

**GophEnc** is a **zero-dependency Go** toolchain for 32-bit x86 AT&T assembly (`.asm` / `.s`). It provides:

1. **Standard x86-32 Assembler (`enc`)**: Emits linkable **ELF32 `.o`** objects or raw **`.text`** machine code matching GNU `as --32` byte-for-byte, with optional CFG-liveness size optimization (`-O1`, `-O2`, `-Os`).
2. **Minimal Executable Builder (`build` / `run`)**: Produces tiny runnable 32-bit Linux executables (single-`PT_LOAD` standalone ELF or stripped + `sstrip` libc binaries) — or builds and runs a program in one command.
3. **Ultra-Compact Lossless Codec (`cmp` / `dec`)**: Compresses the **entire object** (`.text`, `.data`, `.rodata`, `.bss`, global/external symbols, and all relocations) into a standalone `.cmp` bitstream averaging **37.33% of raw sections on pure 5-fold CV**, **33.76% with `DefaultModel`**, and **24.39% on 68 unseen GitHub repositories** — while remaining **100% lossless byte-for-byte** against GNU `as --32`.
4. **Built-in Inspector, Verifier, Trainer & Evaluator (`info` / `verify` / `train` / `eval`)**: Inspect any `.asm` or `.cmp` file, verify exact equivalence against `as --32`, retrain the 2-pass EM arithmetic-coding model, and run leak-free cross-validation.

---

## Quick Start

Requires **Go 1.24+** (zero external Go dependencies). Linking/verification commands use standard Linux `gcc -m32`, `as --32`, `objcopy`, and `objdump`.

```bash
# Build the CLI (or install globally with: go install ./cmd/gophenc)
go build -o gophenc ./cmd/gophenc

# Compress an assembly file -> writes 100.cmp automatically
./gophenc cmp data/assembly_to_machine_code/100.asm

# Decompress back -> writes 100.o (or add --raw for 100.bin)
./gophenc dec data/assembly_to_machine_code/100.cmp

# Assemble directly to ELF32 .o (or --raw for .bin, optional -O1/-O2/-Os)
./gophenc enc data/assembly_to_machine_code/100.asm

# Build a tiny stripped Linux executable -> writes ./100 (works on .asm or .cmp!)
./gophenc build data/assembly_to_machine_code/100.asm

# Compile & run immediately in one step
./gophenc run data/assembly_to_machine_code/1.asm

# Inspect sections, symbols, relocations & compression ratio
./gophenc info data/assembly_to_machine_code/100.asm

# Verify byte-for-byte equivalence against GNU `as --32`
./gophenc verify data/assembly_to_machine_code/100.asm

# Run full verification, leak-free 5-fold CV, -O benchmark & held-out eval
./gophenc eval
```

---

## CLI Reference

Output paths (`-o`) are **optional** on every command — GophEnc picks sensible defaults automatically. Pass `-q` / `--quiet` to suppress one-line status output, or run `gophenc <command> --help` for focused help.

| Command | Aliases | Default Output | Description |
|---|---|---|---|
| `gophenc enc <file.asm>` | `encode`, `asm`, `assemble` | `<stem>.o` (or `<stem>.bin` with `--raw`) | Assemble to ELF32 `.o` or raw `.text` (`-O0` default, or `-O1`/`-O2`/`-Os`) |
| `gophenc build <file>` | `exe` | `<stem>` | Build smallest stripped 32-bit Linux executable from `.asm` or `.cmp` (default `-Os`) |
| `gophenc run <file> [-- args...]` | `exec` | *(temp dir)* | Build & immediately run `.asm` or `.cmp`, forwarding stdio & exit code |
| `gophenc cmp <file.asm>` | `compress`, `pack` | `<stem>.cmp` | Compress full object (`.text`, `.data`, `.rodata`, `.bss`, symbols, relocs) |
| `gophenc dec <file.cmp>` | `decode`, `decompress`, `unpack` | `<stem>.o` (or `<stem>.bin` with `--raw`) | Losslessly decode `.cmp` back to ELF32 `.o` or raw `.text` |
| `gophenc info <file>` | `inspect`, `stats` | stdout | Show section sizes, symbols, relocations, ELF/`.cmp`/`zlib` sizes & ratios |
| `gophenc verify [file\|dir]` | `check` | stdout | Verify `enc` and `cmp -> dec` byte-for-byte against GNU `as --32` |
| `gophenc train [dir]` | — | `internal/compact/model_default.go` | Train 2-pass EM model (auto-blends `data/scraped_dataset/train` if present; `--no-aux` to disable) |
| `gophenc eval [dir]` | `bench`, `benchmark` | stdout (+ optional `--report REPORT.md`) | Full verification vs `as --32`, leak-free 5-fold CV, `-O` levels & held-out test eval |

### Common Flags
- `-o <path>` / `--output=<path>`: Override the default output path.
- `--elf` / `--raw`: Select ELF32 relocatable object (default) or raw `.text` bytes (`enc` / `dec`).
- `-O0`, `-O1`, `-O2`, `-Os` (or `-Oz`): Select size optimization level (`-O0` matches GNU `as --32` exactly).
- `-q` / `--quiet`: Suppress one-line summary output.
- `--aux <dir>` / `--aux-weight <w>` / `--no-aux`: Control auxiliary corpus blending during `train` (default weight `0.08`).
- `--test-dir <dir>` / `--no-test-dir` / `--report <file>`: Control held-out evaluation and markdown report generation during `eval`.

---

## Verification & Compression Results

Every file is encoded **independently** into its own standalone `.cmp` file, decoded back, and verified byte-for-byte against GNU `as --32` across `.text`, `.data`, `.rodata`, `.bss`, and all relocation records:

- **90-file benchmark (`data/assembly_to_machine_code`):** `enc --elf` **90/90**, `enc --raw` **90/90**, `dec --elf` **90/90**, `dec --raw` **90/90** exact match
- **68-file held-out unseen GitHub test set (`data/scraped_dataset/test`, 8 held-out repos):** `enc --elf` **68/68**, `enc --raw` **68/68**, `dec --elf` **68/68**, `dec --raw` **68/68** exact match
- **186-file scraped GitHub training set (`data/scraped_dataset/train`, 13 repos):** **186/186** lossless round-trip (**344/344** verified overall)

### 90-File Benchmark (`data/assembly_to_machine_code`)

| Representation (90 standalone files) | Total Size | % of Raw Sections | % of ELF32 `.o` |
|---|---:|---:|---:|
| Assembly Source (`.asm`) | 54,018 B | — | — |
| GNU `as --32` ELF32 `.o` | 82,780 B | — | 100.00% |
| Per-file `zlib -9` on ELF32 `.o` | 38,205 B | — | 46.15% |
| Raw Sections (`.text` + `.data` + `.rodata`, *no symbols/relocs*) | 9,429 B | 100.00% | 11.39% |
| Per-file `zlib -9` on Raw Sections | 9,188 B | 97.44% | 11.10% |
| Previous Compact v1 (5-fold CV / Full model) | 4,606 B / 4,319 B | 48.85% / 45.81% | 5.56% / 5.22% |
| **Compact `.cmp` (Pure 5-fold CV — 2-pass EM, zero external data)** | **3,520 B** | **37.33%** | **4.25%** |
| **Compact `.cmp` (`DefaultModel` — blended 90 + scraped train)** | **3,183 B** | **33.76%** | **3.85%** |

### Held-Out Unseen Internet Corpus (`data/scraped_dataset/test`, 68 files from 8 unseen GitHub repos)

| Representation (68 unseen standalone files) | Total Size | % of Raw Sections | % of ELF32 `.o` |
|---|---:|---:|---:|
| GNU `as --32` ELF32 `.o` | 75,608 B | — | 100.00% |
| Per-file `zlib -9` on ELF32 `.o` | 31,284 B | — | 41.38% |
| Raw Sections (`.text` + `.data` + `.rodata`) | 16,116 B | 100.00% | 21.32% |
| Per-file `zlib -9` on Raw Sections | 7,751 B | 48.10% | 10.25% |
| Previous Compact v1 | 5,428 B | 33.68% | 7.18% |
| **Compact `.cmp` (`DefaultModel`, unseen repos)** | **3,931 B** | **24.39%** | **5.20%** |

### Standard Encoder Size Optimization & Stripped Executables (90 files)

| Level | `.text` Size | ELF32 `.o` Size | Final Executables (`build`) |
|---|---:|---:|---|
| `-O0` (exact `as --32`) | 7,270 B (100.0%) | 82,780 B (100.0%) | 1,051,620 B (normal `gcc -m32`) |
| `-O1` (47 rewrites) | 7,135 B (98.1%) | 76,932 B (92.9%) | — |
| `-O2` (259 rewrites) | 6,806 B (93.6%) | 76,552 B (92.5%) | — |
| **`-Os` (330 rewrites)** | **6,618 B (91.0%)** | **56,840 B (68.7%)** | **122,200 B (11.6%, 90/90 execution match)** |

See [REPORT.md](REPORT.md) for the complete per-program compression breakdown.

---

## Architecture

```
cmd/gophenc/main.go              CLI (enc, build, run, cmp, dec, info, verify, train, eval)
internal/
  ir/ir.go                       Intermediate Representation (sections, symbols, relocs, instructions)
  asm/parser.go                  AT&T x86-32 lexer, expression evaluator, directive & operand parser
  opt/
    liveness.go                  CFG-based EFLAGS & GP32 register liveness analysis
    opt.go                       Size-optimizing peephole & sequence rewriter (-O0/-O1/-O2/-Os)
  x86/encoder.go                 Standard x86-32 machine code encoder + iterative branch relaxation
  elf32/
    writer.go                    ELF32 relocatable object (.o, optional local-sym strip) & raw .text serializer
    exec.go                      Minimal standalone ELF32 executable emitter (single PT_LOAD, no libc)
    sstrip.go                    Pure-Go ELF32 section-header stripper (sstrip)
  compact/
    ac.go                        Carry-free 32-bit bit-level arithmetic coder with minimal byte flush
    model.go                     3-level hierarchically smoothed static model & Go code generator
    model_default.go             Pre-trained 2-pass EM CDF tables (generated by `gophenc train`)
    sections.go                  Segmented typed `.rodata`/`.data` codec (Text/Int32/Binary/Mixed + PPM + LZ77)
    state.go                     Shared online-adaptive VIS/register/reloc/branch/MRU codec state
    compact.go                   Compact format encoder (64-op VIS + Macros + cost-gated LZ77 + AC)
    decode.go                    Compact format lossless decoder + iterative branch relaxation
```

---

## How It Works

### 1. Frontend & Standard x86-32 Encoder (`internal/asm`, `internal/x86`, `internal/elf32`)
- Parses AT&T x86-32 syntax including labels, `.equ` / `=` expressions (with `. - label` arithmetic, hex/binary/char literals, and string escapes), all sections (`.text`, `.data`, `.rodata`, `.bss`), and data/visibility directives.
- Encodes integer x86-32, string ops, `cpuid`, `popcntl`, x87 FPU, and SSE/SSE2 instructions matching GNU `as --32` encoding choices, with iterative `rel8`/`rel32` branch relaxation.

### 2. Size-Optimizing Sequence Rewriter (`internal/opt`)
- Backward CFG fixed-point liveness analysis for EFLAGS (`CF` vs condition flags) and all 8 GP32 registers, plus basic-block constant/symbol tracking.
- Iteratively selects shorter semantically equivalent 1-, 2-, and 3-instruction rewrites across `-O1` (safe local peepholes), `-O2` (liveness-driven `push`/`xchg`/`dec`/tail-call/register-reuse rewrites), and `-Os` (maximum size reduction including `enter`, `push $imm8; pop %r`, tail-merging, and call outlining).

### 3. Compact `.cmp` Format (`internal/compact`)
- **Bit-Level Arithmetic Coding (`ac.go`)**: Single seamless 32-bit carry-free bitstream with minimal byte-aligned termination (`~0.28 B/file` flush overhead vs `2.48 B/file` in 24-bit rANS).
- **64-Opcode VIS + Macros + `visEOF` (`compact.go`, `decode.go`, `state.go`)**: Fuses 2–4 instruction idioms (prologues, epilogues, `push`+`call`+cleanup, fused compare/test/inc+`jcc`, callee-save pushes, Linux exit syscalls), supports full 10-mode SIB `MemOp`, terminates `.text` with `visEOF`, and uses exact bit-cost-gated `visCopy` / `visRepeat1` plus universal `visRaw` escape for arbitrary unseen x86-32 instructions.
- **Online-Adaptive Context Modeling (`state.go`, `model.go`)**: 3-level hierarchical Dirichlet smoothing (`exact prevOp` → `13 semantic buckets` → `global prior`) blended with gentle per-file adaptation, `lastDstReg` tracking, shadow push stack, cdecl `callStack` tracking, MRU caches, and branch-target caching with `mag-1` bounded deltas.
- **Segmented Typed `.rodata` & `.data` (`sections.go`)**: Fast-paths 16 universal C format strings, then dry-run picks the lowest-bit encoding among **Text** (trailing-NUL stripping, inner-NUL & ASCII/UTF-8 alphabet masking, 24 inline `%` format tails, 3-level hierarchical text model + gentle online PPM + O(N) hash-chain LZ77), **Int32** (optional delta + non-negative unsigned mode + MRU), **Binary**, or **2-chunk Mixed** splits.
- **2-Pass EM Training**: `DefaultModel` is trained via 2-pass EM blending the 90-program benchmark with 186 curated real-world GitHub x86-32 programs (per-file size-capped), while 68 programs from 8 completely unseen GitHub repositories serve as held-out evaluation.
