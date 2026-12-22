package opt_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"gophenc/internal/asm"
	"gophenc/internal/elf32"
	"gophenc/internal/ir"
	"gophenc/internal/opt"
	"gophenc/internal/x86"
)

func assembleAt(t *testing.T, src string, level opt.Level) (*ir.Program, *opt.Stats) {
	t.Helper()
	prog, err := asm.Parse(src, "<test>")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	st, err := opt.Optimize(prog, level)
	if err != nil {
		t.Fatalf("optimize(%s) failed: %v", level, err)
	}
	if err := x86.Encode(prog, "<test>"); err != nil {
		t.Fatalf("encode(%s) failed: %v", level, err)
	}
	return prog, st
}

func TestParseLevel(t *testing.T) {
	cases := []struct {
		in   string
		want opt.Level
	}{
		{"0", opt.Level0},
		{"-O0", opt.Level0},
		{"1", opt.Level1},
		{"-O1", opt.Level1},
		{"2", opt.Level2},
		{"-O2", opt.Level2},
		{"s", opt.LevelSize},
		{"-Os", opt.LevelSize},
		{"-Oz", opt.LevelSize},
	}
	for _, tc := range cases {
		got, err := opt.ParseLevel(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseLevel(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := opt.ParseLevel("-O9"); err == nil {
		t.Errorf("expected error for -O9")
	}
}

func TestFlagLivenessPreservesCF(t *testing.T) {
	// CF is live across `movl $0, %eax` because `sbbl` reads CF!
	// -O1/-O2 must NOT turn it into `xorl %eax, %eax` (which clears CF).
	// -Os may turn it into `pushl $0; popl %eax` (3B, preserves CF).
	src := `
.text
.globl main
main:
	stc
	movl $0, %eax
	sbbl $0, %eax
	ret
`
	p0, _ := assembleAt(t, src, opt.Level0)
	p1, _ := assembleAt(t, src, opt.Level1)
	ps, _ := assembleAt(t, src, opt.LevelSize)

	if len(p1.Text) != len(p0.Text) {
		t.Errorf("expected -O1 to preserve movl $0 when CF is live: got %d B vs %d B", len(p1.Text), len(p0.Text))
	}
	for _, ins := range ps.Insns {
		if ins.Mnemonic == "xorl" || ins.Mnemonic == "xor" {
			t.Errorf("-Os must NOT emit xorl when CF is live before sbbl")
		}
	}
	if len(ps.Text) >= len(p0.Text) {
		t.Errorf("expected -Os push/pop to shrink movl $0 even with live CF: %d B >= %d B", len(ps.Text), len(p0.Text))
	}
}

func TestSequenceRules(t *testing.T) {
	tests := []struct {
		name      string
		src       string
		level     opt.Level
		wantRule  string
		minSaving int
	}{
		{
			name: "exit syscall",
			src: `.text
.globl main
main:
	movl $1, %eax
	movl $0, %ebx
	int $0x80
`,
			level:     opt.LevelSize,
			wantRule:  "mov-zero-to-xor",
			minSaving: 5, // 12B -> 7B
		},
		{
			name: "prologue enter",
			src: `.text
.globl main
main:
	pushl %ebp
	movl %esp, %ebp
	subl $16, %esp
	leave
	ret
`,
			level:     opt.LevelSize,
			wantRule:  "prologue-enter",
			minSaving: 2, // 6B -> 4B
		},
		{
			name: "epilogue leave",
			src: `.text
.globl main
main:
	movl %ebp, %esp
	popl %ebp
	ret
`,
			level:     opt.Level1,
			wantRule:  "epilogue-leave",
			minSaving: 2, // 3B -> 1B
		},
		{
			name: "sub esp mov to push",
			src: `.rodata
fmt: .asciz "hi"
.text
.globl main
main:
	subl $4, %esp
	movl $fmt, (%esp)
	call puts
	addl $4, %esp
	xorl %eax, %eax
	ret
`,
			level:     opt.Level2,
			wantRule:  "sub-esp-mov-to-push",
			minSaving: 5, // 10B -> 5B (plus addl $4,%esp -> popl %eax!)
		},
		{
			name: "dead esp adjust before leave",
			src: `.text
.globl main
main:
	pushl %ebp
	movl %esp, %ebp
	pushl $0
	call puts
	addl $4, %esp
	xorl %eax, %eax
	leave
	ret
`,
			level:     opt.Level1,
			wantRule:  "dead-esp-adjust",
			minSaving: 3,
		},
		{
			name: "mov zero eax edx to xor cltd",
			src: `.text
.globl main
main:
	movl $0, %eax
	movl $0, %edx
	ret
`,
			level:     opt.Level1,
			wantRule:  "const-edx-cltd",
			minSaving: 7, // 10B -> 3B
		},
		{
			name: "cmp 1 dead reg to dec",
			src: `.text
.globl main
main:
	call puts
	cmpl $1, %eax
	jne bad
	xorl %eax, %eax
	ret
bad:
	movl $2, %eax
	ret
`,
			level:     opt.Level2,
			wantRule:  "cmp1-dead-to-dec",
			minSaving: 2,
		},
		{
			name: "mov to xchg when src dead",
			src: `.text
.globl main
main:
	movl %ecx, %eax
	xorl %ecx, %ecx
	ret
`,
			level:     opt.Level2,
			wantRule:  "mov-to-xchg",
			minSaving: 1,
		},
		{
			name: "push mem from cached reg",
			src: `.bss
x: .space 4
.text
.globl main
main:
	movl %eax, x
	pushl x
	call puts
	addl $4, %esp
	xorl %eax, %eax
	ret
`,
			level:     opt.Level2,
			wantRule:  "push-mem-from-reg",
			minSaving: 5, // 6B -> 1B
		},
		{
			name: "and 0xff to movzbl",
			src: `.text
.globl main
main:
	andl $0xff, %ebx
	ret
`,
			level:     opt.Level2,
			wantRule:  "and-ff-to-movzbl",
			minSaving: 3, // 6B -> 3B
		},
		{
			name: "testl u8 to testb",
			src: `.text
.globl main
main:
	testl $0x80, %eax
	jz done
	incl %eax
done:
	ret
`,
			level:     opt.Level2,
			wantRule:  "testl-u8-to-testb",
			minSaving: 3, // 5B -> 2B
		},
		{
			name: "cmp 2 dead reg to dec dec",
			src: `.text
.globl main
main:
	call puts
	cmpl $2, %eax
	jne bad
	xorl %eax, %eax
	ret
bad:
	movl $1, %eax
	ret
`,
			level:     opt.Level2,
			wantRule:  "cmp2-dead-to-dec2",
			minSaving: 1, // 3B -> 2B
		},
		{
			name: "const lea from nearby reg",
			src: `.text
.globl main
main:
	movl $1000, %ebx
	movl $1005, %eax
	ret
`,
			level:     opt.Level2,
			wantRule:  "const-lea-from-reg",
			minSaving: 2, // 5B -> 3B
		},
		{
			name: "dup push via dead reg",
			src: `.rodata
s: .asciz "a"
.text
.globl main
main:
	pushl $s
	pushl $s
	call printf
	addl $8, %esp
	xorl %eax, %eax
	ret
`,
			level:     opt.Level2,
			wantRule:  "dup-push-via-reg",
			minSaving: 3, // 10B -> 7B
		},
		{
			name: "sub esp multi-store to push sequence (5 insns)",
			src: `.text
.globl main
main:
	subl $16, %esp
	movl $4, 12(%esp)
	movl $3, 8(%esp)
	movl $2, 4(%esp)
	movl $1, (%esp)
	call printf
	addl $16, %esp
	xorl %eax, %eax
	ret
`,
			level:     opt.Level2,
			wantRule:  "sub-esp-multi-push",
			minSaving: 26, // 34B -> 8B!
		},
		{
			name: "tail merge identical suffixes",
			src: `.rodata
msg: .asciz "err"
.text
.globl main
main:
	cmpl $0, %eax
	je path1
	pushl $msg
	call puts
	addl $4, %esp
	xorl %eax, %eax
	ret
path1:
	pushl $msg
	call puts
	addl $4, %esp
	xorl %eax, %eax
	ret
`,
			level:     opt.LevelSize,
			wantRule:  "tail-merge",
			minSaving: 10,
		},
		{
			name: "call outline repeated 5-insn balanced sequence",
			src: `.rodata
fmt: .asciz "%d %d\n"
.text
.globl main
main:
	pushl %ebx
	pushl %esi
	pushl $fmt
	call printf
	addl $12, %esp
	incl %ebx
	pushl %ebx
	pushl %esi
	pushl $fmt
	call printf
	addl $12, %esp
	incl %esi
	pushl %ebx
	pushl %esi
	pushl $fmt
	call printf
	addl $12, %esp
	xorl %eax, %eax
	ret
`,
			level:     opt.LevelSize,
			wantRule:  "call-outline",
			minSaving: 14, // 3*15B=45B -> 3*5B + 15B + 1B = 31B (-14B!)
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p0, _ := assembleAt(t, tc.src, opt.Level0)
			po, st := assembleAt(t, tc.src, tc.level)
			saved := len(p0.Text) - len(po.Text)
			if saved < tc.minSaving {
				t.Errorf("saved %d B (from %d to %d), want >= %d B; rules=%v",
					saved, len(p0.Text), len(po.Text), tc.minSaving, st.RuleCounts)
			}
			if tc.wantRule != "" && st.RuleCounts[tc.wantRule] == 0 {
				t.Errorf("expected rule %q to fire; rules=%v", tc.wantRule, st.RuleCounts)
			}
		})
	}
}

func TestCorpusMonotonicSize(t *testing.T) {
	files, err := filepath.Glob("../../data/assembly_to_machine_code/*.asm")
	if err != nil || len(files) == 0 {
		t.Skip("corpus directory not found")
	}
	var tot [4]int
	for _, f := range files {
		srcBytes, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		src := string(srcBytes)
		var sizes [4]int
		for idx, lvl := range []opt.Level{opt.Level0, opt.Level1, opt.Level2, opt.LevelSize} {
			p, _ := assembleAt(t, src, lvl)
			sizes[idx] = len(p.Text)
			tot[idx] += len(p.Text)
			// Verify ELF32 builds cleanly at every level.
			if elf := elf32.BuildELF(p); len(elf) < 52 {
				t.Fatalf("%s (%s): invalid ELF output", filepath.Base(f), lvl)
			}
		}
		// Never grow code compared to -O0.
		for idx := 1; idx < 4; idx++ {
			if sizes[idx] > sizes[0] {
				t.Errorf("%s: level %d grew code (%d B > %d B)", filepath.Base(f), idx, sizes[idx], sizes[0])
			}
		}
	}
	t.Logf("90-file .text totals: -O0=%d B, -O1=%d B (-%d), -O2=%d B (-%d), -Os=%d B (-%d)",
		tot[0], tot[1], tot[0]-tot[1], tot[2], tot[0]-tot[2], tot[3], tot[0]-tot[3])
}

func TestExecutionEquivalence(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}

	files, err := filepath.Glob("../../data/assembly_to_machine_code/*.asm")
	if err != nil || len(files) == 0 {
		t.Skip("corpus directory not found")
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

	// Valid stdin inputs for all interactive programs in the 90-file corpus.
	stdinByFile := map[string]string{
		"19.asm":  "hello\n",
		"24.asm":  "hello\n",
		"28.asm":  "17\n",
		"29.asm":  "17\n",
		"60.asm":  "10\n",
		"66.asm":  "42\n",
		"68.asm":  "10\n",
		"69.asm":  "10\n",
		"70.asm":  "10\n",
		"86.asm":  "3 5\n",
		"87.asm":  "2 2 1 2 3 4\n",
		"96.asm":  "3 10 20 30\n",
		"98.asm":  "hello world\n",
		"100.asm": "5\n",
		"103.asm": "10\n",
		"104.asm": "10\n",
		"105.asm": "5 2\n",
	}

	tmpDir := t.TempDir()

	runProg := func(asmPath string, lvl opt.Level, stdin string) (stdout []byte, exitCode int, textLen int) {
		src, err := os.ReadFile(asmPath)
		if err != nil {
			t.Fatalf("read %s: %v", asmPath, err)
		}
		p, _ := assembleAt(t, string(src), lvl)
		objPath := filepath.Join(tmpDir, filepath.Base(asmPath)+"."+lvl.String()+".o")
		binPath := filepath.Join(tmpDir, filepath.Base(asmPath)+"."+lvl.String()+".bin")
		var eopts elf32.ELFOptions
		if lvl >= opt.LevelSize {
			eopts = elf32.ELFOptions{StripLocals: true, OmitEmptySections: true}
		}
		if err := elf32.WriteELFWithOptions(p, objPath, eopts); err != nil {
			t.Fatalf("WriteELFWithOptions: %v", err)
		}
		cmd := exec.Command("gcc", "-m32", "-no-pie", objPath, "-o", binPath, "-lm")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("link %s (%s) failed: %v\n%s", filepath.Base(asmPath), lvl, err, string(out))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		run := exec.CommandContext(ctx, binPath)
		if stdin != "" {
			run.Stdin = strings.NewReader(stdin)
		}
		out, err := run.CombinedOutput()
		if ctx.Err() == context.DeadlineExceeded {
			t.Fatalf("exec %s (%s) timed out", filepath.Base(asmPath), lvl)
		}
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec %s (%s): %v", filepath.Base(asmPath), lvl, err)
			}
		}
		return out, code, len(p.Text)
	}

	passed := 0
	for _, asmPath := range files {
		base := filepath.Base(asmPath)
		stdin := stdinByFile[base]
		refOut, refCode, refLen := runProg(asmPath, opt.Level0, stdin)
		fileOK := true
		for _, lvl := range []opt.Level{opt.Level1, opt.Level2, opt.LevelSize} {
			gotOut, gotCode, gotLen := runProg(asmPath, lvl, stdin)
			if gotCode != refCode || !bytes.Equal(gotOut, refOut) {
				t.Errorf("%s (stdin=%q) mismatch at -%s:\n  exit: got %d, want %d\n  out:  got %q, want %q",
					base, stdin, lvl, gotCode, refCode, string(gotOut), string(refOut))
				fileOK = false
			}
			if gotLen > refLen {
				t.Errorf("%s grew at -%s: %d B > %d B", base, lvl, gotLen, refLen)
				fileOK = false
			}
		}
		if fileOK {
			passed++
		}
	}
	t.Logf("All-corpus link & execute equivalence: %d/%d programs passed across -O0, -O1, -O2, -Os", passed, len(files))
}

func TestBuildAll90StrippedExecutables(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}

	files, err := filepath.Glob("../../data/assembly_to_machine_code/*.asm")
	if err != nil || len(files) == 0 {
		t.Skip("corpus directory not found")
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

	stdinByFile := map[string]string{
		"19.asm":  "hello\n",
		"24.asm":  "hello\n",
		"28.asm":  "17\n",
		"29.asm":  "17\n",
		"60.asm":  "10\n",
		"66.asm":  "42\n",
		"68.asm":  "10\n",
		"69.asm":  "10\n",
		"70.asm":  "10\n",
		"86.asm":  "3 5\n",
		"87.asm":  "2 2 1 2 3 4\n",
		"96.asm":  "3 10 20 30\n",
		"98.asm":  "hello world\n",
		"100.asm": "5\n",
		"103.asm": "10\n",
		"104.asm": "10\n",
		"105.asm": "5 2\n",
	}

	tmpDir := t.TempDir()
	execBin := func(binPath, stdin string) ([]byte, int) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		run := exec.CommandContext(ctx, binPath)
		if stdin != "" {
			run.Stdin = strings.NewReader(stdin)
		}
		out, err := run.CombinedOutput()
		if ctx.Err() == context.DeadlineExceeded {
			t.Fatalf("exec %s timed out", binPath)
		}
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec %s: %v", binPath, err)
			}
		}
		return out, code
	}

	var totNormal, totStripped int64
	standaloneCount := 0
	passed := 0

	for _, asmPath := range files {
		base := filepath.Base(asmPath)
		stdin := stdinByFile[base]
		src, err := os.ReadFile(asmPath)
		if err != nil {
			t.Fatalf("read %s: %v", base, err)
		}

		// 1. Baseline normal -O0 executable via gcc -m32 -no-pie
		p0, _ := assembleAt(t, string(src), opt.Level0)
		o0 := filepath.Join(tmpDir, base+".O0.o")
		b0 := filepath.Join(tmpDir, base+".O0.bin")
		if err := elf32.WriteELF(p0, o0); err != nil {
			t.Fatalf("WriteELF: %v", err)
		}
		if out, err := exec.Command("gcc", "-m32", "-no-pie", o0, "-o", b0, "-lm").CombinedOutput(); err != nil {
			t.Fatalf("link baseline %s: %v\n%s", base, err, string(out))
		}
		st0, _ := os.Stat(b0)
		totNormal += st0.Size()
		refOut, refCode := execBin(b0, stdin)

		// 2. Maximum-stripped executable (standalone tiny ELF or aggressively linked + sstrip)
		ps, _ := assembleAt(t, string(src), opt.LevelSize)
		bs := filepath.Join(tmpDir, base+".min.bin")
		if elf32.CanEmitStandaloneExec(ps) {
			standaloneCount++
			if err := elf32.WriteStandaloneExec(ps, bs); err != nil {
				t.Fatalf("WriteStandaloneExec %s: %v", base, err)
			}
		} else {
			osPath := filepath.Join(tmpDir, base+".Os.o")
			if err := elf32.WriteELFWithOptions(ps, osPath, elf32.ELFOptions{StripLocals: true, OmitEmptySections: true}); err != nil {
				t.Fatalf("WriteELFWithOptions: %v", err)
			}
			if out, err := exec.Command("gcc", "-m32", "-no-pie", "-s",
				"-Wl,-z,noseparate-code", "-Wl,-z,norelro",
				"-Wl,--build-id=none", "-Wl,--gc-sections",
				"-Wl,--hash-style=gnu", "-Wl,--as-needed",
				osPath, "-o", bs, "-lm").CombinedOutput(); err != nil {
				t.Fatalf("link stripped %s: %v\n%s", base, err, string(out))
			}
			_ = exec.Command("strip", "--strip-all",
				"-R", ".comment", "-R", ".note.ABI-tag", "-R", ".note.gnu.property",
				"-R", ".note.gnu.build-id", "-R", ".eh_frame", "-R", ".eh_frame_hdr",
				"-R", ".annobin.notes", "-R", ".gnu.build.attributes", bs).Run()
			if err := elf32.SStripFile(bs); err != nil {
				t.Fatalf("SStripFile %s: %v", base, err)
			}
		}

		sts, _ := os.Stat(bs)
		totStripped += sts.Size()
		gotOut, gotCode := execBin(bs, stdin)

		if gotCode != refCode || !bytes.Equal(gotOut, refOut) {
			t.Errorf("%s stripped executable mismatch:\n  exit: got %d, want %d\n  out:  got %q, want %q",
				base, gotCode, refCode, string(gotOut), string(refOut))
			continue
		}
		passed++
	}

	t.Logf("90-file FINAL EXECUTABLE results: %d/%d passed (%d standalone tiny-ELF, %d sstrip libc)",
		passed, len(files), standaloneCount, len(files)-standaloneCount)
	t.Logf("Total executable size (90 binaries): normal=%d B -> max-stripped=%d B (%.1f%%, saved %d B)",
		totNormal, totStripped, float64(totStripped)/float64(totNormal)*100, totNormal-totStripped)
}
