package parser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/syzkaller/prog"
	"github.com/shankarapailoor/moonshine/scanner"
)

// splitTestProg converts a synthetic trace into a validated program, mirroring
// what moonshine -file does before writing deserialized/.
func splitTestProg(t *testing.T, trace string) (*prog.Target, *prog.Prog) {
	t.Helper()
	target := testTarget(t)
	name := filepath.Join(t.TempDir(), "split.trace")
	if err := os.WriteFile(name, []byte(trace), 0644); err != nil {
		t.Fatal(err)
	}
	tree := scanner.Parse(name)
	if tree == nil {
		t.Fatal("scanner returned no tree")
	}
	ctx, err := ParseProg(tree.TraceMap[tree.RootPid], target)
	if err != nil {
		t.Fatalf("ParseProg: %v", err)
	}
	if err := ctx.State.Tracker.FillOutMemory(ctx.Prog); err != nil {
		t.Fatalf("FillOutMemory: %v", err)
	}
	if err := ValidateProg(target, ctx.Prog); err != nil {
		t.Fatalf("ValidateProg: %v", err)
	}
	return target, ctx.Prog
}

func argOwners(p *prog.Prog) map[prog.Arg]*prog.Call {
	owners := make(map[prog.Arg]*prog.Call)
	for _, c := range p.Calls {
		call := c
		prog.ForeachArg(c, func(a prog.Arg, _ *prog.ArgCtx) { owners[a] = call })
	}
	return owners
}

func TestSplitKeepsEveryCallAndProducer(t *testing.T) {
	var trace strings.Builder
	trace.WriteString(`1234 openat(AT_FDCWD, "\x66\x69\x6c\x65", O_RDWR) = 3` + "\n")
	for range 10 {
		trace.WriteString(`1234 write(3, "\x6d\x30", 2) = 2` + "\n")
	}
	target, p := splitTestProg(t, trace.String())
	const maxCalls = 3
	chunks, err := SplitProg(target, p, maxCalls)
	if err != nil {
		t.Fatalf("SplitProg: %v", err)
	}
	if len(chunks) < 2 {
		t.Fatalf("expected the %d-call program to be split, got %d chunk(s)", len(p.Calls), len(chunks))
	}
	writes := 0
	for ci, chunk := range chunks {
		if len(chunk.Calls) > maxCalls {
			t.Errorf("chunk %d has %d calls, limit is %d", ci, len(chunk.Calls), maxCalls)
		}
		// The chunks are what gets written into corpus.db, so they must survive
		// the same round trip the manager performs.
		decoded, err := target.Deserialize(chunk.Serialize(), prog.NonStrict)
		if err != nil {
			t.Errorf("chunk %d does not deserialize: %v", ci, err)
			continue
		}
		if len(decoded.Calls) > maxCalls {
			t.Errorf("chunk %d decodes to %d calls, limit is %d", ci, len(decoded.Calls), maxCalls)
		}
		owners := argOwners(decoded)
		for _, call := range decoded.Calls {
			if call.Meta.Name != "write" {
				continue
			}
			writes++
			// The fd of every write must still reference the openat() carried
			// into the same chunk, not a defaulted resource value.
			r, ok := call.Args[0].(*prog.ResultArg)
			if !ok || r.Res == nil {
				t.Errorf("chunk %d: write fd argument lost its producer: %#v", ci, call.Args[0])
				continue
			}
			if prod, ok := owners[r.Res]; !ok || prod.Meta.Name != "openat" {
				t.Errorf("chunk %d: write fd does not reference an openat() in the same chunk", ci)
			}
		}
	}
	if writes != 10 {
		t.Errorf("chunks contain %d write calls, want 10", writes)
	}
}

func TestSplitShortProgramIsPassedThrough(t *testing.T) {
	trace := `1234 openat(AT_FDCWD, "\x66\x69\x6c\x65", O_RDWR) = 3` + "\n" +
		`1234 write(3, "\x6d\x30", 2) = 2` + "\n"
	target, p := splitTestProg(t, trace)
	chunks, err := SplitProg(target, p, prog.MaxCalls)
	if err != nil {
		t.Fatalf("SplitProg: %v", err)
	}
	if len(chunks) != 1 || chunks[0] != p {
		t.Fatalf("expected the %d-call program to be returned unchanged, got %d chunk(s)", len(p.Calls), len(chunks))
	}
}

func TestSplitTruncatesWhenProducerClosureExceedsLimit(t *testing.T) {
	trace := `1234 openat(AT_FDCWD, "\x66\x69\x6c\x65", O_RDWR) = 3` + "\n" +
		`1234 write(3, "\x6d\x30", 2) = 2` + "\n"
	target, p := splitTestProg(t, trace)
	// A write needs the openat that produces its fd plus itself: 2 calls, so
	// with maxCalls=1 the producer cannot travel with it.  The splitter must
	// still emit the write with a reset fd rather than fail the conversion.
	chunks, err := SplitProg(target, p, 1)
	if err != nil {
		t.Fatalf("SplitProg: %v", err)
	}
	for ci, chunk := range chunks {
		if len(chunk.Calls) > 1 {
			t.Fatalf("chunk %d has %d calls, limit is 1", ci, len(chunk.Calls))
		}
	}
	last := chunks[len(chunks)-1]
	if name := last.Calls[0].Meta.Name; !strings.HasPrefix(name, "write") {
		t.Fatalf("last chunk kept %q, want the write call", name)
	}
}
