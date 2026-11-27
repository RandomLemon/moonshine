package parser

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/prog"
	"github.com/shankarapailoor/moonshine/scanner"
)

// A UVM ioctl that starts with a 16-byte NvProcessorUuid.  The description
// models the UUID as array[int8, 16] (compiled to a buffer), strace prints it
// as [0x10, 0x11, ...].
const uvmMigrateTrace = `100 openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x2d\x75\x76\x6d\x00", O_RDWR|O_CLOEXEC) = 4
100 ioctl(4, UVM_MIGRATE, {base=0xf000, length=0x10000, destination_uuid=[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f], flags=0x1, semaphore_address=0x1234, semaphore_payload=0x77, cpu_numa_node=0xffffffffffffffff, user_space_start=0x1, user_space_length=0x2, rm_status=0xa}) = 0
`

// TestUVMMigrateUUIDBuffer pins that the UUID printed as a bracketed array
// lands in the buffer field.  Parse_BufferType used to panic on an
// strace_types.ArrayType, which aborted the whole trace; falling back to the
// default would instead drop the UUID and leave the seed with a zero UUID.
func TestUVMMigrateUUIDBuffer(t *testing.T) {
	target := testTarget(t)
	BuildIoctlVariants(target)
	BuildDeviceBindings(target)

	name := filepath.Join(t.TempDir(), "uvm.trace")
	if err := os.WriteFile(name, []byte(uvmMigrateTrace), 0644); err != nil {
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
	want := []string{"syz_open_dev$nvidia_uvm", "ioctl$UVM_MIGRATE"}
	if len(ctx.Prog.Calls) != len(want) {
		t.Fatalf("converted %d calls, want %d", len(ctx.Prog.Calls), len(want))
	}
	for i := range want {
		if got := ctx.Prog.Calls[i].Meta.Name; got != want[i] {
			t.Errorf("call #%d = %q, want %q", i, got, want[i])
		}
	}

	ptr, ok := ctx.Prog.Calls[1].Args[2].(*prog.PointerArg)
	if !ok {
		t.Fatalf("argument 2 is %T, want pointer", ctx.Prog.Calls[1].Args[2])
	}
	params, ok := ptr.Res.(*prog.GroupArg)
	if !ok {
		t.Fatalf("pointee is %T, want group", ptr.Res)
	}
	if len(params.Inner) != 12 {
		t.Fatalf("uvm_migrate_params has %d fields, want 12", len(params.Inner))
	}
	uuid, ok := params.Inner[2].(*prog.DataArg)
	if !ok {
		t.Fatalf("destination_uuid is %T, want data", params.Inner[2])
	}
	wantUUID := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	if got := uuid.Data(); !bytes.Equal(got, wantUUID) {
		t.Errorf("destination_uuid = % x, want % x", got, wantUUID)
	}
	if got := params.Inner[5].(*prog.ConstArg).Val; got != 0x1234 {
		t.Errorf("semaphore_address = %#x, want 0x1234 (field shifted by a dropped UUID?)", got)
	}
	if got := params.Inner[10].(*prog.ConstArg).Val; got != 0xa {
		t.Errorf("rm_status = %#x, want 0xa", got)
	}
}
