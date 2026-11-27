package parser

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/prog"
	"github.com/shankarapailoor/moonshine/scanner"
)

// TestRMControlTypedVariants pins the NV_ESC_RM_CONTROL sub-command dispatch.
// Every variant shares the same ioctl request (0xc020462a), so the nested
// NVOS54::cmd value is the only discriminator; the params block must then bind
// field-by-field instead of staying a raw pointer.
func TestRMControlTypedVariants(t *testing.T) {
	target := testTarget(t)
	BuildIoctlVariants(target)
	BuildDeviceBindings(target)

	trace := `59749 openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x63\x74\x6c", O_RDWR) = 3
59749 ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=0xd01, flags=0x0, params={h_object=0x2b, map_flags=0x0, addr_space_type=0x2}, params_size=0xc, status=0}) = 0
59749 ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=0x906f0101, flags=0x0, params={h_object=0x2b, class_engine_id=0x1, class_id=0x5, engine_id=0x2}, params_size=0x10, status=0}) = 0
59749 ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=0xc36f0108, flags=0x0, params={work_submit_token=0x77}, params_size=0x4, status=0}) = 0
59749 ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=0x80170d, flags=0x0, params={num_channels=0x1, p_channel_handle_list=0x1, p_channel_list=0x2}, params_size=0x18, status=0}) = 0
59749 ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=0x20801218, flags=0x0, params={h_channel=0x2b, total_buffer_size=0x4000}, params_size=0x10, status=0}) = 0
`
	name := filepath.Join(t.TempDir(), "rm_control.trace")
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

	want := []string{
		"syz_open_dev$nvidiactl",
		"ioctl$NV_ESC_RM_CONTROL_CLIENT_GET_ADDR_SPACE_TYPE",
		"ioctl$NV_ESC_RM_CONTROL_GET_CLASS_ENGINEID",
		"ioctl$NV_ESC_RM_CONTROL_GPFIFO_GET_WORK_SUBMIT_TOKEN",
		"ioctl$NV_ESC_RM_CONTROL_FIFO_GET_CHANNELLIST",
		"ioctl$NV_ESC_RM_CONTROL_GR_GET_CTX_BUFFER_SIZE",
	}
	if len(ctx.Prog.Calls) != len(want) {
		for _, call := range ctx.Prog.Calls {
			t.Logf("call: %s", call.Meta.Name)
		}
		t.Fatalf("calls = %d, want %d", len(ctx.Prog.Calls), len(want))
	}
	for i := range want {
		if got := ctx.Prog.Calls[i].Meta.Name; got != want[i] {
			t.Errorf("call %d = %s, want %s", i, got, want[i])
		}
	}

	// Last field of the params block: exercises a scalar after padding (GR),
	// a pointer-terminated struct (channellist) and compact blocks (the rest).
	checks := []struct {
		index int
		inner int
		want  uint64
	}{
		{1, 2, 0x2},    // addr_space_type
		{2, 3, 0x2},    // engine_id
		{3, 0, 0x77},   // work_submit_token
		{4, 0, 0x1},    // num_channels (before the implicit pad)
		{5, 2, 0x4000}, // total_buffer_size (after the implicit pad)
	}
	for _, c := range checks {
		call := ctx.Prog.Calls[c.index]
		ptr, ok := call.Args[2].(*prog.PointerArg)
		if !ok {
			t.Fatalf("%s: argument 2 is %T, want pointer", call.Meta.Name, call.Args[2])
		}
		outer, ok := ptr.Res.(*prog.GroupArg)
		if !ok {
			t.Fatalf("%s: pointee is %T, want group", call.Meta.Name, ptr.Res)
		}
		paramsPtr, ok := outer.Inner[4].(*prog.PointerArg)
		if !ok {
			t.Fatalf("%s: params is %T, want pointer", call.Meta.Name, outer.Inner[4])
		}
		params, ok := paramsPtr.Res.(*prog.GroupArg)
		if !ok {
			t.Fatalf("%s: params pointee is %T, want group", call.Meta.Name, paramsPtr.Res)
		}
		got, ok := params.Inner[c.inner].(*prog.ConstArg)
		if !ok {
			t.Fatalf("%s: params[%d] is %T, want const", call.Meta.Name, c.inner, params.Inner[c.inner])
		}
		if got.Val != c.want {
			t.Errorf("%s: params[%d] = %#x, want %#x", call.Meta.Name, c.inner, got.Val, c.want)
		}
	}
}

// TestRMControlUnmodelledStaysGeneric keeps the fallback: a cmd with no typed
// description must not lose the raw-pointer form or abort the trace.
func TestRMControlUnmodelledStaysGeneric(t *testing.T) {
	target := testTarget(t)
	BuildIoctlVariants(target)
	BuildDeviceBindings(target)

	trace := `59749 openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x63\x74\x6c", O_RDWR) = 3
59749 ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=0x101, flags=0x0, params=0x7ffd00000000, params_size=0x28, status=0}) = 0
`
	name := filepath.Join(t.TempDir(), "rm_control_generic.trace")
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
	got := ctx.Prog.Calls[len(ctx.Prog.Calls)-1].Meta.Name
	if want := "ioctl$NV_ESC_RM_CONTROL"; got != want {
		t.Fatalf("selected %q, want %q", got, want)
	}
}
