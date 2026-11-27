package strace_types

import "testing"

// The mps workload starts nvidia-cuda-mps-server with vfork; only recording
// clone as a parent-child edge dropped that subtree (and its ioctl calls).
func TestTraceTreeRecordsForkLikeChildren(t *testing.T) {
	for _, name := range []string{"clone", "vfork", "fork"} {
		tree := NewTraceTree()
		tree.Add(NewSyscall(1, name, nil, 2, false, false))
		if got := tree.Ptree[1]; len(got) != 1 || got[0] != 2 {
			t.Errorf("%s child not recorded: %v", name, got)
		}
	}
}
