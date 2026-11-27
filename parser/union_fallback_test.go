package parser

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/shankarapailoor/moonshine/scanner"
)

// MPS clients talk to the server over SOCK_SEQPACKET unix sockets using
// sendmsg/recvmsg with msg_name=NULL (the peer is already connected).  The
// sockaddr_storage union then has no AF_* field to identify, and moonshine
// used to index Fields[-1] and panic, losing the whole trace.  A missing name
// must fall back to a default arm instead.
const sendmsgNullNameTrace = `59749 socket(AF_UNIX, SOCK_DGRAM, 0) = 3
59749 sendmsg(3, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base=&0x7f0000000000="\x00\x00\x00\x00", iov_len=4}], msg_iovlen=1, msg_control=NULL, msg_controllen=0, msg_flags=0}, 0) = 4
`

func TestSendmsgNullNameDoesNotPanic(t *testing.T) {
	target := testTarget(t)

	name := filepath.Join(t.TempDir(), "sendmsg.trace")
	if err := os.WriteFile(name, []byte(sendmsgNullNameTrace), 0644); err != nil {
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

	var found bool
	for _, call := range ctx.Prog.Calls {
		if call.Meta.Name == "sendmsg" {
			found = true
		}
	}
	if !found {
		t.Fatalf("sendmsg missing from converted program: %v", ctx.Prog.Calls)
	}
}
