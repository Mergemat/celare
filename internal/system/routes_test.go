package system_test

import (
	"net"
	"os/exec"
	"testing"

	"github.com/Mergemat/celare/internal/netconf"
	"github.com/Mergemat/celare/internal/system"
	"github.com/google/go-cmp/cmp"
)

// The kernel read must see exactly what netstat shows on this machine.
func TestDefaultRoutesMatchNetstat(t *testing.T) {
	out, err := exec.Command("netstat", "-rn").Output()
	if err != nil {
		t.Skip("no netstat:", err)
	}
	got, err := system.DefaultRoutes()
	if err != nil {
		t.Fatal(err)
	}
	want := netconf.ParseDefaultRoutes(string(out))
	for i, r := range want {
		dev, err := net.InterfaceByName(r.Interface)
		if err != nil {
			t.Fatal(err)
		}
		want[i].Index = dev.Index
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("DefaultRoutes differs from netstat (-netstat +kernel):\n%s", diff)
	}
}
