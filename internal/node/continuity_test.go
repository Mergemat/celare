package node

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestContinuity(t *testing.T) {
	link := "continuity://laptop@192.0.2.1:8443?alt=%5B2001:db8::1%5D:443&udp=1&queue=1&ports=1#Home"
	n, err := ParseLink(link)
	if err != nil || n.Username != "laptop" || n.Name != "Home" || !n.Packet.Extended || !n.Packet.UDP || !n.Packet.QueueStart || n.Packet.Alternate != "[2001:db8::1]:443" || n.Redacted().Username == "laptop" {
		t.Fatalf("bad node: %v", err)
	}
	if nodes, p := ParseSubscription([]byte(link)); len(nodes) != 0 || len(p) != 1 {
		t.Fatal("remote subscription accepted local identity")
	}
	for _, bad := range []string{"device@127.0.0.1:443?ports=1&ports=1", "device@127.0.0.1:443?ports=2", "device@127.0.0.1:443?ports=22", "..@1.1.1.1:443", "abc%2Fkey@1.1.1.1:443", "abc:pass@1.1.1.1:443", "1.1.1.1:443", "device@host.name:443", "device@127.0.0.1:0", "device@[::]:443", "device@127.0.0.1:443?alt=127.0.0.2:444", "device@127.0.0.1:443?exec=bad", "device@127.0.0.1:443?udp=1&udp=1"} {
		if _, err := ParseLink("continuity://" + bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestContinuityUDPRepair(t *testing.T) {
	const base = "continuity://laptop@192.0.2.1:443?"
	n, err := ParseLink(base + "udp=1&repair=1")
	if err != nil || !n.Packet.UDPRepair {
		t.Fatalf("missing UDP repair: %v", err)
	}
	n.Packet.UDP = false
	if n.ValidateContinuity() == nil {
		t.Fatal("accepted saved repair profile without UDP")
	}
	for _, bad := range []string{"repair=1", "udp=1&repair=0", "udp=1&repair=1&repair=1"} {
		if _, err := ParseLink(base + bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestContinuityUDPRetry(t *testing.T) {
	const base = "continuity://laptop@192.0.2.1:443?"
	n, err := ParseLink(base + "udp=1&retry=1&queue=1&ports=1#Retry")
	if err != nil || n.Packet != (PacketOptions{UDP: true, UDPRetry: true, QueueStart: true, Extended: true}) {
		t.Fatalf("missing UDP retry options: %v", err)
	}
	for _, opts := range []PacketOptions{
		{UDPRetry: true},
		{UDP: true, UDPRetry: true, UDPRepair: true},
		{UDP: true, UDPRetry: true, UDPStream: true},
	} {
		n.Packet = opts
		if n.ValidateContinuity() == nil {
			t.Fatal("accepted incompatible saved profile", opts)
		}
	}
	for _, bad := range []string{
		"retry=1", "udp=1&retry", "udp=1&retry=0", "udp=1&retry=true",
		"udp=1&retry=1&retry=1", "udp=1&%72etry=1&retry=1",
		"udp=1&retry=1&stream=1", "udp=1&repair=1&retry=1",
	} {
		if _, err := ParseLink(base + bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, legacy := range []string{"", "udp=1", "udp=1&repair=1", "udp=1&stream=1"} {
		n, err := ParseLink(base + legacy)
		if err != nil || n.Packet.UDPRetry {
			t.Fatalf("changed existing option %q: %v", legacy, err)
		}
		b, err := json.Marshal(n.Packet)
		if err != nil || bytes.Contains(b, []byte("udpRetry")) {
			t.Fatal("added a retry option to an existing profile", err)
		}
	}
}

func TestContinuityUDPStream(t *testing.T) {
	const base = "continuity://laptop@192.0.2.1:443?"
	n, err := ParseLink(base + "udp=1&stream=1&ports=1&queue=1#Stream")
	if err != nil || !n.Packet.UDPStream || !n.Packet.UDP || n.Packet.UDPRepair || !n.Packet.Extended || !n.Packet.QueueStart {
		t.Fatalf("missing UDP stream options: %v", err)
	}
	n.Packet.UDP = false
	if n.ValidateContinuity() == nil {
		t.Fatal("accepted saved stream profile without UDP")
	}
	n.Packet.UDP, n.Packet.UDPRepair = true, true
	if n.ValidateContinuity() == nil {
		t.Fatal("accepted saved stream profile with repair")
	}
	for _, bad := range []string{"stream=1", "udp=1&stream=0", "udp=1&stream=1&stream=1", "udp=1&repair=1&stream=1"} {
		if _, err := ParseLink(base + bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, legacy := range []string{"", "udp=1", "udp=1&repair=1"} {
		n, err := ParseLink(base + legacy)
		if err != nil || n.Packet.UDPStream {
			t.Fatalf("changed existing option %q: %v", legacy, err)
		}
		b, err := json.Marshal(n.Packet)
		if err != nil || bytes.Contains(b, []byte("udpStream")) {
			t.Fatal("added a stream option to an existing profile", err)
		}
	}
}

func TestContinuitySession(t *testing.T) {
	const prefix = "continuity://test-device@192.0.2.3:8443?"
	for _, q := range []string{"session=1", "udp=1&session=1", "udp=1&session=1&stream=1&ports=1"} {
		n, err := ParseLink(prefix + q)
		if err != nil || !n.Packet.Session {
			t.Fatal("missing transport", err)
		}
		if nodes, _ := ParseSubscription([]byte(prefix + q)); len(nodes) > 0 {
			t.Fatal("accepted remote device link")
		}
	}
	for _, q := range []string{"session=0", "session=2", "session=1&session=1", "session=1&%73ession=1", "udp=1&retry=1&session=1", "udp=1&session=1&repair=1", "queue=1&session=1"} {
		if _, err := ParseLink(prefix + q); err == nil {
			t.Fatal("invalid combination", q)
		}
	}
}

func TestFlowLink(t *testing.T) {
	const base = "continuity://mac@[2001:db8::1]:8444?flow=1&udp=1&ports=1"
	n, err := ParseLink(base + "&alt=192.0.2.1:8444&cover=www.icloud.com#Home")
	if err != nil || !n.Packet.Flow || !n.Packet.UDP || !n.Packet.Extended || n.Packet.Session || n.Packet.CoverSNI != "www.icloud.com" || n.Name != "Home" {
		t.Fatal(n, err)
	}
	for _, bad := range []string{"session=1", "stream=1", "retry=1", "repair=1", "queue=1", "flow=1", "alt=192.0.2.1:8443", "cover=1.1.1.1", "cover=bad/host", "cover=localhost"} {
		if _, err := ParseLink(base + "&" + bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseLink("continuity://mac@192.0.2.1:8443?udp=1&cover=www.icloud.com"); err == nil {
		t.Error("accepted cover on non-Flow link")
	}
}
