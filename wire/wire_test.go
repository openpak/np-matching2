package wire

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func h(s string) []byte { b, _ := hex.DecodeString(s); return b }

// TestRealPing verifies 0x1001 frame parsing and HMAC-SHA1 verification with a synthetic key.
func TestRealPing(t *testing.T) {
	key := h("00112233445566778899aabbccddeeff")
	pkt := make([]byte, HeaderLen)
	pkt[0], pkt[1] = 0x11, KindRequest
	pkt[4], pkt[5] = 0x10, 0x01
	pkt[8], pkt[9], pkt[10], pkt[11] = 0x10, 0x10, 0x00, 0x01
	pkt = append(pkt, TLV(0x10, 1, []byte("NPWR04270_00"))...)
	pkt = append(pkt, TLV(0x73, 4, []byte{0x00, 0x01})...)
	pkt[2], pkt[3] = byte(len(pkt)>>8), byte(len(pkt))
	copy(pkt[16:32], Mac(key, pkt))
	f, rest, err := Parse(pkt)
	if err != nil || len(rest) != 0 || f.Cmd != CmdPing || f.Kind != KindRequest {
		t.Fatalf("%v %v", err, f)
	}
	if !f.Verify(key) || f.Verify(key[:15]) {
		t.Fatal("MAC of the synthetic request")
	}
	if string(f.Elements()[0x10]) != "NPWR04270_00" {
		t.Fatal("commId")
	}
}

func TestKeepaliveAndReply(t *testing.T) {
	f, rest, err := Parse([]byte{0, 0x11})
	if err != nil || f != nil || len(rest) != 1 {
		t.Fatal("keepalive")
	}
	key := bytes.Repeat([]byte{7}, 20)
	r := Reply(key, CmdWorldList, 0, [4]byte{1, 2, 3, 4}, WorldList([]World{{ID: 1}}))
	g, _, err := Parse(r)
	if err != nil || !g.Verify(key) || g.ReqID != [4]byte{1, 2, 3, 4} {
		t.Fatal("reply roundtrip")
	}
	if len(g.Elements()[0x02]) != 4+4+18 {
		t.Fatalf("world list %d", len(g.Elements()[0x02]))
	}
}

func TestServerList(t *testing.T) {
	b := ServerList("matching.example", 3480)
	// 0x02 header (4) + list header (4) + 0x0a header (4) + port (2) + 0x09 header (4) + 16 host bytes
	if len(b) != 4+4+4+2+4+16 {
		t.Fatalf("len %d", len(b))
	}
	el := (&Frame{Body: b}).Elements()
	if len(el[0x02]) != 4+4+2+4+16 || el[0x02][3] != 1 {
		t.Fatalf("list %x", el[0x02])
	}
}

func TestNpIDRealm(t *testing.T) {
	if got := string(NpID("PS3Test", "PT")[16:]); got != "ptptps3\x00" {
		t.Fatalf("pt: %q", got)
	}
	if got := string(NpID("SwitchTest", "")[16:]); got != "ususps3\x00" {
		t.Fatalf("default: %q", got)
	}
}

// Full element bytes for the realms the firmware derives from <id>@<cc>.<cc>.np.playstation.net/ps3 (research §30/§32):
// online id NUL padded to 16, then <cc><cc>ps3 and a NUL, nothing else.
func TestNpIDBytesPerRealm(t *testing.T) {
	for _, c := range []struct{ id, cc, opt string }{
		{"PS3Test", "pt", "ptptps3"}, {"PS3Test", "PT", "ptptps3"}, {"Joiner", "de", "dedeps3"}, {"Joiner", "", "ususps3"}, {"Joiner", "x1", "ususps3"},
	} {
		want := make([]byte, 24)
		copy(want, c.id)
		copy(want[16:], c.opt)
		if got := NpID(c.id, c.cc); !bytes.Equal(got, want) {
			t.Fatalf("%s/%q: %x want %x", c.id, c.cc, got, want)
		}
	}
}
