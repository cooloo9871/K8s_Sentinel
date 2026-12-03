package btf

import (
	"encoding/binary"
	"os"
	"testing"
)

// blob builds BTF from raw type bytes and a string table.
func blob(types []byte, strs string) []byte {
	le := binary.LittleEndian
	h := make([]byte, headerLen)
	le.PutUint16(h, magic)
	h[2] = 1
	le.PutUint32(h[4:], headerLen)
	le.PutUint32(h[8:], 0)
	le.PutUint32(h[12:], uint32(len(types)))
	le.PutUint32(h[16:], uint32(len(types)))
	le.PutUint32(h[20:], uint32(len(strs)))
	return append(append(h, types...), strs...)
}

func typ(nameOff, kind, vlen, size uint32, extra ...uint32) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, nameOff)
	b = le.AppendUint32(b, kind<<24|vlen)
	b = le.AppendUint32(b, size)
	for _, e := range extra {
		b = le.AppendUint32(b, e)
	}
	return b
}

// The kernel's strings: "\0int\0reason\0A\0B\0"
const baseStrs = "\x00int\x00reason\x00A\x00B\x00"

func baseBlob() []byte {
	var t []byte
	t = append(t, typ(1, kindInt, 0, 4, 0x20)...)           // int, one word after
	t = append(t, typ(0, kindStruct, 1, 4, 1, 1, 0)...)     // a struct with one member
	t = append(t, typ(0, 2 /* ptr */, 0, 1)...)             // nothing after
	t = append(t, typ(5, kindEnum, 2, 4, 12, 2, 14, 11)...) // enum reason { A=2, B=11 }
	return blob(t, baseStrs)
}

func TestEnumIsFoundPastOtherKinds(t *testing.T) {
	s, err := Parse(baseBlob(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Enum("reason")
	if err != nil || !ok {
		t.Fatalf("Enum: ok=%v err=%v", ok, err)
	}
	if got["A"] != 2 || got["B"] != 11 || len(got) != 2 {
		t.Errorf("got %v, want A=2 B=11", got)
	}
	if _, ok, _ := s.Enum("absent"); ok {
		t.Error("an enum that is not there was found")
	}
}

// A module's BTF names its own strings past the end of the kernel's, and may
// still use the kernel's for names both have.
func TestModuleEnumReadsBothStringTables(t *testing.T) {
	base, err := Parse(baseBlob(), nil)
	if err != nil {
		t.Fatal(err)
	}
	own := "ovs\x00EXPLICIT\x00"
	off := uint32(len(baseStrs))
	// enum ovs { EXPLICIT=131075, A=1 }: the second member's name is the kernel's.
	mod := blob(typ(off, kindEnum, 2, 4, off+4, 131075, 12, 1), own)
	s, err := Parse(mod, base)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Enum("ovs")
	if err != nil || !ok {
		t.Fatalf("Enum: ok=%v err=%v", ok, err)
	}
	if got["EXPLICIT"] != 131075 || got["A"] != 1 {
		t.Errorf("got %v, want EXPLICIT=131075 A=1", got)
	}
}

// A kind this code does not know has an unknown length. Reading on would
// return whatever the bytes happened to spell.
func TestUnknownKindIsAnError(t *testing.T) {
	s, err := Parse(blob(typ(0, 25, 0, 0), "\x00"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Enum("reason"); err == nil {
		t.Error("no error for a type kind past the ones known")
	}
}

func TestGarbageIsRefused(t *testing.T) {
	if _, err := Parse([]byte("not btf at all, just some text here"), nil); err == nil {
		t.Error("text was accepted as BTF")
	}
	if _, err := Parse(nil, nil); err == nil {
		t.Error("nothing was accepted as BTF")
	}
}

// Against the kernel this test runs on, where it serves BTF: the real format,
// with every kind the kernel uses, not only the ones built by hand above.
func TestRunningKernel(t *testing.T) {
	data, err := os.ReadFile("/sys/kernel/btf/vmlinux")
	if err != nil {
		t.Skip("this kernel serves no BTF")
	}
	s, err := Parse(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Enum("skb_drop_reason")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Skip("this kernel has no skb_drop_reason")
	}
	if _, ok := got["SKB_DROP_REASON_NOT_SPECIFIED"]; !ok {
		t.Errorf("skb_drop_reason has %d members and not NOT_SPECIFIED", len(got))
	}
	t.Logf("NETFILTER_DROP=%d of %d reasons", got["SKB_DROP_REASON_NETFILTER_DROP"], len(got))

	mod, err := os.ReadFile("/sys/kernel/btf/openvswitch")
	if err != nil {
		return
	}
	m, err := Parse(mod, s)
	if err != nil {
		t.Fatal(err)
	}
	ovs, ok, err := m.Enum("ovs_drop_reason")
	if err != nil || !ok {
		t.Fatalf("ovs_drop_reason: ok=%v err=%v", ok, err)
	}
	if ovs["OVS_DROP_EXPLICIT"]&0xffff != 3 {
		t.Errorf("OVS_DROP_EXPLICIT = %#x, want its low half to be 3", ovs["OVS_DROP_EXPLICIT"])
	}
	t.Logf("OVS_DROP_EXPLICIT=%#x", ovs["OVS_DROP_EXPLICIT"])
}
