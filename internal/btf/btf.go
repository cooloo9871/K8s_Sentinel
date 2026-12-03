// Package btf reads enum values out of the kernel's BTF type information.
//
// The kernel numbers its packet drop reasons differently from one build to the
// next, and a node says which numbers it uses in /sys/kernel/btf. This reads
// just enough of that format to find an enum by name; it is not a general BTF
// library.
package btf

import (
	"encoding/binary"
	"fmt"
)

const (
	magic     = 0xeB9F
	headerLen = 24

	kindInt       = 1
	kindArray     = 3
	kindStruct    = 4
	kindUnion     = 5
	kindEnum      = 6
	kindFuncProto = 13
	kindVar       = 14
	kindDatasec   = 15
	kindDeclTag   = 17
	kindEnum64    = 19
	kindMax       = 19
)

// Spec is one parsed BTF blob: the kernel's own, or a module's.
type Spec struct {
	order   binary.ByteOrder
	types   []byte
	strings []byte
	// A module's BTF continues the kernel's: string offsets below this are
	// the kernel's strings, the rest are its own.
	base *Spec
}

// Parse reads a BTF blob. base is the kernel's Spec when data is a module's
// (/sys/kernel/btf/<module>), and nil for the kernel's own.
func Parse(data []byte, base *Spec) (*Spec, error) {
	if len(data) < headerLen {
		return nil, fmt.Errorf("btf: %d bytes is shorter than a header", len(data))
	}
	var order binary.ByteOrder = binary.LittleEndian
	if order.Uint16(data) != magic {
		order = binary.BigEndian
		if order.Uint16(data) != magic {
			return nil, fmt.Errorf("btf: not BTF data")
		}
	}
	hdrLen := uint64(order.Uint32(data[4:]))
	section := func(offAt int) ([]byte, error) {
		start := hdrLen + uint64(order.Uint32(data[offAt:]))
		end := start + uint64(order.Uint32(data[offAt+4:]))
		if start > end || end > uint64(len(data)) {
			return nil, fmt.Errorf("btf: a section runs past the end of the data")
		}
		return data[start:end], nil
	}
	types, err := section(8)
	if err != nil {
		return nil, err
	}
	strs, err := section(16)
	if err != nil {
		return nil, err
	}
	return &Spec{order: order, types: types, strings: strs, base: base}, nil
}

func (s *Spec) str(off uint32) string {
	strs := s.strings
	if s.base != nil {
		if int(off) < len(s.base.strings) {
			return s.base.str(off)
		}
		off -= uint32(len(s.base.strings))
	}
	if int(off) >= len(strs) {
		return ""
	}
	end := int(off)
	for end < len(strs) && strs[end] != 0 {
		end++
	}
	return string(strs[off:end])
}

// Enum returns the members of the enum with that name, name to value, and
// whether it was found.
func (s *Spec) Enum(name string) (map[string]uint32, bool, error) {
	t := s.types
	for len(t) > 0 {
		if len(t) < 12 {
			return nil, false, fmt.Errorf("btf: truncated type")
		}
		nameOff := s.order.Uint32(t)
		info := s.order.Uint32(t[4:])
		vlen := int(info & 0xffff)
		kind := (info >> 24) & 0x1f
		t = t[12:]

		var extra int
		switch kind {
		case kindInt, kindVar, kindDeclTag:
			extra = 4
		case kindArray:
			extra = 12
		case kindStruct, kindUnion, kindDatasec, kindEnum64:
			extra = vlen * 12
		case kindEnum, kindFuncProto:
			extra = vlen * 8
		default:
			// The kinds with nothing after the header. A kind this does not
			// know has an unknown length, and guessing would misread the rest.
			if kind == 0 || kind > kindMax {
				return nil, false, fmt.Errorf("btf: unknown type kind %d", kind)
			}
		}
		if len(t) < extra {
			return nil, false, fmt.Errorf("btf: truncated type")
		}
		if kind == kindEnum && s.str(nameOff) == name {
			out := make(map[string]uint32, vlen)
			for i := 0; i < vlen; i++ {
				m := t[i*8:]
				out[s.str(s.order.Uint32(m))] = s.order.Uint32(m[4:])
			}
			return out, true, nil
		}
		t = t[extra:]
	}
	return nil, false, nil
}
