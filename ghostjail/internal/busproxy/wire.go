package busproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/sabz/ghostjail/internal/identity"
)

var errWire = errors.New("invalid D-Bus body")

func aligned(n, a int) int { return (n + a - 1) &^ (a - 1) }
func alignment(c byte) int {
	switch c {
	case 'y', 'g', 'v':
		return 1
	case 'n', 'q':
		return 2
	case 'x', 't', 'd', '(', '{':
		return 8
	default:
		return 4
	}
}

// completeType returns the length of one complete signature type.
func completeType(sig string, depth int) int {
	if sig == "" || depth > 64 {
		return 0
	}
	switch sig[0] {
	case 'a':
		if n := completeType(sig[1:], depth+1); n > 0 {
			return 1 + n
		}
	case '(', '{':
		end := byte(')')
		if sig[0] == '{' {
			end = '}'
		}
		for i := 1; i < len(sig); {
			if sig[i] == end {
				return i + 1
			}
			n := completeType(sig[i:], depth+1)
			if n == 0 {
				return 0
			}
			i += n
		}
	default:
		if strings.ContainsRune("ybnqiuxtdhsogv", rune(sig[0])) {
			return 1
		}
	}
	return 0
}

type wireCopy struct {
	in, out  []byte
	off      int
	order    binary.ByteOrder
	names    []string
	hostname string
}

func (w *wireCopy) pad(a int) {
	for len(w.out)%a != 0 {
		w.out = append(w.out, 0)
	}
}
func (w *wireCopy) raw(n int) error {
	if n < 0 || w.off > len(w.in)-n || len(w.out) > maxMessage-n {
		return errWire
	}
	w.out = append(w.out, w.in[w.off:w.off+n]...)
	w.off += n
	return nil
}
func (w *wireCopy) signature() (string, error) {
	if w.off >= len(w.in) {
		return "", errWire
	}
	n := int(w.in[w.off])
	start := w.off + 1
	if start+n >= len(w.in) || w.in[start+n] != 0 {
		return "", errWire
	}
	sig := string(w.in[start : start+n])
	return sig, w.raw(n + 2)
}
func (w *wireCopy) value(sig string, depth int) error {
	if sig == "" || depth > 64 {
		return errWire
	}
	c := sig[0]
	a := alignment(c)
	w.off = aligned(w.off, a)
	w.pad(a)
	switch c {
	case 'y':
		return w.raw(1)
	case 'n', 'q':
		return w.raw(2)
	case 'b', 'i', 'u', 'h':
		return w.raw(4)
	case 'x', 't', 'd':
		return w.raw(8)
	case 's', 'o':
		if w.off > len(w.in)-4 {
			return errWire
		}
		n := int(w.order.Uint32(w.in[w.off : w.off+4]))
		start := w.off + 4
		if n > len(w.in)-start-1 || w.in[start+n] != 0 {
			return errWire
		}
		if c == 'o' {
			return w.raw(n + 5)
		}
		s := identity.ScrubText(string(w.in[start:start+n]), w.names, w.hostname)
		if len(w.out)+len(s)+5 > maxMessage {
			return errWire
		}
		at := len(w.out)
		w.out = append(w.out, 0, 0, 0, 0)
		w.order.PutUint32(w.out[at:at+4], uint32(len(s)))
		w.out = append(w.out, s...)
		w.out = append(w.out, 0)
		w.off = start + n + 1
		return nil
	case 'g':
		_, err := w.signature()
		return err
	case 'v':
		inner, err := w.signature()
		if err != nil {
			return err
		}
		if completeType(inner, depth+1) != len(inner) {
			return errWire
		}
		return w.value(inner, depth+1)
	case 'a':
		if len(sig) < 2 || w.off > len(w.in)-4 {
			return errWire
		}
		n := int(w.order.Uint32(w.in[w.off : w.off+4]))
		w.off += 4
		at := len(w.out)
		w.out = append(w.out, 0, 0, 0, 0)
		a = alignment(sig[1])
		w.off = aligned(w.off, a)
		w.pad(a)
		start := len(w.out)
		end := w.off + n
		if end > len(w.in) {
			return errWire
		}
		for w.off < end {
			before := w.off
			if err := w.value(sig[1:], depth+1); err != nil {
				return err
			}
			if w.off <= before {
				return errWire
			}
		}
		if w.off != end {
			return errWire
		}
		w.order.PutUint32(w.out[at:at+4], uint32(len(w.out)-start))
		return nil
	case '(', '{':
		for i := 1; i < len(sig)-1; {
			n := completeType(sig[i:], depth+1)
			if n == 0 {
				return errWire
			}
			if err := w.value(sig[i:i+n], depth+1); err != nil {
				return err
			}
			i += n
		}
		return nil
	}
	return errWire
}

// scrubFrame preserves the wire signature, including structs inside variants.
// Decoding into []any and inferring a new signature would turn those structs
// into arrays, corrupting messages such as NetworkManager's GetManagedObjects.
func scrubFrame(raw []byte, names []string, hostname string) ([]byte, error) {
	m, err := dbus.DecodeMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	sig, ok := m.Headers[dbus.FieldSignature].Value().(dbus.Signature)
	if !ok {
		return raw, nil
	}
	var order binary.ByteOrder = binary.LittleEndian
	if raw[0] == 'B' {
		order = binary.BigEndian
	}
	start := aligned(16+int(order.Uint32(raw[12:16])), 8)
	if start > len(raw) {
		return nil, errWire
	}
	w := wireCopy{in: raw, out: append([]byte(nil), raw[:start]...), off: start, order: order, names: names, hostname: hostname}
	s := sig.String()
	for i := 0; i < len(s); {
		n := completeType(s[i:], 0)
		if n == 0 {
			return nil, errWire
		}
		if err := w.value(s[i:i+n], 0); err != nil {
			return nil, err
		}
		i += n
	}
	if w.off != len(raw) {
		return nil, errWire
	}
	order.PutUint32(w.out[4:8], uint32(len(w.out)-start))
	return w.out, nil
}
