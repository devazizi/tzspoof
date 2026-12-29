package busproxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

func encode(t *testing.T, m *dbus.Message, order binary.ByteOrder) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := m.EncodeTo(&b, order); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func call(body ...any) *dbus.Message {
	return &dbus.Message{Type: dbus.TypeMethodCall, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldPath: dbus.MakeVariant(dbus.ObjectPath(timedatePath)), dbus.FieldMember: dbus.MakeVariant("Get"),
		dbus.FieldInterface: dbus.MakeVariant(properties), dbus.FieldDestination: dbus.MakeVariant(timedate),
		dbus.FieldSignature: dbus.MakeVariant(dbus.SignatureOf(body...)),
	}, Body: body}
}

func TestTimedateReplies(t *testing.T) {
	p := &Proxy{zone: "Asia/Tokyo"}
	m := call(timedate, "Timezone")
	r, ok := p.reply(m)
	if !ok || r.Body[0].(dbus.Variant).Value() != "Asia/Tokyo" {
		t.Fatalf("timezone reply: %+v", r)
	}
	m.Headers[dbus.FieldMember] = dbus.MakeVariant("SetTimezone")
	m.Headers[dbus.FieldInterface] = dbus.MakeVariant(timedate)
	r, ok = p.reply(m)
	if !ok || text(r, dbus.FieldErrorName) != driver+".Error.AccessDenied" {
		t.Fatalf("mutation was not denied: %+v", r)
	}
	m.Headers[dbus.FieldDestination] = dbus.MakeVariant("org.example.Unrelated")
	if _, ok := p.reply(m); ok {
		t.Fatal("intercepted unrelated service")
	}
}

func TestHostNetworkServicesAreDenied(t *testing.T) {
	for _, service := range []string{"org.freedesktop.resolve1", "org.freedesktop.NetworkManager"} {
		m := call("example.org")
		m.Headers[dbus.FieldDestination] = dbus.MakeVariant(service)
		if _, ok := (&Proxy{}).reply(m); ok {
			t.Fatalf("%s blocked in a session that shares the host network", service)
		}
		p := &Proxy{isolatedNet: true}
		if r, ok := p.reply(m); !ok || text(r, dbus.FieldErrorName) != driver+".Error.AccessDenied" {
			t.Fatalf("%s call was relayed: %+v", service, r)
		}
		lookup := call(service)
		lookup.Headers[dbus.FieldDestination] = dbus.MakeVariant(driver)
		if r, ok := p.reply(lookup); !ok || r.Type != dbus.TypeError {
			t.Fatalf("%s owner lookup was relayed: %+v", service, r)
		}
		if _, ok := p.reply(call(timedate, "Timezone")); ok {
			t.Fatal("timedate intercepted without a spoofed zone")
		}
	}
}

func TestScrubPreservesNestedVariantWireTypes(t *testing.T) {
	// NetworkManager returns nested maps, struct arrays, and empty arrays in variants.
	type address struct {
		Family uint32
		Name   string
		Extra  []byte
	}
	body := map[dbus.ObjectPath]map[string]map[string]dbus.Variant{
		"/org/example/host": {"org.example.Identity": {
			"Hostname":  dbus.MakeVariant("fixture-host.example.org"),
			"Addresses": dbus.MakeVariant([]address{{2, "fixture-host", []byte{1, 2}}, {3, "other", nil}}),
			"Empty":     dbus.MakeVariant([]address{}),
			"Untouched": dbus.MakeVariant("fixture-host-longer"),
		}},
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		m := call(body)
		raw, err := scrubFrame(encode(t, m, order), []string{"fixture-host"}, "build-01")
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := dbus.DecodeMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		got := decoded.Body[0].(map[dbus.ObjectPath]map[string]map[string]dbus.Variant)
		props := got["/org/example/host"]["org.example.Identity"]
		if props["Hostname"].Value() != "build-01.example.org" || props["Untouched"].Value() != "fixture-host-longer" {
			t.Fatal("hostname boundary replacement failed")
		}
		if props["Addresses"].Signature() != body["/org/example/host"]["org.example.Identity"]["Addresses"].Signature() {
			t.Fatal("struct variant signature changed")
		}
		var addresses []address
		if err := dbus.Store([]any{props["Addresses"].Value()}, &addresses); err != nil {
			t.Fatal(err)
		}
		if addresses[0].Name != "build-01" || addresses[1].Name != "other" {
			t.Fatalf("unexpected addresses: %+v", addresses)
		}
	}
}

func TestFramePreservesFDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bus")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	s.SetDeadline(time.Now().Add(5 * time.Second))
	f, err := os.CreateTemp(t.TempDir(), "fd")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("fixture"); err != nil {
		t.Fatal(err)
	}
	m := call(uint32(0))
	m.Headers[dbus.FieldUnixFDs] = dbus.MakeVariant(uint32(1))
	raw := encode(t, m, binary.LittleEndian)
	done := make(chan error, 1)
	go func() { done <- writeFrame(c, raw, []int{int(f.Fd())}) }()
	got, fds, err := readFrame(s)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFDs(fds)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, got) || len(fds) != 1 {
		t.Fatal("frame or FD count changed")
	}
	buf := make([]byte, 7)
	if n, err := unix.Pread(fds[0], buf, 0); err != nil || n != 7 || string(buf) != "fixture" {
		t.Fatalf("FD unusable: %q, %v", buf, err)
	}
}

// A bogus array length once made the decoder allocate about 100 GB, which is a
// fatal error in Go: 88 bytes from the jail ended the host-side process.
func TestHugeArrayLengthIsRejected(t *testing.T) {
	m := call(uint32(0xfffffff0), uint32(0))
	raw := encode(t, m, binary.LittleEndian)
	if !bytes.Contains(raw, []byte("\x02uu\x00")) {
		t.Fatal("fixture signature not found")
	}
	// Same body, but declared as one array of structs.
	m.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.ParseSignatureMust("a(y)"))
	m.Body = []any{[]struct{ B byte }{}}
	raw = encode(t, m, binary.LittleEndian)
	body := []byte{0xf0, 0xff, 0xff, 0xff, 0, 0, 0, 0}
	raw = append(raw[:len(raw)-int(binary.LittleEndian.Uint32(raw[4:8]))], body...)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(len(body)))
	if _, err := dbus.DecodeMessage(bytes.NewReader(raw)); err == nil {
		t.Fatal("decoded an array longer than its message")
	}
	if _, err := scrubFrame(raw, []string{"host"}, "box"); err == nil {
		t.Fatal("scrubbed an array longer than its message")
	}
}
