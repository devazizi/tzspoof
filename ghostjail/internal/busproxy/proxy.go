// Package busproxy filters a session's system bus without replacing the bus
// daemon. Authentication and unrelated traffic, including Unix FDs, are relayed.
package busproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/sabz/ghostjail/internal/identity"
)

const (
	SystemSocket = "/run/dbus/system_bus_socket"
	timedate     = "org.freedesktop.timedate1"
	timedatePath = "/org/freedesktop/timedate1"
	owner        = ":1.4242424"
	driver       = "org.freedesktop.DBus"
	properties   = driver + ".Properties"
	maxMessage   = 128 << 20
)

// networkServices act on the host network or describe it: resolved would look
// names up there, and the others report the host's interfaces and MAC addresses.
var networkServices = map[string]bool{
	"org.freedesktop.resolve1":       true,
	"org.freedesktop.NetworkManager": true,
	"org.freedesktop.network1":       true,
}

// Proxy belongs to one command session; Close closes all peers and removes
// the private socket directory. The listener stays in the host network namespace.
type Proxy struct {
	Path           string
	Names          []string
	zone, hostname string
	machineID      string
	isolatedNet    bool // refuse networkServices
	listener       *net.UnixListener
	mu             sync.Mutex
	peers          map[*net.UnixConn]bool
	closed         bool
	wg             sync.WaitGroup
	serial         atomic.Uint32
}

// New creates a private proxy socket. Missing system buses are optional;
// other setup errors are returned so callers can report degraded spoofing.
func New(zone, hostname, machineID string, isolatedNet bool) (*Proxy, error) {
	if _, err := os.Stat(SystemSocket); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "ghostjail-bus-")
	if err != nil {
		return nil, err
	}
	p := &Proxy{Path: filepath.Join(dir, "bus"), zone: zone, hostname: hostname, machineID: machineID, isolatedNet: isolatedNet, peers: make(map[*net.UnixConn]bool)}
	if hostname != "" {
		p.Names = Hostnames()
	}
	p.listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: p.Path, Net: "unix"})
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

// Hostnames collects only host identity strings, never bus credentials.
func Hostnames() []string {
	var names []string
	if h, err := os.Hostname(); err == nil {
		names = append(names, h)
	}
	if b, err := os.ReadFile("/etc/hostname"); err == nil {
		names = append(names, strings.TrimSpace(string(b)))
	}
	c, err := dbus.Dial("unix:path=" + SystemSocket)
	if err != nil {
		return names
	}
	defer c.Close()
	if err = c.Auth(nil); err != nil {
		return names
	}
	if err = c.Hello(); err != nil {
		return names
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var props map[string]dbus.Variant
	err = c.Object("org.freedesktop.hostname1", "/org/freedesktop/hostname1").CallWithContext(ctx, properties+".GetAll", 0, "org.freedesktop.hostname1").Store(&props)
	if err == nil {
		for _, key := range []string{"Hostname", "StaticHostname", "PrettyHostname"} {
			if s, ok := props[key].Value().(string); ok && s != "" {
				names = append(names, s)
			}
		}
	}
	return names
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	limit := make(chan struct{}, 128)
	for {
		c, err := p.listener.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case limit <- struct{}{}:
		default:
			c.Close()
			continue
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			c.Close()
			return
		}
		p.peers[c] = true
		p.wg.Add(1)
		p.mu.Unlock()
		go func() {
			defer p.wg.Done()
			defer func() { <-limit; c.Close(); p.mu.Lock(); delete(p.peers, c); p.mu.Unlock() }()
			p.handle(c)
		}()
	}
}

func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	p.listener.Close()
	for c := range p.peers {
		c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	return os.RemoveAll(filepath.Dir(p.Path))
}

func authLine(c *net.UnixConn) ([]byte, error) {
	var line []byte
	for len(line) < 16384 {
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return nil, err
		}
		line = append(line, b[0])
		if bytes.HasSuffix(line, []byte("\r\n")) {
			return line, nil
		}
	}
	return nil, errors.New("D-Bus authentication line too long")
}

func authenticate(c, u *net.UnixConn) error {
	deadline := time.Now().Add(10 * time.Second)
	c.SetDeadline(deadline)
	u.SetDeadline(deadline)
	defer c.SetDeadline(time.Time{})
	defer u.SetDeadline(time.Time{})
	var nul [1]byte
	if _, err := io.ReadFull(c, nul[:]); err != nil {
		return err
	}
	if nul[0] != 0 {
		return errors.New("missing D-Bus authentication NUL")
	}
	if _, err := u.Write(nul[:]); err != nil {
		return err
	}
	for {
		line, err := authLine(c)
		if err != nil {
			return err
		}
		if _, err = u.Write(line); err != nil {
			return err
		}
		if string(line) == "BEGIN\r\n" {
			return nil
		}
		answer, err := authLine(u)
		if err != nil {
			return err
		}
		if _, err = c.Write(answer); err != nil {
			return err
		}
	}
}

// readFrame reads exactly one message, collecting ancillary FDs even when
// the fixed header or body arrives in multiple recvmsg calls.
func readFrame(c *net.UnixConn) (raw []byte, fds []int, err error) {
	defer func() {
		if err != nil {
			closeFDs(fds)
			fds = nil
		}
	}()
	read := func(b []byte) error {
		for len(b) > 0 {
			oob := make([]byte, unix.CmsgSpace(256*4))
			n, o, flags, _, e := c.ReadMsgUnix(b, oob)
			if e != nil {
				return e
			}
			msgs, e := unix.ParseSocketControlMessage(oob[:o])
			if e != nil {
				return e
			}
			for _, msg := range msgs {
				if msg.Header.Level == unix.SOL_SOCKET && msg.Header.Type == unix.SCM_RIGHTS {
					got, e := unix.ParseUnixRights(&msg)
					if e != nil {
						return e
					}
					for _, fd := range got {
						unix.CloseOnExec(fd)
					}
					fds = append(fds, got...)
				}
			}
			if flags&unix.MSG_CTRUNC != 0 || len(fds) > 256 {
				return errors.New("too many D-Bus FDs")
			}
			if n == 0 {
				return io.EOF
			}
			b = b[n:]
		}
		return nil
	}
	raw = make([]byte, 16)
	if err = read(raw); err != nil {
		return
	}
	var order binary.ByteOrder = binary.LittleEndian
	if raw[0] == 'B' {
		order = binary.BigEndian
	} else if raw[0] != 'l' {
		err = errors.New("invalid D-Bus byte order")
		return
	}
	total := (uint64(order.Uint32(raw[12:16])) + 16 + 7) &^ 7
	total += uint64(order.Uint32(raw[4:8]))
	if raw[3] != 1 || total > maxMessage {
		err = errors.New("invalid D-Bus frame length/version")
		return
	}
	raw = append(raw, make([]byte, int(total)-16)...)
	err = read(raw[16:])
	return
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		unix.Close(fd)
	}
}

func writeFrame(c *net.UnixConn, raw []byte, fds []int) error {
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	n, _, err := c.WriteMsgUnix(raw, oob, nil)
	if err != nil {
		return err
	}
	for n < len(raw) {
		w, err := c.Write(raw[n:])
		if err != nil {
			return err
		}
		if w == 0 {
			return io.ErrShortWrite
		}
		n += w
	}
	return nil
}

func text(m *dbus.Message, f dbus.HeaderField) string {
	s, _ := m.Headers[f].Value().(string)
	return s
}

func (p *Proxy) handle(c *net.UnixConn) {
	u, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: SystemSocket, Net: "unix"})
	if err != nil {
		return
	}
	defer u.Close()
	if authenticate(c, u) != nil {
		return
	}
	var writes sync.Mutex // replies and upstream messages share the client socket
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.Close()
		defer u.Close()
		for {
			raw, fds, err := readFrame(u)
			if err != nil {
				return
			}
			m, err := dbus.DecodeMessage(bytes.NewReader(raw))
			if err == nil && m.Type == dbus.TypeSignal && m.Headers[dbus.FieldPath].Value() == dbus.ObjectPath(timedatePath) && p.zone != "" {
				closeFDs(fds)
				continue
			}
			if err == nil && p.hostname != "" {
				if rewritten, err := scrubFrame(raw, p.Names, p.hostname); err == nil {
					raw = rewritten
				}
			}
			writes.Lock()
			err = writeFrame(c, raw, fds)
			writes.Unlock()
			closeFDs(fds)
			if err != nil {
				return
			}
		}
	}()
	defer func() { c.Close(); u.Close(); <-done }()
	for {
		raw, fds, err := readFrame(c)
		if err != nil {
			return
		}
		m, err := dbus.DecodeMessage(bytes.NewReader(raw))
		if err == nil {
			if reply, handled := p.reply(m); handled {
				closeFDs(fds)
				if m.Flags&dbus.FlagNoReplyExpected != 0 {
					continue
				}
				var b bytes.Buffer
				if err := reply.EncodeTo(&b, binary.LittleEndian); err != nil {
					return
				}
				binary.LittleEndian.PutUint32(b.Bytes()[8:12], p.serial.Add(1))
				writes.Lock()
				err = writeFrame(c, b.Bytes(), nil)
				writes.Unlock()
				if err != nil {
					return
				}
				continue
			}
		}
		err = writeFrame(u, raw, fds)
		closeFDs(fds)
		if err != nil {
			return
		}
	}
}

func (p *Proxy) reply(m *dbus.Message) (*dbus.Message, bool) {
	if m.Type != dbus.TypeMethodCall {
		return nil, false
	}
	dest, member, iface := text(m, dbus.FieldDestination), text(m, dbus.FieldMember), text(m, dbus.FieldInterface)
	sender := owner
	var body []any
	errName, errText := "", ""
	arg := func(i int) string {
		if i < len(m.Body) {
			s, _ := m.Body[i].(string)
			return s
		}
		return ""
	}
	switch {
	case p.isolatedNet && (networkServices[dest] || dest == driver && networkServices[arg(0)]):
		sender = driver
		errName, errText = "AccessDenied", "Access denied: host network services are not available in this session"
	case p.zone == "":
		return nil, false
	case dest == driver && arg(0) == timedate:
		sender = driver
		switch member {
		case "GetNameOwner":
			body = []any{owner}
		case "NameHasOwner":
			body = []any{true}
		case "StartServiceByName":
			body = []any{uint32(2)}
		default:
			return nil, false
		}
	case dest == timedate || dest == owner:
		switch {
		case iface == properties || iface == "" && (member == "Get" || member == "GetAll" || member == "Set"):
			if arg(0) != "" && arg(0) != timedate {
				errName, errText = "UnknownInterface", "Unknown interface"
				break
			}
			switch member {
			case "Get":
				v, ok := p.props()[arg(1)]
				if !ok {
					errName, errText = "UnknownProperty", "Unknown property"
				} else {
					body = []any{v}
				}
			case "GetAll":
				body = []any{p.props()}
			case "Set":
				errName, errText = "PropertyReadOnly", "Property is read-only"
			default:
				errName, errText = "UnknownMethod", "Unknown method"
			}
		case member == "Introspect" && (iface == "" || iface == driver+".Introspectable"):
			body = []any{introspection}
		case member == "Ping" && (iface == "" || iface == driver+".Peer"):
		case member == "GetMachineId" && (iface == "" || iface == driver+".Peer"):
			id := p.machineID
			if id == "" {
				raw, _ := os.ReadFile("/etc/machine-id")
				id = strings.TrimSpace(string(raw))
			}
			body = []any{id}
		case iface == timedate || iface == "":
			switch member {
			case "ListTimezones":
				body = []any{identity.ListZones("")}
			case "SetTime", "SetTimezone", "SetLocalRTC", "SetNTP":
				errName, errText = "AccessDenied", "Access denied: changing time settings is not permitted in this session"
			default:
				errName, errText = "UnknownMethod", "Unknown method"
			}
		default:
			errName, errText = "UnknownMethod", "Unknown method"
		}
	default:
		return nil, false
	}
	r := &dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(m.Serial()), dbus.FieldSender: dbus.MakeVariant(sender),
	}}
	if errName != "" {
		r.Type = dbus.TypeError
		r.Headers[dbus.FieldErrorName] = dbus.MakeVariant(driver + ".Error." + errName)
		body = []any{errText}
	}
	if name := text(m, dbus.FieldSender); name != "" {
		r.Headers[dbus.FieldDestination] = dbus.MakeVariant(name)
	}
	r.Body = body
	if len(body) > 0 {
		r.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(body...))
	}
	return r, true
}

func (p *Proxy) props() map[string]dbus.Variant {
	localRTC := false
	if b, err := os.ReadFile("/etc/adjtime"); err == nil {
		lines := strings.Split(string(b), "\n")
		localRTC = len(lines) > 2 && strings.TrimSpace(lines[2]) == "LOCAL"
	}
	now := uint64(time.Now().UnixMicro())
	return map[string]dbus.Variant{"Timezone": dbus.MakeVariant(p.zone), "LocalRTC": dbus.MakeVariant(localRTC),
		"CanNTP": dbus.MakeVariant(true), "NTP": dbus.MakeVariant(true), "NTPSynchronized": dbus.MakeVariant(true),
		"TimeUSec": dbus.MakeVariant(now), "RTCTimeUSec": dbus.MakeVariant(now)}
}

var introspection = func() string {
	x := `<node><interface name="org.freedesktop.timedate1">`
	for _, prop := range []struct{ name, sig string }{{"Timezone", "s"}, {"LocalRTC", "b"}, {"CanNTP", "b"}, {"NTP", "b"}, {"NTPSynchronized", "b"}, {"TimeUSec", "t"}, {"RTCTimeUSec", "t"}} {
		x += fmt.Sprintf(`<property name="%s" type="%s" access="read"/>`, prop.name, prop.sig)
	}
	return x + `<method name="ListTimezones"><arg type="as" direction="out"/></method></interface><interface name="org.freedesktop.DBus.Properties"><method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method><method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method></interface></node>`
}()
