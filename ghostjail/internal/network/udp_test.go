package network

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Test both jail-facing protocols against a local UDP upstream. A truncated
// UDP reply must use TCP to that same server, without changing routing.
func TestUDPResolver(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		t.Run(map[bool]string{false: "udp", true: "tcp-fallback"}[truncated], func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			endpoint := listener.Addr().String()
			pc, err := net.ListenPacket("udp", endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			var tcpCalls atomic.Int32
			go func() {
				for {
					c, err := listener.Accept()
					if err != nil {
						return
					}
					func() {
						defer c.Close()
						c.SetDeadline(time.Now().Add(2 * time.Second))
						var size [2]byte
						if _, err := io.ReadFull(c, size[:]); err != nil {
							return
						}
						q := make([]byte, binary.BigEndian.Uint16(size[:]))
						if _, err := io.ReadFull(c, q); err != nil {
							return
						}
						tcpCalls.Add(1)
						q[2] |= 0x80
						frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
						c.Write(append(frame, q...))
					}()
				}
			}()
			go func() {
				buf := make([]byte, 4096)
				for {
					n, addr, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					if n < 12 {
						continue
					}
					q := append([]byte(nil), buf[:n]...)
					q[2] |= 0x80
					// An unrelated transaction must be ignored, even from the right server.
					wrong := append([]byte(nil), q...)
					wrong[0] ^= 1
					pc.WriteTo(wrong, addr)
					if truncated {
						q[2] |= 2
					}
					pc.WriteTo(q, addr)
				}
			}()
			r := NewResolver([]string{"udp://" + endpoint}, func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", dst.String())
			}, func(netip.AddrPort) (net.PacketConn, error) { return net.ListenPacket("udp", "127.0.0.1:0") })
			q := query(t, "fast-dns.invalid.")
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			reply, via, err := r.Exchange(ctx, q)
			if err != nil || via != "udp://"+endpoint || !matchingReply(q, reply) || reply[2]&2 != 0 {
				t.Fatalf("UDP exchange failed: via=%q, err=%v", via, err)
			}
			c := r.tcpConn()
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
			if _, err := c.Write(append(frame, q...)); err != nil {
				t.Fatal(err)
			}
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err != nil {
				t.Fatal(err)
			}
			answer := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(c, answer); err != nil {
				t.Fatal(err)
			}
			if !matchingReply(q, answer) {
				t.Fatal("jail TCP client got an invalid reply")
			}
			if truncated && tcpCalls.Load() != 2 {
				t.Fatalf("expected two TCP fallbacks, got %d", tcpCalls.Load())
			}
			if !truncated && tcpCalls.Load() != 0 {
				t.Fatal("UDP answer unexpectedly used TCP")
			}
		})
	}
}

type udpDNSFixture struct {
	url   string
	code  atomic.Int32 // -1: timeout; -2: invalid header; -3: missing answer; otherwise a DNS RCODE
	calls atomic.Int32
}

func newUDPDNSFixture(t *testing.T, code int32) *udpDNSFixture {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	f := &udpDNSFixture{url: "udp://" + pc.LocalAddr().String()}
	f.code.Store(code)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			f.calls.Add(1)
			code := f.code.Load()
			if code == -1 {
				continue
			}
			if code == -2 {
				pc.WriteTo([]byte("invalid DNS reply"), addr)
				continue
			}
			if n < 12 {
				continue
			}
			answer := append([]byte(nil), buf[:n]...)
			answer[2] |= 0x80
			if code == -3 {
				answer[7] = 1 // claim one answer without including its resource record
			} else {
				answer[3] = (answer[3] & 0xf0) | byte(code)
			}
			pc.WriteTo(answer, addr)
		}
	}()
	return f
}

func fixtureResolver(urls ...string) *Resolver {
	return NewResolver(urls, nil, func(netip.AddrPort) (net.PacketConn, error) { return net.ListenPacket("udp", "127.0.0.1:0") })
}

func TestUDPFailoverPrefersLastSuccessfulServer(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int32
	}{
		{"timeout", -1}, {"malformed", -2}, {"missing-answer", -3}, {"servfail", 2}, {"refused", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := newUDPDNSFixture(t, tc.code)
			backup := newUDPDNSFixture(t, 0)
			r := fixtureResolver(primary.url, backup.url)
			q := query(t, "failover.invalid.")
			for range 2 {
				ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				reply, via, err := r.Exchange(ctx, q)
				cancel()
				if err != nil || via != backup.url || !matchingReply(q, reply) {
					t.Fatalf("failover: via=%q, err=%v", via, err)
				}
			}
			if primary.calls.Load() != 1 || backup.calls.Load() != 2 {
				t.Fatalf("failed primary retried: primary=%d backup=%d", primary.calls.Load(), backup.calls.Load())
			}
		})
	}
}

func TestConcurrentUDPFailover(t *testing.T) {
	primary := newUDPDNSFixture(t, 2)
	backup := newUDPDNSFixture(t, 0)
	r := fixtureResolver(primary.url, backup.url)
	q := query(t, "failover.invalid.")
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, via, err := r.Exchange(ctx, q); err != nil || via != backup.url {
				t.Errorf("concurrent failover: via=%q, err=%v", via, err)
			}
		}()
	}
	wg.Wait()
	if backup.calls.Load() != 16 {
		t.Fatalf("backup served %d queries, want 16", backup.calls.Load())
	}
}

func TestUDPFailoverRecovery(t *testing.T) {
	primary := newUDPDNSFixture(t, 2)
	backup := newUDPDNSFixture(t, 0)
	third := newUDPDNSFixture(t, 0)
	r := fixtureResolver(primary.url, backup.url, third.url)
	q := query(t, "failover.invalid.")
	check := func(want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, via, err := r.Exchange(ctx, q); err != nil || via != want {
			t.Fatalf("expected %q, got %q, %v", want, via, err)
		}
	}
	check(backup.url)
	backup.code.Store(2)
	check(third.url)
	primary.code.Store(0)
	third.code.Store(2)
	check(primary.url) // wrap around to the recovered original server
	check(primary.url)
}

func TestUDPNXDOMAINDoesNotFailOver(t *testing.T) {
	primary := newUDPDNSFixture(t, 3)
	backup := newUDPDNSFixture(t, 0)
	r := fixtureResolver(primary.url, backup.url)
	q := query(t, "missing.invalid.")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reply, via, err := r.Exchange(ctx, q)
	if err != nil || via != primary.url {
		t.Fatalf("negative response: via=%q, err=%v", via, err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || h.RCode != dnsmessage.RCodeNameError || backup.calls.Load() != 0 {
		t.Fatal("NXDOMAIN was overridden by a backup")
	}
}

func TestUDPAllServersFail(t *testing.T) {
	primary := newUDPDNSFixture(t, 2)
	backup := newUDPDNSFixture(t, 5)
	r := fixtureResolver(primary.url, backup.url)
	q := query(t, "failover.invalid.")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, _, err := r.Exchange(ctx, q); err == nil {
		t.Fatal("all upstream failures accepted as success")
	}
	reply, err := r.exchangeLogged(q)
	if err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || h.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("missing downstream SERVFAIL")
	}
}

func TestUDPSessionEndsWhenIdleButNotBeforeItsAnswer(t *testing.T) {
	t.Parallel()
	// The answer takes longer than the idle timeout: two servers fail first.
	silent := newUDPDNSFixture(t, -1)
	c := udpClient(t, fixtureResolver(silent.url, silent.url, newUDPDNSFixture(t, 0).url))
	udpLookup(t, c, query(t, "slow.invalid."))
	start := time.Now()
	_ = c.SetDeadline(start.Add(3 * dnsIdleTimeout))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle session was not closed: %v", err)
	}
	if d := time.Since(start); d > 2*dnsIdleTimeout {
		t.Fatalf("idle session lived for %v", d)
	}
}

func TestLargeUDPAnswerIsTruncated(t *testing.T) {
	large := func(q []byte) []byte {
		var p dnsmessage.Parser
		h, _ := p.Start(q)
		qs, _ := p.AllQuestions()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(qs[0])
		_ = b.StartAnswers()
		for i := range 50 { // about 830 bytes
			_ = b.AResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(i)}})
		}
		msg, _ := b.Finish()
		return msg
	}
	url, _ := newMockUDPServer(t, large)
	for _, tc := range []struct {
		name      string
		query     []byte
		truncated bool
	}{
		{"no EDNS accepts 512 bytes", buildQuery(t, 7, "large.invalid.", dnsmessage.TypeA), true},
		{"EDNS accepts 1232 bytes", buildQueryWithOPT(t, 8, "large.invalid.", false), false},
	} {
		reply := udpLookup(t, udpClient(t, fixtureResolver(url)), tc.query)
		var p dnsmessage.Parser
		h, err := p.Start(reply)
		if err != nil || h.Truncated != tc.truncated || h.ID != uint16(tc.query[1]) || tc.truncated && len(reply) > 512 {
			t.Errorf("%s: header=%+v size=%d err=%v", tc.name, h, len(reply), err)
		}
		if !matchingReply(tc.query, reply) {
			t.Errorf("%s: question lost", tc.name)
		}
	}
	// A truncated answer to an EDNS client has to carry an OPT record too.
	q := buildQueryWithOPT(t, 9, "large.invalid.", true)
	small := fitUDP(q, append(large(q), make([]byte, 1232)...))
	var p dnsmessage.Parser
	h, err := p.Start(small)
	_ = p.SkipAllQuestions()
	opt, optErr := parseOPT(&p)
	if err != nil || optErr != nil || !h.Truncated || opt == nil || !opt.DNSSECAllowed() {
		t.Fatalf("EDNS truncation: header=%+v opt=%v err=%v/%v", h, opt, err, optErr)
	}
}
