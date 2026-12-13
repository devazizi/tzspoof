package network

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xjasonlyu/tun2socks/v2/proxy"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
)

// fakeProxy records which path a dial took.
type fakeProxy struct{ name string }

func (f *fakeProxy) DialContext(context.Context, *M.Metadata) (net.Conn, error) {
	return nil, &net.OpError{Op: f.name}
}
func (f *fakeProxy) DialUDP(*M.Metadata) (net.PacketConn, error) {
	return nil, &net.OpError{Op: f.name}
}

var _ proxy.Proxy = (*fakeProxy)(nil)

func TestRouterPick(t *testing.T) {
	up, direct := &fakeProxy{"up"}, &fakeProxy{"direct"}
	bypass := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	r := NewRouter(up, direct, bypass, nil)
	cases := map[string]proxy.Proxy{
		"10.1.2.3": direct, "192.168.113.5": direct, "1.1.1.1": up, "172.16.0.1": up,
		"::ffff:10.0.0.1": direct, // v4-mapped addresses are unmapped first
	}
	for ip, want := range cases {
		if got := r.pick(netip.MustParseAddr(ip)); got != want {
			t.Errorf("pick(%s) = %v, want %v", ip, got.(*fakeProxy).name, want.(*fakeProxy).name)
		}
	}
	// Without DoH, :53 is routed like any other destination.
	if _, err := r.DialUDP(&M.Metadata{DstIP: netip.MustParseAddr("8.8.8.8"), DstPort: 53}); err.(*net.OpError).Op != "up" {
		t.Errorf("UDP :53 without DoH went %v", err)
	}
}

func TestValidateDNS(t *testing.T) {
	for _, endpoint := range []string{"https://1.1.1.1/dns-query", "udp://1.1.1.1:53", "udp://8.8.8.8", "udp://[2606:4700:4700::1111]:53"} {
		if err := ValidateDNS(endpoint); err != nil {
			t.Errorf("%s: %v", endpoint, err)
		}
	}
	for _, bad := range []string{"http://1.1.1.1/dns-query", "https://dns.google/dns-query", "1.1.1.1", "udp://dns.google:53", "udp://1.1.1.1:0", "udp://1.1.1.1:65536", "udp://1.1.1.1/path", "udp://1.1.1.1?x=y", "udp://user:placeholder@1.1.1.1:53"} {
		if ValidateDNS(bad) == nil {
			t.Errorf("ValidateDNS(%q) accepted", bad)
		}
	}
}

func TestUDPDNSUsesProxyRouting(t *testing.T) {
	for _, tc := range []struct{ endpoint, want string }{
		{"udp://1.1.1.1:53", "up"}, {"udp://10.1.2.3:53", "direct"},
	} {
		r := NewRouter(&fakeProxy{"up"}, &fakeProxy{"direct"}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, []string{tc.endpoint})
		_, _, err := r.dns.Exchange(context.Background(), query(t, "example.com."))
		var op *net.OpError
		if !errors.As(err, &op) || op.Op != tc.want {
			t.Fatalf("%s: expected %s, got %v", tc.endpoint, tc.want, err)
		}
	}
}

func query(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// newDoHServer echoes the query back with QR set, like a minimal resolver.
func newDoHServer(t *testing.T) (*httptest.Server, *Resolver) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		q, _ := io.ReadAll(r.Body)
		q[2] |= 0x80 // QR: response
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(q)
	}))
	t.Cleanup(srv.Close)
	res := NewResolver([]string{"https://192.0.2.1/unreachable", srv.URL + "/dns-query"},
		func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", dst.String())
		}, nil)
	tr := res.client.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	res.client.Timeout = 3 * time.Second
	return srv, res
}

func TestResolverFallsBackAndAnswers(t *testing.T) {
	srv, res := newDoHServer(t)
	q := query(t, "example.com.")
	resp, via, err := res.Exchange(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if via != srv.URL+"/dns-query" || resp[2]&0x80 == 0 || !bytes.Equal(resp[3:], q[3:]) {
		t.Errorf("via=%s resp=%x", via, resp)
	}
	if got := describeQuery(q); got != "example.com. TypeA" {
		t.Errorf("describeQuery = %q", got)
	}
}

func TestResolverUDPAndTCPFraming(t *testing.T) {
	_, res := newDoHServer(t)
	q := query(t, "a.test.")

	pc := res.packetConn(&M.Metadata{DstIP: netip.MustParseAddr("198.18.0.2"), DstPort: 53})
	defer pc.Close()
	if _, err := pc.WriteTo(q, nil); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 512)
	n, from, err := pc.ReadFrom(buf)
	if err != nil || from.String() != "198.18.0.2:53" || buf[2]&0x80 == 0 || n != len(q) {
		t.Fatalf("UDP: n=%d from=%v err=%v", n, from, err)
	}

	c := res.tcpConn()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	if _, err := c.Write(append(frame, q...)); err != nil {
		t.Fatal(err)
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, resp); err != nil || resp[2]&0x80 == 0 {
		t.Fatalf("TCP: resp=%x err=%v", resp, err)
	}
}

func TestPacketConnDeadline(t *testing.T) {
	_, res := newDoHServer(t)
	pc := res.packetConn(&M.Metadata{DstIP: netip.MustParseAddr("198.18.0.2"), DstPort: 53})
	defer pc.Close()
	_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := pc.ReadFrom(make([]byte, 10)); err == nil {
		t.Fatal("ReadFrom without a query returned no error")
	}
}

func TestResolverReservesFallbackBudget(t *testing.T) {
	srv, res := newDoHServer(t)
	tr := res.client.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr == "192.0.2.1:443" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, via, err := res.Exchange(ctx, query(t, "example.com.")); err != nil || via != srv.URL+"/dns-query" {
		t.Fatalf("fallback after stalled endpoint: via=%q, err=%v", via, err)
	}
}

func TestUDPFailureFallsBackToDoH(t *testing.T) {
	srv, res := newDoHServer(t)
	res.urls = []string{"udp://192.0.2.1:53", srv.URL + "/dns-query"}
	res.dialUDP = func(netip.AddrPort) (net.PacketConn, error) { return nil, errors.New("fixture: UDP unsupported") }
	if reply, via, err := res.Exchange(context.Background(), query(t, "example.com.")); err != nil || via != srv.URL+"/dns-query" || !matchingReply(query(t, "example.com."), reply) {
		t.Fatalf("UDP to DoH fallback failed: via=%q, err=%v", via, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDoHDNSFailurePromotesBackup(t *testing.T) {
	r := NewResolver([]string{"https://192.0.2.1/dns-query", "https://192.0.2.2/dns-query"}, nil, nil)
	var calls []string
	r.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls = append(calls, req.URL.Host)
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		body[2] |= 0x80
		if req.URL.Host == "192.0.2.1" {
			body[3] = (body[3] & 0xf0) | 2
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	for range 2 {
		if _, via, err := r.Exchange(context.Background(), query(t, "failover.invalid.")); err != nil || via != r.urls[1] {
			t.Fatalf("DoH failover: via=%q, err=%v", via, err)
		}
	}
	if want := []string{"192.0.2.1", "192.0.2.2", "192.0.2.2"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("unexpected upstream calls: %v", calls)
	}
}

func TestResolverFailureReturnsSERVFAIL(t *testing.T) {
	res := NewResolver([]string{"https://192.0.2.1/dns-query"}, func(context.Context, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("fixture: upstream unavailable")
	}, nil)
	q := query(t, "example.com.")
	check := func(reply []byte) {
		t.Helper()
		var p dnsmessage.Parser
		h, err := p.Start(reply)
		if err != nil || h.ID != 0x4242 || !h.Response || h.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("expected SERVFAIL, got %+v, %v", h, err)
		}
		qs, err := p.AllQuestions()
		if err != nil || len(qs) != 1 || qs[0].Name.String() != "example.com." {
			t.Fatalf("lost DNS question: %v, %v", qs, err)
		}
	}
	c := res.tcpConn()
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	if _, err := c.Write(append(frame, q...)); err != nil {
		t.Fatal(err)
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	check(reply)
	pc := res.packetConn(&M.Metadata{DstIP: netip.MustParseAddr("198.18.0.2"), DstPort: 53})
	defer pc.Close()
	pc.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := pc.WriteTo(q, nil); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	check(buf[:n])
}
