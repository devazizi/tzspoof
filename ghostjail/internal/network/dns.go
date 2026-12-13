package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xjasonlyu/tun2socks/v2/log"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
)

const (
	dnsTimeout     = 10 * time.Second
	udpDNSTimeout  = 2 * time.Second
	maxDNSResponse = 65535
)

// DefaultDoH are DNS-over-HTTPS endpoints with IP-literal hosts (their
// certificates carry IP SANs), so no bootstrap resolution is needed.
var DefaultDoH = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"}

// dialFunc dials a TCP destination from the host side (proxy or direct).
type dialFunc func(ctx context.Context, dst netip.AddrPort) (net.Conn, error)

type packetDialFunc func(dst netip.AddrPort) (net.PacketConn, error)

// Resolver answers UDP/TCP jail DNS using the configured upstream transports.
// Queries follow proxy routing and never use the host's system resolver.
type Resolver struct {
	urls      []string
	client    *http.Client
	dial      dialFunc
	dialUDP   packetDialFunc
	preferred atomic.Uint32 // last successful endpoint; avoid repeated waits on a failed primary
}

// ValidateDNS accepts DoH or UDP DNS endpoints with IP-literal hosts.
func ValidateDNS(u string) error {
	p, err := url.Parse(u)
	if err != nil {
		return fmt.Errorf("invalid DNS endpoint URL")
	}
	if p.Scheme != "https" && p.Scheme != "udp" {
		return fmt.Errorf("DNS URL must use https or udp")
	}
	if _, err := netip.ParseAddr(p.Hostname()); err != nil {
		return fmt.Errorf("DNS URL host must be an IP address (no bootstrap DNS)")
	}
	if p.User != nil || p.Fragment != "" {
		return fmt.Errorf("DNS URL must not contain credentials or a fragment")
	}
	if p.Port() != "" {
		port, err := strconv.ParseUint(p.Port(), 10, 16)
		if err != nil || port == 0 {
			return fmt.Errorf("DNS port must be between 1 and 65535")
		}
	}
	if p.Scheme == "udp" && (p.Path != "" || p.RawQuery != "" || p.ForceQuery) {
		return fmt.Errorf("UDP DNS URL must contain only an IP address and optional port")
	}
	return nil
}

// NewResolver tries urls in order, dialing through dial.
func NewResolver(urls []string, dial dialFunc, dialUDP packetDialFunc) *Resolver {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			ap, err := netip.ParseAddrPort(addr)
			if err != nil {
				return nil, err
			}
			return dial(ctx, ap)
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: dnsTimeout,
		Proxy:               nil, // never use host proxy env vars
	}
	return &Resolver{urls: append([]string(nil), urls...), dial: dial, dialUDP: dialUDP, client: &http.Client{Transport: tr, Timeout: dnsTimeout}}
}

// Exchange sends one DNS message and returns the response and the URL used.
func (r *Resolver) Exchange(ctx context.Context, query []byte) ([]byte, string, error) {
	lastErr := fmt.Errorf("no DNS endpoints configured")
	if len(r.urls) == 0 {
		return nil, "", lastErr
	}
	start := int(r.preferred.Load()) % len(r.urls)
	for i := range r.urls {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		index := (start + i) % len(r.urls)
		u := r.urls[index]
		// Reserve time for fallback endpoints. Previously the first stalled
		// endpoint could consume the entire shared deadline.
		budget := dnsTimeout
		if deadline, ok := ctx.Deadline(); ok {
			budget = time.Until(deadline) / time.Duration(len(r.urls)-i)
		}
		if strings.HasPrefix(u, "udp://") && budget > udpDNSTimeout {
			budget = udpDNSTimeout
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		if strings.HasPrefix(u, "udp://") {
			body, err := r.exchangeUDP(attempt, u, query)
			cancel()
			if err != nil {
				lastErr = err
				continue
			}
			if err := responseError(query, body); err != nil {
				lastErr = err
				continue
			}
			r.preferred.Store(uint32(index))
			return body, u, nil
		}
		req, err := http.NewRequestWithContext(attempt, http.MethodPost, u, bytes.NewReader(query))
		if err != nil {
			cancel()
			return nil, "", err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := r.client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSResponse+1))
		resp.Body.Close()
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
			continue
		}
		if err := responseError(query, body); err != nil {
			lastErr = err
			continue
		}
		r.preferred.Store(uint32(index))
		return body, u, nil
	}
	return nil, "", lastErr
}

func responseError(query, reply []byte) error {
	if len(reply) > maxDNSResponse || !matchingReply(query, reply) {
		return fmt.Errorf("invalid or mismatched DNS response")
	}
	var p dnsmessage.Parser
	h, _ := p.Start(reply)
	if h.Truncated {
		return fmt.Errorf("upstream returned a truncated DNS response")
	}
	for _, skip := range []func() error{p.SkipAllQuestions, p.SkipAllAnswers, p.SkipAllAuthorities, p.SkipAllAdditionals} {
		if err := skip(); err != nil {
			return fmt.Errorf("malformed DNS response: %w", err)
		}
	}
	// NXDOMAIN is a valid negative result, not a server failure. Retrying it
	// against a different resolver could override split-horizon DNS policy.
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return fmt.Errorf("upstream DNS failure: %s", h.RCode)
	}
	return nil
}

func matchingReply(query, reply []byte) bool {
	var q, r dnsmessage.Parser
	qh, err := q.Start(query)
	if err != nil || qh.Response {
		return false
	}
	rh, err := r.Start(reply)
	if err != nil || !rh.Response || rh.ID != qh.ID || rh.OpCode != qh.OpCode {
		return false
	}
	qs, err := q.AllQuestions()
	if err != nil {
		return false
	}
	rs, err := r.AllQuestions()
	if err != nil || len(qs) != len(rs) {
		return false
	}
	for i := range qs {
		if qs[i].Type != rs[i].Type || qs[i].Class != rs[i].Class || !strings.EqualFold(qs[i].Name.String(), rs[i].Name.String()) {
			return false
		}
	}
	return true
}

func (r *Resolver) exchangeUDP(ctx context.Context, endpoint string, query []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.dialUDP == nil {
		return nil, fmt.Errorf("UDP DNS transport is unavailable")
	}
	if err := ValidateDNS(endpoint); err != nil {
		return nil, err
	}
	u, _ := url.Parse(endpoint)
	port := uint64(53)
	if u.Port() != "" {
		port, _ = strconv.ParseUint(u.Port(), 10, 16)
	}
	dst := netip.AddrPortFrom(netip.MustParseAddr(u.Hostname()), uint16(port))
	pc, err := r.dialUDP(dst)
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := pc.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	addr := net.UDPAddrFromAddrPort(dst)
	if _, err := pc.WriteTo(query, addr); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSResponse)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		source, ok := from.(*net.UDPAddr)
		if !ok || source.AddrPort().Addr().Unmap() != dst.Addr().Unmap() || source.Port != int(dst.Port()) || !matchingReply(query, buf[:n]) {
			continue
		}
		var parser dnsmessage.Parser
		header, _ := parser.Start(buf[:n])
		if header.Truncated {
			return r.exchangeTCP(ctx, dst, query)
		}
		return buf[:n], nil
	}
}

// Truncated UDP answers are retried over TCP through the same routing policy.
func (r *Resolver) exchangeTCP(ctx context.Context, dst netip.AddrPort, query []byte) ([]byte, error) {
	if r.dial == nil {
		return nil, fmt.Errorf("TCP DNS transport is unavailable")
	}
	c, err := r.dial(ctx, dst)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := c.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	frame = append(frame, query...)
	if _, err := io.Copy(c, bytes.NewReader(frame)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, reply); err != nil {
		return nil, err
	}
	if !matchingReply(query, reply) {
		return nil, fmt.Errorf("invalid or mismatched TCP DNS response")
	}
	return reply, nil
}

func (r *Resolver) exchangeLogged(query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	resp, via, err := r.Exchange(ctx, query)
	if err != nil {
		log.Warnf("[DNS] %s: %v", describeQuery(query), err)
		// Return a DNS error over both TCP and UDP instead of closing TCP
		// with EOF or making UDP clients wait for a timeout.
		return failureReply(query)
	}
	log.Infof("[DNS] %s via %s", describeQuery(query), via)
	return resp, nil
}

func failureReply(query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true,
		OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	for _, q := range questions {
		if err := b.Question(q); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func describeQuery(q []byte) string {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return "unparsable"
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) == 0 {
		return "no-question"
	}
	return fmt.Sprintf("%s %s", qs[0].Name.String(), qs[0].Type)
}

// tcpConn serves DNS-over-TCP (2-byte length framing) for one jail connection.
func (r *Resolver) tcpConn() net.Conn {
	jailSide, ours := net.Pipe()
	go func() {
		defer ours.Close()
		var size [2]byte
		for {
			if _, err := io.ReadFull(ours, size[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(ours, query); err != nil {
				return
			}
			resp, err := r.exchangeLogged(query)
			if err != nil {
				return
			}
			out := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(out, uint16(len(resp)))
			copy(out[2:], resp)
			if _, err := ours.Write(out); err != nil {
				return
			}
		}
	}()
	return jailSide
}

// dnsPacketConn is a net.PacketConn whose writes are DNS queries and whose
// reads return the answers, appearing to come from the original server.
type dnsPacketConn struct {
	r    *Resolver
	from net.Addr

	replies  chan []byte
	closed   chan struct{}
	once     sync.Once
	mu       sync.Mutex
	deadline time.Time
}

func (r *Resolver) packetConn(m *M.Metadata) *dnsPacketConn {
	return &dnsPacketConn{
		r:       r,
		from:    net.UDPAddrFromAddrPort(netip.AddrPortFrom(m.DstIP, m.DstPort)),
		replies: make(chan []byte, 16),
		closed:  make(chan struct{}),
	}
}

func (c *dnsPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	query := append([]byte(nil), b...)
	go func() {
		resp, err := c.r.exchangeLogged(query)
		if err != nil {
			return
		}
		select {
		case c.replies <- resp:
		case <-c.closed:
		}
	}()
	return len(b), nil
}

func (c *dnsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case resp := <-c.replies:
		return copy(p, resp), c.from, nil
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *dnsPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *dnsPacketConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }

func (c *dnsPacketConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *dnsPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *dnsPacketConn) SetWriteDeadline(time.Time) error { return nil }

var _ net.PacketConn = (*dnsPacketConn)(nil)

// tcpMetadata builds tun2socks metadata for a host-side TCP dial.
func tcpMetadata(dst netip.AddrPort) *M.Metadata {
	return &M.Metadata{Network: M.TCP, DstIP: dst.Addr(), DstPort: dst.Port()}
}
