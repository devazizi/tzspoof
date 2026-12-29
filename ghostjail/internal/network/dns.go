package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
	maxDNSCache    = 1024
	maxDNSCacheTTL = 10 * time.Minute
	dnsTypeSOA     = 6
	dnsTypeOPT     = 41

	maxDNSQuery    = 4096            // UDP queries from the jail
	maxDNSInFlight = 256             // concurrent UDP queries from the jail
	dnsIdleTimeout = 2 * time.Second // UDP client sockets without a pending query
)

type dnsCacheKey struct {
	name     string
	qtype    dnsmessage.Type
	qclass   dnsmessage.Class
	rd       bool
	edns     bool // an OPT record may only answer a query that has one
	dnssecOK bool
}

type dnsCacheEntry struct {
	reply      []byte
	via        string
	storedAt   time.Time
	expiresAt  time.Time
	ttlOffsets []int
}

type dnsCache struct {
	mu      sync.RWMutex
	entries map[dnsCacheKey]dnsCacheEntry
	pending map[dnsCacheKey]chan struct{} // closed when the first lookup of a key ends
	now     func() time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{
		entries: make(map[dnsCacheKey]dnsCacheEntry),
		pending: make(map[dnsCacheKey]chan struct{}),
		now:     time.Now,
	}
}

// begin registers a lookup for key. It returns nil to the first caller, which
// must call end, and a channel to wait on to everyone else.
func (c *dnsCache) begin(key dnsCacheKey) <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if done, ok := c.pending[key]; ok {
		return done
	}
	c.pending[key] = make(chan struct{})
	return nil
}

func (c *dnsCache) end(key dnsCacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	close(c.pending[key])
	delete(c.pending, key)
}

func (c *dnsCache) get(key dnsCacheKey, query []byte) ([]byte, string, bool) {
	now := c.now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) || len(query) < 2 || len(entry.reply) < 2 {
		return nil, "", false
	}
	elapsed := uint32(0)
	if d := now.Sub(entry.storedAt); d > 0 {
		elapsed = uint32(d / time.Second)
	}
	out := append([]byte(nil), entry.reply...)
	out[0], out[1] = query[0], query[1]
	for _, off := range entry.ttlOffsets {
		ttl := binary.BigEndian.Uint32(out[off : off+4])
		if ttl <= elapsed {
			ttl = 0
		} else {
			ttl -= elapsed
		}
		binary.BigEndian.PutUint32(out[off:off+4], ttl)
	}
	return out, entry.via + " (cached)", true
}

func (c *dnsCache) put(key dnsCacheKey, reply []byte, via string) {
	ttl, offsets, ok := parseCacheMeta(reply)
	if !ok || ttl == 0 {
		return
	}
	lifetime := time.Duration(ttl) * time.Second
	if lifetime > maxDNSCacheTTL {
		lifetime = maxDNSCacheTTL
	}
	now := c.now()
	entry := dnsCacheEntry{
		reply:      append([]byte(nil), reply...),
		via:        via,
		storedAt:   now,
		expiresAt:  now.Add(lifetime),
		ttlOffsets: offsets,
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= maxDNSCache {
		for k, v := range c.entries {
			if !now.Before(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxDNSCache {
			var oldestKey dnsCacheKey
			var oldestExp time.Time
			first := true
			for k, v := range c.entries {
				if first || v.expiresAt.Before(oldestExp) {
					oldestKey, oldestExp, first = k, v.expiresAt, false
				}
			}
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = entry
}

func parseCacheKey(query []byte) (dnsCacheKey, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response || h.OpCode != 0 || h.CheckingDisabled || h.Truncated {
		return dnsCacheKey{}, false
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return dnsCacheKey{}, false
	}
	opt, err := parseOPT(&p)
	if err != nil || opt != nil && opt.Length > 0 {
		return dnsCacheKey{}, false // options (client subnet, cookies) belong to one client
	}
	return dnsCacheKey{
		name:     strings.ToLower(qs[0].Name.String()),
		qtype:    qs[0].Type,
		qclass:   qs[0].Class,
		rd:       h.RecursionDesired,
		edns:     opt != nil,
		dnssecOK: opt != nil && opt.DNSSECAllowed(),
	}, true
}

// parseOPT returns the EDNS header of a message whose questions p has already
// passed, or nil if it has none.
func parseOPT(p *dnsmessage.Parser) (*dnsmessage.ResourceHeader, error) {
	if err := p.SkipAllAnswers(); err != nil {
		return nil, err
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return nil, err
	}
	for {
		h, err := p.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			return nil, nil
		}
		if err != nil || h.Type == dnsmessage.TypeOPT {
			return &h, err
		}
		if err := p.SkipAdditional(); err != nil {
			return nil, err
		}
	}
}

func skipDNSName(msg []byte, off int) (int, bool) {
	for range len(msg) + 1 {
		if off >= len(msg) {
			return 0, false
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		off += 1 + l
		if off > len(msg) {
			return 0, false
		}
	}
	return 0, false
}

// parseCacheMeta returns the RFC 2308 cache TTL in seconds and byte offsets of
// every non-OPT TTL field so cached replies can decrement TTLs without
// re-encoding wire compression or unknown resource records.
func parseCacheMeta(msg []byte) (uint32, []int, bool) {
	if len(msg) < 12 {
		return 0, nil, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 || flags&0x0200 != 0 {
		return 0, nil, false
	}
	rcode := dnsmessage.RCode(flags & 0x000F)
	if rcode != dnsmessage.RCodeSuccess && rcode != dnsmessage.RCodeNameError {
		return 0, nil, false
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))

	off := 12
	for range qdCount {
		next, ok := skipDNSName(msg, off)
		if !ok || next+4 > len(msg) {
			return 0, nil, false
		}
		off = next + 4
	}

	var offsets []int
	var hasAnswerTTL, hasSOA bool
	var minAnswerTTL, soaTTL uint32

	walkSection := func(count int, section int) bool {
		for range count {
			next, ok := skipDNSName(msg, off)
			if !ok || next+10 > len(msg) {
				return false
			}
			rtype := binary.BigEndian.Uint16(msg[next : next+2])
			ttlOff := next + 4
			ttl := binary.BigEndian.Uint32(msg[ttlOff : ttlOff+4])
			rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
			rdata := next + 10
			if rdata+rdlen > len(msg) {
				return false
			}
			// OPT pseudo-records store flags/extended RCODE in the TTL bytes.
			if rtype != dnsTypeOPT {
				offsets = append(offsets, ttlOff)
				if section == 0 {
					if !hasAnswerTTL || ttl < minAnswerTTL {
						minAnswerTTL = ttl
						hasAnswerTTL = true
					}
				} else if section == 1 && rtype == dnsTypeSOA {
					r1, ok1 := skipDNSName(msg, rdata)
					r2, ok2 := skipDNSName(msg, r1)
					if ok1 && ok2 && r2+20 <= rdata+rdlen {
						negTTL := min(ttl, binary.BigEndian.Uint32(msg[r2+16:r2+20]))
						if !hasSOA || negTTL < soaTTL {
							soaTTL = negTTL
							hasSOA = true
						}
					}
				}
			}
			off = rdata + rdlen
		}
		return true
	}

	if !walkSection(anCount, 0) || !walkSection(nsCount, 1) || !walkSection(arCount, 2) {
		return 0, nil, false
	}
	if rcode == dnsmessage.RCodeSuccess && hasAnswerTTL {
		return minAnswerTTL, offsets, true
	}
	if (rcode == dnsmessage.RCodeNameError || (rcode == dnsmessage.RCodeSuccess && anCount == 0)) && hasSOA {
		return soaTTL, offsets, true
	}
	return 0, nil, false
}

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
	cache     *dnsCache
	inFlight  chan struct{} // limits concurrent UDP queries from the jail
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
	return &Resolver{urls: append([]string(nil), urls...), dial: dial, dialUDP: dialUDP, client: &http.Client{Transport: tr, Timeout: dnsTimeout}, cache: newDNSCache(), inFlight: make(chan struct{}, maxDNSInFlight)}
}

// Exchange answers one DNS message from the cache or an upstream and returns
// the response and the URL used. Concurrent identical lookups wait for the
// first one instead of repeating it.
func (r *Resolver) Exchange(ctx context.Context, query []byte) ([]byte, string, error) {
	key, cacheable := parseCacheKey(query)
	if !cacheable {
		return r.exchangeUpstream(ctx, query)
	}
	if reply, via, ok := r.cache.get(key, query); ok {
		return reply, via, nil
	}
	if done := r.cache.begin(key); done == nil {
		defer r.cache.end(key)
	} else {
		select {
		case <-done:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
		// Uncacheable answers and failures are not shared: ask upstream.
		if reply, via, ok := r.cache.get(key, query); ok {
			return reply, via, nil
		}
	}
	reply, via, err := r.exchangeUpstream(ctx, query)
	if err == nil {
		r.cache.put(key, reply, via)
	}
	return reply, via, err
}

func (r *Resolver) exchangeUpstream(ctx context.Context, query []byte) ([]byte, string, error) {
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

// serveUDP answers the queries of one jail UDP socket until it falls idle. A
// later query from the same socket simply starts a new session.
func (r *Resolver) serveUDP(c net.Conn) {
	defer c.Close()
	var pending atomic.Int32
	buf := make([]byte, maxDNSQuery)
	for {
		_ = c.SetReadDeadline(time.Now().Add(dnsIdleTimeout))
		n, err := c.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && pending.Load() > 0 {
				continue // closing now would lose the answer
			}
			return
		}
		select {
		case r.inFlight <- struct{}{}:
		default:
			continue // overloaded: drop the query like any UDP server, clients retry
		}
		pending.Add(1)
		query := bytes.Clone(buf[:n])
		go func() {
			defer func() { <-r.inFlight; pending.Add(-1) }()
			if reply, err := r.exchangeLogged(query); err == nil {
				_, _ = c.Write(fitUDP(query, reply))
			}
		}()
	}
}

// fitUDP returns reply unless it exceeds the size the client accepts over UDP.
// It then returns an empty truncated answer, which makes the client use TCP.
func fitUDP(query, reply []byte) []byte {
	var q, a dnsmessage.Parser
	if _, err := q.Start(query); err != nil {
		return reply
	}
	if err := q.SkipAllQuestions(); err != nil {
		return reply
	}
	opt, err := parseOPT(&q)
	if err != nil {
		return reply
	}
	limit := 512 // RFC 1035, and the minimum for EDNS sizes in RFC 6891
	if opt != nil {
		limit = max(limit, int(opt.Class))
	}
	if len(reply) <= limit {
		return reply
	}
	h, err := a.Start(reply)
	if err != nil {
		return reply
	}
	questions, err := a.AllQuestions()
	if err != nil {
		return reply
	}
	h.Truncated = true
	b := dnsmessage.NewBuilder(nil, h)
	err = b.StartQuestions()
	for _, question := range questions {
		err = errors.Join(err, b.Question(question))
	}
	if opt != nil {
		var rh dnsmessage.ResourceHeader
		err = errors.Join(err, rh.SetEDNS0(maxDNSQuery, h.RCode, opt.DNSSECAllowed()),
			b.StartAdditionals(), b.OPTResource(rh, dnsmessage.OPTResource{}))
	}
	truncated, finishErr := b.Finish()
	if err != nil || finishErr != nil {
		return reply
	}
	return truncated
}

// tcpMetadata builds tun2socks metadata for a host-side TCP dial.
func tcpMetadata(dst netip.AddrPort) *M.Metadata {
	return &M.Metadata{Network: M.TCP, DstIP: dst.Addr(), DstPort: dst.Port()}
}
