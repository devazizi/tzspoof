package network

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func buildQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type, opts ...func(*dnsmessage.Header)) []byte {
	t.Helper()
	h := dnsmessage.Header{ID: id, RecursionDesired: true}
	for _, fn := range opts {
		fn(&h)
	}
	b := dnsmessage.NewBuilder(nil, h)
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func buildQueryWithOPT(t *testing.T, id uint16, name string, do bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAdditionals(); err != nil {
		t.Fatal(err)
	}
	if err := b.OPTResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232, TTL: func() uint32 {
		if do {
			return 0x8000
		}
		return 0
	}()}, dnsmessage.OPTResource{}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func buildAReply(t *testing.T, q []byte, ttl uint32, ip [4]byte, withOPT bool) []byte {
	t.Helper()
	var p dnsmessage.Parser
	qh, err := p.Start(q)
	if err != nil {
		t.Fatal(err)
	}
	qs, err := p.AllQuestions()
	if err != nil {
		t.Fatal(err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: qh.ID, Response: true, RecursionDesired: qh.RecursionDesired, RecursionAvailable: true,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	for _, question := range qs {
		if err := b.Question(question); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := b.AResource(dnsmessage.ResourceHeader{
		Name: qs[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl,
	}, dnsmessage.AResource{A: ip}); err != nil {
		t.Fatal(err)
	}
	if withOPT {
		if err := b.StartAdditionals(); err != nil {
			t.Fatal(err)
		}
		if err := b.OPTResource(dnsmessage.ResourceHeader{
			Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232, TTL: 0x00008000,
		}, dnsmessage.OPTResource{}); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func buildNegativeSOAReply(t *testing.T, q []byte, rcode dnsmessage.RCode, rrTTL, minTTL uint32) []byte {
	t.Helper()
	var p dnsmessage.Parser
	qh, err := p.Start(q)
	if err != nil {
		t.Fatal(err)
	}
	qs, err := p.AllQuestions()
	if err != nil {
		t.Fatal(err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: qh.ID, Response: true, RecursionDesired: qh.RecursionDesired, RecursionAvailable: true, RCode: rcode,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	for _, question := range qs {
		if err := b.Question(question); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.StartAuthorities(); err != nil {
		t.Fatal(err)
	}
	if err := b.SOAResource(dnsmessage.ResourceHeader{
		Name: dnsmessage.MustNewName("invalid."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: rrTTL,
	}, dnsmessage.SOAResource{
		NS: dnsmessage.MustNewName("ns1.invalid."), MBox: dnsmessage.MustNewName("hostmaster.invalid."),
		Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: minTTL,
	}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func newMockUDPServer(t *testing.T, handler func(q []byte) []byte) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	calls := &atomic.Int32{}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			calls.Add(1)
			if reply := handler(append([]byte(nil), buf[:n]...)); reply != nil {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	return "udp://" + pc.LocalAddr().String(), calls
}

func TestDNSCacheHitTTLAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	url, calls := newMockUDPServer(t, func(q []byte) []byte {
		return buildAReply(t, q, 60, [4]byte{192, 0, 2, 10}, true)
	})
	r := fixtureResolver(url)
	r.cache.now = func() time.Time { return now }

	q1 := buildQuery(t, 0x1111, "Cache.Example.", dnsmessage.TypeA)
	reply1, via1, err := r.Exchange(context.Background(), q1)
	if err != nil || via1 != url || calls.Load() != 1 {
		t.Fatalf("first lookup: via=%q calls=%d err=%v", via1, calls.Load(), err)
	}
	if len(reply1) < 2 || reply1[0] != 0x11 || reply1[1] != 0x11 {
		t.Fatalf("first reply wrong ID: %x", reply1[:2])
	}

	// Advance clock by 25s: lowercase match must hit cache, rewrite ID, decrement TTL, preserve OPT TTL.
	now = now.Add(25 * time.Second)
	q2 := buildQuery(t, 0x2222, "cache.example.", dnsmessage.TypeA)
	reply2, via2, err := r.Exchange(context.Background(), q2)
	if err != nil || via2 != url+" (cached)" || calls.Load() != 1 {
		t.Fatalf("cached lookup: via=%q calls=%d err=%v", via2, calls.Load(), err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(reply2)
	if err != nil || h.ID != 0x2222 {
		t.Fatalf("cached header: %+v err=%v", h, err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	ah, err := p.AnswerHeader()
	if err != nil || ah.TTL != 35 {
		t.Fatalf("cached answer TTL = %d, err=%v (want 35)", ah.TTL, err)
	}
	if err := p.SkipAllAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllAuthorities(); err != nil {
		t.Fatal(err)
	}
	opt, err := p.AdditionalHeader()
	if err != nil || opt.Type != dnsmessage.TypeOPT || opt.TTL != 0x00008000 {
		t.Fatalf("OPT TTL/flags corrupted: %+v err=%v", opt, err)
	}

	// Past expiry (60s total): must query upstream again.
	now = now.Add(35 * time.Second)
	q3 := buildQuery(t, 0x3333, "cache.example.", dnsmessage.TypeA)
	if _, via3, err := r.Exchange(context.Background(), q3); err != nil || via3 != url || calls.Load() != 2 {
		t.Fatalf("expired lookup: via=%q calls=%d err=%v", via3, calls.Load(), err)
	}
}

func TestDNSCacheNegativeSOATTlAndNonCacheable(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	url, calls := newMockUDPServer(t, func(q []byte) []byte {
		var p dnsmessage.Parser
		_, _ = p.Start(q)
		qs, _ := p.AllQuestions()
		switch qs[0].Name.String() {
		case "nx.invalid.":
			return buildNegativeSOAReply(t, q, dnsmessage.RCodeNameError, 120, 30)
		case "nodata.invalid.":
			return buildNegativeSOAReply(t, q, dnsmessage.RCodeSuccess, 20, 90)
		default:
			return buildAReply(t, q, 0, [4]byte{192, 0, 2, 1}, false)
		}
	})
	r := fixtureResolver(url)
	r.cache.now = func() time.Time { return now }

	// NXDOMAIN caches for min(rrTTL=120, minTTL=30) = 30s.
	for _, id := range []uint16{1, 2} {
		if _, _, err := r.Exchange(context.Background(), buildQuery(t, id, "nx.invalid.", dnsmessage.TypeA)); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("NXDOMAIN with SOA was not cached: calls=%d", calls.Load())
	}
	now = now.Add(30 * time.Second)
	if _, _, err := r.Exchange(context.Background(), buildQuery(t, 3, "nx.invalid.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("NXDOMAIN did not expire after 30s: calls=%d", calls.Load())
	}

	// NODATA caches for min(rrTTL=20, minTTL=90) = 20s.
	before := calls.Load()
	for _, id := range []uint16{4, 5} {
		if _, _, err := r.Exchange(context.Background(), buildQuery(t, id, "nodata.invalid.", dnsmessage.TypeHTTPS)); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != before+1 {
		t.Fatalf("NODATA with SOA was not cached: delta=%d", calls.Load()-before)
	}

	// TTL=0 must not be cached.
	before = calls.Load()
	for _, id := range []uint16{6, 7} {
		if _, _, err := r.Exchange(context.Background(), buildQuery(t, id, "zero.invalid.", dnsmessage.TypeA)); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != before+2 {
		t.Fatalf("TTL=0 reply was cached: delta=%d", calls.Load()-before)
	}

	// CD=1 queries bypass the cache.
	before = calls.Load()
	cdQ := buildQuery(t, 8, "nx.invalid.", dnsmessage.TypeA, func(h *dnsmessage.Header) { h.CheckingDisabled = true })
	if _, _, err := r.Exchange(context.Background(), cdQ); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("CD=1 query hit cache: delta=%d", calls.Load()-before)
	}
}

func TestDNSCacheSeparatesDNSSECOKAndEvicts(t *testing.T) {
	url, calls := newMockUDPServer(t, func(q []byte) []byte {
		return buildAReply(t, q, 60, [4]byte{192, 0, 2, 20}, false)
	})
	r := fixtureResolver(url)
	if _, _, err := r.Exchange(context.Background(), buildQueryWithOPT(t, 1, "edns.invalid.", false)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Exchange(context.Background(), buildQueryWithOPT(t, 2, "edns.invalid.", true)); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("DO=0 and DO=1 queries shared cache entry: calls=%d", calls.Load())
	}

	now := time.Now()
	c := newDNSCache()
	c.now = func() time.Time { return now }
	for i := range maxDNSCache + 5 {
		name := fmt.Sprintf("host-%d.invalid.", i)
		q := buildQuery(t, uint16(i+1), name, dnsmessage.TypeA)
		key, ok := parseCacheKey(q)
		if !ok {
			t.Fatal("expected cacheable query")
		}
		c.put(key, buildAReply(t, q, uint32(60+i), [4]byte{192, 0, 2, 1}, false), "udp://test")
	}
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	if n != maxDNSCache {
		t.Fatalf("cache size = %d, want %d", n, maxDNSCache)
	}
}

func TestDNSCacheKeepsEDNSApart(t *testing.T) {
	url, calls := newMockUDPServer(t, func(q []byte) []byte {
		key, _ := parseCacheKey(q)
		return buildAReply(t, q, 60, [4]byte{192, 0, 2, 20}, key.edns)
	})
	r := fixtureResolver(url)
	for range 2 {
		for _, q := range [][]byte{buildQueryWithOPT(t, 1, "edns.invalid.", false), buildQuery(t, 2, "edns.invalid.", dnsmessage.TypeA)} {
			reply, _, err := r.Exchange(context.Background(), q)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := parseCacheKey(q)
			var p dnsmessage.Parser
			_, _ = p.Start(reply)
			_ = p.SkipAllQuestions()
			if opt, err := parseOPT(&p); err != nil || (opt != nil) != want.edns {
				t.Fatalf("query with EDNS=%v got OPT=%v, err=%v", want.edns, opt, err)
			}
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("upstream queries = %d, want one per kind", calls.Load())
	}
}

func TestConcurrentLookupsShareOneQuery(t *testing.T) {
	url, calls := newMockUDPServer(t, func(q []byte) []byte {
		time.Sleep(50 * time.Millisecond)
		return buildAReply(t, q, 60, [4]byte{192, 0, 2, 20}, false)
	})
	r := fixtureResolver(url)
	var wg sync.WaitGroup
	for i := range 20 {
		q := buildQuery(t, uint16(i+1), "same.invalid.", dnsmessage.TypeA)
		wg.Go(func() {
			if reply, _, err := r.Exchange(context.Background(), q); err != nil || !matchingReply(q, reply) {
				t.Errorf("lookup: %v", err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 || len(r.cache.pending) != 0 {
		t.Fatalf("upstream queries = %d, still pending = %d", calls.Load(), len(r.cache.pending))
	}
}
