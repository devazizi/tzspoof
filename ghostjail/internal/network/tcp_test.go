package network

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
)

func dialVia(t *testing.T, proxyURL string, timeout time.Duration) (net.Conn, error) {
	t.Helper()
	upstream, err := ParseProxy(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return NewRouter(upstream, nil, nil, nil).dial(ctx, &M.Metadata{Network: M.TCP, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 80})
}

func TestRejectRefusesConnections(t *testing.T) {
	if _, err := dialVia(t, "reject://", time.Second); !errors.Is(err, errRejected) {
		t.Fatalf("err = %v", err)
	}
}

// A proxy that accepts but never answers must not occupy a dial slot forever.
func TestDialGivesUpOnSilentProxy(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, scheme := range []string{"socks5", "http"} {
		start := time.Now()
		_, err := dialVia(t, scheme+"://"+l.Addr().String(), 100*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
			t.Errorf("%s: err = %v after %v", scheme, err, time.Since(start))
		}
	}
}
