// Package network runs on the host side: a userspace TCP/IP stack
// (tun2socks/gVisor) fed by the jail's tun fd, with per-destination
// routing to an upstream proxy, direct dialing, or the DNS resolver.
package network

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/proxy/reject" // also registers the scheme for proxy.Parse

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
)

// Router implements proxy.Proxy and picks a path per connection.
type Router struct {
	upstream proxy.Proxy
	direct   proxy.Proxy
	bypass   []netip.Prefix
	dns      *Resolver
}

var _ proxy.Proxy = (*Router)(nil)

var errRejected = errors.New("refused by reject://")

// NewRouter routes destinations in bypass via direct (dialed from the host
// namespace, so host VPN routes apply) and the rest to upstream. With
// dnsURLs, jail port 53 (UDP and TCP) uses the configured upstream DNS
// transports, following the same proxy/bypass policy as other connections.
func NewRouter(upstream, direct proxy.Proxy, bypass []netip.Prefix, dnsURLs []string) *Router {
	r := &Router{upstream: upstream, direct: direct, bypass: bypass}
	if len(dnsURLs) > 0 {
		r.dns = NewResolver(dnsURLs, func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			return r.pick(dst.Addr()).DialContext(ctx, tcpMetadata(dst))
		}, func(dst netip.AddrPort) (net.PacketConn, error) {
			return r.pick(dst.Addr()).DialUDP(&M.Metadata{Network: M.UDP, DstIP: dst.Addr(), DstPort: dst.Port()})
		})
	}
	return r
}

func (r *Router) pick(dst netip.Addr) proxy.Proxy {
	dst = dst.Unmap()
	for _, p := range r.bypass {
		if p.Contains(dst) {
			return r.direct
		}
	}
	return r.upstream
}

// DialContext handles TCP; TCP :53 is served by the resolver.
func (r *Router) DialContext(ctx context.Context, m *M.Metadata) (net.Conn, error) {
	if m.DstPort == 53 && r.dns != nil {
		return r.dns.tcpConn(), nil
	}
	p := r.pick(m.DstIP)
	if _, ok := p.(*reject.Reject); ok {
		return nil, errRejected // the library returns an open connection at EOF instead
	}
	return p.DialContext(ctx, m)
}

// DialUDP handles UDP. With a resolver, transportHandler answers :53 first.
func (r *Router) DialUDP(m *M.Metadata) (net.PacketConn, error) {
	return r.pick(m.DstIP).DialUDP(m)
}
