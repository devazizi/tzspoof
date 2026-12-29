package network

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/xjasonlyu/tun2socks/v2/buffer"
	"github.com/xjasonlyu/tun2socks/v2/log"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
)

const (
	maxTCPDials         = 2048             // attempts waiting for their upstream; further SYNs are retried by the kernel
	tcpDialTimeout      = 30 * time.Second // includes the proxy's own connection to the destination
	tcpHalfCloseTimeout = time.Minute
	tcpKeepAliveIdle    = time.Minute
	tcpKeepAlivePeriod  = 30 * time.Second
)

// handleTCP replaces the TCP forwarder of tun2socks, which accepts every
// connection before it dials: connect() then succeeds in the jail even when
// the proxy is down. Here the handshake completes only after the upstream
// accepted; otherwise connect() fails with ECONNREFUSED.
func handleTCP(st *stack.Stack, r *Router) {
	f := tcp.NewForwarder(st, 0, maxTCPDials, func(req *tcp.ForwarderRequest) {
		id := req.ID()
		m := &M.Metadata{Network: M.TCP, SrcPort: id.RemotePort, DstPort: id.LocalPort}
		m.SrcIP, _ = netip.AddrFromSlice(id.RemoteAddress.AsSlice())
		m.DstIP, _ = netip.AddrFromSlice(id.LocalAddress.AsSlice())

		ctx, cancel := context.WithTimeout(context.Background(), tcpDialTimeout)
		defer cancel()
		remote, err := r.dial(ctx, m)
		if err != nil {
			log.Warnf("[TCP] dial %s: %v", m.DestinationAddress(), err)
			req.Complete(true)
			return
		}
		defer remote.Close()

		var wq waiter.Queue
		ep, tcpErr := req.CreateEndpoint(&wq)
		if tcpErr != nil { // the client gave up meanwhile
			log.Debugf("[TCP] accept %s: %s", m.SourceAddress(), tcpErr)
			req.Complete(true)
			return
		}
		req.Complete(false)
		local := gonet.NewTCPConn(&wq, ep)
		defer local.Close()

		// Notice clients that vanished, e.g. with a killed session.
		idle, period := tcpip.KeepaliveIdleOption(tcpKeepAliveIdle), tcpip.KeepaliveIntervalOption(tcpKeepAlivePeriod)
		_ = ep.SetSockOpt(&idle)
		_ = ep.SetSockOpt(&period)
		ep.SocketOptions().SetKeepAlive(true)

		log.Infof("[TCP] %s <-> %s", m.SourceAddress(), m.DestinationAddress())
		relay(local, remote)
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, f.HandlePacket)
}

// dial is DialContext with a limit on the whole attempt. The proxy clients
// ignore ctx once the proxy accepted their connection, so one that never
// answers would hold a maxTCPDials slot forever.
func (r *Router) dial(ctx context.Context, m *M.Metadata) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		c, err := r.DialContext(ctx, m)
		done <- result{c, err}
	}()
	select {
	case res := <-done:
		return res.conn, res.err
	case <-ctx.Done():
		go func() {
			if res := <-done; res.err == nil {
				res.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// relay copies both directions until each side is done, passing half-closes on.
func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Go(func() { relayOneWay(a, b) })
	wg.Go(func() { relayOneWay(b, a) })
	wg.Wait()
}

func relayOneWay(dst, src net.Conn) {
	buf := buffer.Get(buffer.RelayBufferSize)
	_, _ = io.CopyBuffer(dst, src, buf)
	buffer.Put(buf)
	if c, ok := src.(interface{ CloseRead() error }); ok {
		_ = c.CloseRead()
	}
	if c, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	}
	// Do not wait forever for the other direction.
	_ = dst.SetReadDeadline(time.Now().Add(tcpHalfCloseTimeout))
}
