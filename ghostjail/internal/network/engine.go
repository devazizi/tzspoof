package network

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"github.com/xjasonlyu/tun2socks/v2/log"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/proxy/direct"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"

	// Register upstream proxy schemes for proxy.Parse.
	_ "github.com/xjasonlyu/tun2socks/v2/proxy/http"
	_ "github.com/xjasonlyu/tun2socks/v2/proxy/shadowsocks"
	_ "github.com/xjasonlyu/tun2socks/v2/proxy/socks4"
	_ "github.com/xjasonlyu/tun2socks/v2/proxy/socks5"

	"github.com/sabz/ghostjail/internal/config"
)

// Options configures the host-side engine.
type Options struct {
	Proxy   string         // e.g. socks5://127.0.0.1:2080, direct://, reject://
	Bypass  []netip.Prefix // dialed directly from the host namespace
	DNS     []string       // HTTPS or UDP DNS URLs; empty disables jail DNS
	LogFile string         // connection/DNS log; empty = silent
}

// Engine owns the userspace stack for one jail.
type Engine struct {
	stack  *stack.Stack
	tunnel *tunnel.Tunnel
}

// transportHandler answers UDP DNS itself and leaves the rest to the tunnel.
// The tunnel keeps two 64 KiB buffers per UDP client socket for a minute, and
// most stub resolvers open a new socket for every lookup.
type transportHandler struct {
	adapter.TransportHandler
	dns *Resolver // nil: DNS is relayed like other traffic
}

func (h transportHandler) HandleUDP(c adapter.UDPConn) {
	if h.dns != nil && c.ID().LocalPort == 53 {
		go h.dns.serveUDP(c)
		return
	}
	h.TransportHandler.HandleUDP(c)
}

// ParseProxy parses an upstream URL; a bare host:port means socks5.
func ParseProxy(s string) (proxy.Proxy, error) {
	if !strings.Contains(s, "://") {
		s = "socks5://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		// url.Parse errors quote their input, which may contain a password.
		return nil, errors.New("invalid proxy URL (want SCHEME://[USER:PASSWORD@]HOST:PORT, special characters percent-encoded)")
	}
	p, err := proxy.Parse(u)
	if err != nil {
		return nil, fmt.Errorf("proxy %s: %w", RedactProxy(s), err)
	}
	return p, nil
}

// RedactProxy returns the proxy URL for display, without its credentials.
func RedactProxy(s string) string {
	if !strings.Contains(s, "://") {
		s = "socks5://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "(invalid URL)"
	}
	address := u.Host
	if address == "" {
		address = u.Path // SOCKS5 over a Unix socket
	}
	switch {
	case u.User != nil:
		// The user part alone can hold the password too: ss://BASE64@host.
		address = "***@" + address
	case u.Scheme == "ss":
		address = "***" // legacy form: everything is one base64 string
	}
	return u.Scheme + "://" + address
}

// CheckProxy tests from the host side whether the proxy accepts connections.
// Schemes without a proxy, and an address that is hidden in a legacy ss://
// URL, pass.
func CheckProxy(s string, timeout time.Duration) error {
	if s != "" && !strings.Contains(s, "://") {
		s = "socks5://" + s
	}
	u, err := url.Parse(s)
	if err != nil || s == "" || u.Scheme == "direct" || u.Scheme == "reject" || u.Scheme == "ss" && u.User == nil {
		return nil // ParseProxy reports invalid URLs
	}
	kind, address := "tcp", u.Host
	if address == "" {
		kind, address = "unix", u.Path
	}
	c, err := net.DialTimeout(kind, address, timeout)
	if err != nil {
		return err
	}
	return c.Close()
}

// SetupLogging routes the stack's log to path (JSON lines), or discards it.
func SetupLogging(path string) error {
	if path == "" {
		log.SetLogger(zap.NewNop())
		return nil
	}
	// The log lists every destination, so keep it private; zap would create it
	// world-readable. An existing file keeps its mode.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	f.Close()
	cfg := zap.NewProductionConfig()
	cfg.OutputPaths = []string{path}
	cfg.ErrorOutputPaths = []string{path}
	cfg.Sampling = nil // log every connection
	l, err := cfg.Build()
	if err != nil {
		return fmt.Errorf("open log %s: %w", path, err)
	}
	log.SetLogger(l)
	return nil
}

// Start runs the stack on tunFD. The engine takes ownership of tunFD.
func Start(tunFD int, o Options) (*Engine, error) {
	upstream, err := ParseProxy(o.Proxy)
	if err != nil {
		return nil, err
	}
	directProxy, err := direct.New()
	if err != nil {
		return nil, err
	}
	router := NewRouter(upstream, directProxy, o.Bypass, o.DNS)

	dev, err := fdbased.Open(strconv.Itoa(tunFD), config.TunMTU, 0)
	if err != nil {
		return nil, fmt.Errorf("open tun fd: %w", err)
	}
	t := tunnel.New(router, statistic.DefaultManager)
	t.ProcessAsync()
	st, err := core.CreateStack(&core.Config{LinkEndpoint: dev, TransportHandler: transportHandler{t, router.dns}})
	if err != nil {
		t.Close()
		dev.Close()
		return nil, fmt.Errorf("create stack: %w", err)
	}
	handleTCP(st, router) // before the jail's command starts, so no connection takes the old path
	return &Engine{stack: st, tunnel: t}, nil
}

// Close stops the stack.
func (e *Engine) Close() {
	e.tunnel.Close()
	e.stack.Close()
}
