package network

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xjasonlyu/tun2socks/v2/log"
	"go.uber.org/zap"
)

func TestProxyCredentialsAreNotShown(t *testing.T) {
	for in, want := range map[string]string{
		"socks5://user:pw-secret@127.0.0.1:1080": "socks5://***@127.0.0.1:1080",
		"user:pw-secret@127.0.0.1:1080":          "socks5://***@127.0.0.1:1080",
		"ss://cHctc2VjcmV0@192.0.2.1:8388":       "ss://***@192.0.2.1:8388",
		"ss://cHctc2VjcmV0QDE5Mi4wLjIuMTo4Mzg4":  "ss://***",
		"http://127.0.0.1:3128":                  "http://127.0.0.1:3128",
		"socks5:///run/proxy.sock":               "socks5:///run/proxy.sock",
		"127.0.0.1:2080":                         "socks5://127.0.0.1:2080",
		"direct://":                              "direct://",
		"socks5://user:pw-secret@[bad":           "(invalid URL)",
	} {
		if got := RedactProxy(in); got != want {
			t.Errorf("RedactProxy(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"bogus://user:pw-secret@h:1", "socks5://user:pw-secret@[bad", "socks5://user:pw-secret/x@h:1"} {
		if _, err := ParseProxy(bad); err == nil || strings.Contains(err.Error(), "pw-secret") {
			t.Errorf("ParseProxy(%q) error: %v", bad, err)
		}
	}
}

func TestLogFileIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "conn.log")
	if err := SetupLogging(path); err != nil {
		t.Fatal(err)
	}
	defer log.SetLogger(zap.NewNop())
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("log file mode: %v, %v", st.Mode(), err)
	}
}
