package main

import "testing"

func TestNamespaceOptionsRejectEnvOnly(t *testing.T) {
	for _, args := range [][]string{
		{"--env-only", "-H", "box"}, {"--env-only", "-n", "none"},
		{"--env-only", "--private-tmp"}, {"--env-only", "--hide-logs"},
		{"--env-only", "--machine-id", "random"}, {"--env-only", "--analysis"},
	} {
		if _, _, err := parseRun(args); err == nil {
			t.Errorf("accepted conflicting options: %v", args)
		}
	}
	s, _, err := parseRun([]string{"--env-only", "-t", "tokyo", "--", "date", "-u"})
	if err != nil || !s.EnvOnly || s.TZName != "Asia/Tokyo" || len(s.Command) != 2 || s.Command[1] != "-u" {
		t.Fatalf("env-only parse: %+v, %v", s, err)
	}
}

func TestUDPDNSOptions(t *testing.T) {
	_, o, err := parseRun([]string{"-n", "proxy", "--dns", "udp://1.1.1.1:53", "--dns", "https://8.8.8.8/dns-query"})
	if err != nil || len(o.DNS) != 2 || o.DNS[0] != "udp://1.1.1.1:53" {
		t.Fatalf("DNS options: %+v, %v", o, err)
	}
	if _, _, err := parseRun([]string{"--dns", "udp://1.1.1.1:53"}); err == nil {
		t.Fatal("DNS options silently ignored outside proxy mode")
	}
}
