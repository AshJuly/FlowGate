package netrules

import (
	"strings"
	"testing"

	"flowgate/internal/config"
)

func TestParseLegacyPref150OnlyOwnRules(t *testing.T) {
	out := "0:\tfrom all lookup local\n" +
		"150:\tuidrange 10145-10145 unreachable\n" +
		"150:\tfrom all fwmark 0x123 lookup 100\n" +
		"150:\tuidrange 10167-10167 lookup main\n" +
		"160:\tuidrange 10200-10200 unreachable\n" +
		"150:\tuidrange 999010145-999010145 unreachable\n"
	got := parseLegacyPref150UIDRanges(out)
	if len(got) != 2 || got[0] != "10145-10145" || got[1] != "999010145-999010145" {
		t.Fatalf("only uidrange+unreachable pref150 rules expected, got %v", got)
	}
}

func TestIPv6UDPTProxyAndBlockFallback(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.IPv6 = true
	cfg.DNSIntercept = true
	uids := []int{10145}

	v6 := BuildIPv6RestorePayload(cfg, uids, true)
	for _, want := range []string{"ASH_FLW_OUT6", "ASH_FLW_PRE6", "-j TPROXY --on-ip ::1 --on-port 17893", "--dports 80,123,443"} {
		if !strings.Contains(v6, want) {
			t.Fatalf("IPv6 payload missing %q:\n%s", want, v6)
		}
	}

	blocked := buildIPv6RestorePayload(cfg, uids, true, false)
	if strings.Contains(blocked, "TPROXY") || !strings.Contains(blocked, "-p udp -m owner --uid-owner 10145 -j REJECT --reject-with icmp6-no-route") {
		t.Fatalf("no-TPROXY fallback must reject IPv6 UDP:\n%s", blocked)
	}
}

func TestTCP53And123ExemptWhenDNSInterceptOff(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.IPv6 = true
	cfg.DNSIntercept = false
	uids := []int{10145}

	v4 := BuildIPv4RestorePayload(cfg, uids, nil)
	if !strings.Contains(v4, "-p tcp -m multiport --dports 53,123 -m owner --uid-owner 10145 -j ACCEPT") {
		t.Fatalf("IPv4 TCP 53/123 must be exempt when DNS intercept off:\n%s", v4)
	}
	v6 := BuildIPv6RestorePayload(cfg, uids, true)
	if !strings.Contains(v6, "-p tcp -m multiport --dports 53,123 -m owner --uid-owner 10145 -j ACCEPT") {
		t.Fatalf("IPv6 TCP 53/123 must be exempt when DNS intercept off:\n%s", v6)
	}
}
