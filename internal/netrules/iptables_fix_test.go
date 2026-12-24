package netrules

import (
	"errors"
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
	for _, want := range []string{"ASH_FLW_OUT6", "ASH_FLW_PRE6", "ASH_FLW_DNS6", "-j TPROXY --on-ip ::1 --on-port 17893", "--dports 53,80,123,443"} {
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
	if strings.Contains(v4, "--to-ports 1053") {
		t.Fatalf("IPv4 DNS 53 must NOT redirect when DNS intercept off:\n%s", v4)
	}
	if !strings.Contains(v4, "-p tcp -m multiport --dports 53,123 -m owner --uid-owner 10145 -j ACCEPT") {
		t.Fatalf("IPv4 TCP 53/123 must be exempt when DNS intercept off:\n%s", v4)
	}
	v6 := BuildIPv6RestorePayload(cfg, uids, true)
	if strings.Contains(v6, "ASH_FLW_DNS6") {
		t.Fatalf("IPv6 ASH_FLW_DNS6 must NOT be emitted when DNS intercept off:\n%s", v6)
	}
	if !strings.Contains(v6, "-p tcp -m multiport --dports 53,123 -m owner --uid-owner 10145 -j ACCEPT") {
		t.Fatalf("IPv6 TCP 53/123 must be exempt when DNS intercept off:\n%s", v6)
	}
}

func TestIPv6NoTProxyFallbackKeepsLocalAndBlocksPublicUDP53(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.IPv6 = true
	cfg.DNSIntercept = true
	uids := []int{10145}

	blocked := buildIPv6RestorePayload(cfg, uids, true, false)
	localIdx := strings.Index(blocked, "-A ASH_FLW_BLOCK6 -d ::1/128 -j RETURN")
	rejectIdx := strings.Index(blocked, "-A ASH_FLW_BLOCK6 -p udp -m owner --uid-owner 10145 -j REJECT --reject-with icmp6-no-route")
	if localIdx < 0 || rejectIdx < 0 || localIdx > rejectIdx {
		t.Fatalf("expected bypassCIDRsV6 before UDP REJECT in ChainBLOCK6:\n%s", blocked)
	}
	if strings.Contains(blocked, "-p udp --dport 53 -m owner --uid-owner 10145 -j ACCEPT") {
		t.Fatalf("when DNSIntercept=true and !tproxy6, IPv6 UDP 53 must NOT be accepted directly:\n%s", blocked)
	}

	// Domain-only mode (no UIDs): IPv4 payload must only emit *nat (with global DNS 53 intercept) without *mangle/*filter,
	// and IPv6 payload must emit ASH_FLW_DNS6 + ASH_FLW_WEB6.
	cfgDom := config.DefaultConfig()
	cfgDom.Enabled = true
	cfgDom.DNSIntercept = true
	cfgDom.DomainProxyEnabled = true
	cfgDom.DomainRules = []string{"github.com"}
	v4DomOnly := BuildIPv4RestorePayload(cfgDom, nil, nil)
	if !strings.Contains(v4DomOnly, "*nat") || !strings.Contains(v4DomOnly, "-A ASH_FLW_NAT -p udp --dport 53 -j REDIRECT --to-ports 1053") ||
		strings.Contains(v4DomOnly, "*mangle") || strings.Contains(v4DomOnly, "*filter") {
		t.Fatalf("domain-only mode should generate *nat with global DNS intercept only:\n%s", v4DomOnly)
	}
	v6DomOnly := BuildIPv6RestorePayload(cfgDom, nil, false)
	if !strings.Contains(v6DomOnly, "ASH_FLW_DNS6") || !strings.Contains(v6DomOnly, "ASH_FLW_WEB6") {
		t.Fatalf("domain-only IPv6 payload should include ASH_FLW_DNS6 and ASH_FLW_WEB6:\n%s", v6DomOnly)
	}
}

func TestApplyRefusesBeforeBootCompletedOrSystemServer(t *testing.T) {
	origBoot := config.IsBootCompletedFunc
	origSys := config.SystemServerPIDFunc
	defer func() {
		config.IsBootCompletedFunc = origBoot
		config.SystemServerPIDFunc = origSys
	}()

	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.DomainProxyEnabled = true

	config.IsBootCompletedFunc = func() bool { return false }
	config.SystemServerPIDFunc = func() int { return 1000 }
	if err := Apply(cfg, []int{10145}, nil); !errors.Is(err, ErrSystemNotReady) {
		t.Fatalf("Apply must refuse before boot_completed=1, got %v", err)
	}

	config.IsBootCompletedFunc = func() bool { return true }
	config.SystemServerPIDFunc = func() int { return 0 }
	if err := Apply(cfg, []int{10145}, nil); !errors.Is(err, ErrSystemNotReady) {
		t.Fatalf("Apply must refuse when system_server is absent, got %v", err)
	}
}
