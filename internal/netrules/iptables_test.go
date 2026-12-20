package netrules

import (
	"strings"
	"testing"

	"flowgate/internal/apps"
	"flowgate/internal/config"
)

func TestBuildRestorePayloads(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.DNSIntercept = true
	cfg.BypassSystemProxy = true
	cfg.DomainProxyEnabled = true
	cfg.DomainRules = []string{"github.com", "x.com"}

	uids := []int{10145, 10167}
	sysProxy := &apps.SystemProxy{Host: "192.168.5.10", Port: 7890}

	v4 := BuildIPv4RestorePayload(cfg, uids, sysProxy)
	dnsIdx := strings.Index(v4, "--dport 53 -m owner --uid-owner 10145 -j REDIRECT --to-ports 1053")
	lanBypassIdx := strings.Index(v4, "-d 192.168.0.0/16 -j RETURN")
	if dnsIdx < 0 || lanBypassIdx < 0 || dnsIdx > lanBypassIdx {
		t.Fatalf("DNS 53 redirect must appear BEFORE private CIDR bypass so router DNS 192.168.x.1:53 is intercepted:\n%s", v4)
	}
	if !strings.Contains(v4, "-d 192.168.5.10 -p tcp --dport 7890 -j RETURN") {
		t.Fatalf("expected system proxy bypass rule in IPv4 payload:\n%s", v4)
	}
	if !strings.Contains(v4, "--dports 80,443 -j REDIRECT --to-ports 17895") {
		t.Fatalf("expected web-redir 17895 rule in IPv4 payload:\n%s", v4)
	}

	// ColorOS 16 / no ip6table_nat mode
	v6NoNat := BuildIPv6RestorePayload(cfg, uids, false)
	if !strings.Contains(v6NoNat, "ASH_FLW_BLOCK6") || !strings.Contains(v6NoNat, "icmp6-no-route") {
		t.Fatalf("expected ASH_FLW_BLOCK6 icmp6-no-route in no-nat6 payload:\n%s", v6NoNat)
	}
	if !strings.Contains(v6NoNat, "ASH_FLW_WEB6") || !strings.Contains(v6NoNat, "240e::/16 -j RETURN") {
		t.Fatalf("expected ASH_FLW_WEB6 with CN IPv6 bypass in no-nat6 payload:\n%s", v6NoNat)
	}

	// AOSP with ip6table_nat + IPv6 enabled
	cfg.IPv6 = true
	v6Nat := BuildIPv6RestorePayload(cfg, uids, true)
	if !strings.Contains(v6Nat, "*nat") || !strings.Contains(v6Nat, "ASH_FLW_NAT6") {
		t.Fatalf("expected ASH_FLW_NAT6 in nat6 payload:\n%s", v6Nat)
	}
	if !strings.Contains(v6Nat, "--dports 80,443 -m owner --uid-owner 10145 -j REJECT --reject-with icmp6-port-unreachable") {
		t.Fatalf("expected IPv6 QUIC UDP 80/443 leak block even when IPv6 TCP NAT is active:\n%s", v6Nat)
	}
}
