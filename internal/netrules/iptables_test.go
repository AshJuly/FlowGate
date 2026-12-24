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
	coreBypassIdx := strings.Index(v4, "-A ASH_FLW_NAT -m owner --uid-owner 0 --gid-owner 3005 -j RETURN")
	dnsUDPIdx := strings.Index(v4, "-A ASH_FLW_NAT -p udp --dport 53 -j REDIRECT --to-ports 1053")
	dnsTCPIdx := strings.Index(v4, "-A ASH_FLW_NAT -p tcp --dport 53 -j REDIRECT --to-ports 1053")
	rootBypassIdx := strings.Index(v4, "-A ASH_FLW_NAT -m owner --uid-owner 0 -j RETURN")
	lanBypassIdx := strings.Index(v4, "-d 192.168.0.0/16 -j RETURN")
	if coreBypassIdx < 0 || dnsUDPIdx < 0 || dnsTCPIdx < 0 || rootBypassIdx < 0 || lanBypassIdx < 0 {
		t.Fatalf("missing expected global DNS intercept or bypass rules:\n%s", v4)
	}
	if !(coreBypassIdx < dnsUDPIdx && dnsUDPIdx < dnsTCPIdx && dnsTCPIdx < rootBypassIdx && rootBypassIdx < lanBypassIdx) {
		t.Fatalf("expected order: CoreGID bypass -> global DNS 53 redirect -> root bypass -> LAN bypass:\n%s", v4)
	}
	if !strings.Contains(v4, "-d 192.168.5.10 -p tcp --dport 7890 -j RETURN") {
		t.Fatalf("expected system proxy bypass rule in IPv4 payload:\n%s", v4)
	}
	if !strings.Contains(v4, "--dports 80,443 -j REDIRECT --to-ports 17895") {
		t.Fatalf("expected web-redir 17895 rule in IPv4 payload:\n%s", v4)
	}
	if !strings.Contains(v4, "-A ASH_FLW_FLT -p udp --dport 1053 -j ACCEPT") ||
		!strings.Contains(v4, "-A ASH_FLW_FLT -p tcp --dport 1053 -j ACCEPT") {
		t.Fatalf("expected ASH_FLW_FLT DNS 1053 ACCEPT rules in IPv4 payload:\n%s", v4)
	}

	// ColorOS 16 / no ip6table_nat mode
	v6NoNat := BuildIPv6RestorePayload(cfg, uids, false)
	if !strings.Contains(v6NoNat, "ASH_FLW_DNS6") ||
		!strings.Contains(v6NoNat, "-A ASH_FLW_DNS6 -m owner --uid-owner 0 --gid-owner 3005 -j RETURN") ||
		!strings.Contains(v6NoNat, "-A ASH_FLW_DNS6 -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable") {
		t.Fatalf("expected ASH_FLW_DNS6 with CoreGID bypass and port-53 reject in no-nat6 payload:\n%s", v6NoNat)
	}
	if !strings.Contains(v6NoNat, "ASH_FLW_BLOCK6") || !strings.Contains(v6NoNat, "icmp6-no-route") {
		t.Fatalf("expected ASH_FLW_BLOCK6 icmp6-no-route in no-nat6 payload:\n%s", v6NoNat)
	}
	if !strings.Contains(v6NoNat, "ASH_FLW_WEB6") || !strings.Contains(v6NoNat, "240e::/16 -j RETURN") {
		t.Fatalf("expected ASH_FLW_WEB6 with CN IPv6 bypass in no-nat6 payload:\n%s", v6NoNat)
	}

	// AOSP with ip6table_nat + IPv6 enabled
	cfg.IPv6 = true
	v6Nat := BuildIPv6RestorePayload(cfg, uids, true)
	if !strings.Contains(v6Nat, "*nat") || !strings.Contains(v6Nat, "ASH_FLW_NAT6") || !strings.Contains(v6Nat, "ASH_FLW_DNS6") {
		t.Fatalf("expected ASH_FLW_NAT6 and ASH_FLW_DNS6 in nat6 payload:\n%s", v6Nat)
	}
	if !strings.Contains(v6Nat, "--dports 80,443 -m owner --uid-owner 10145 -j REJECT --reject-with icmp6-port-unreachable") {
		t.Fatalf("expected IPv6 QUIC UDP 80/443 leak block even when IPv6 TCP NAT is active:\n%s", v6Nat)
	}
}
