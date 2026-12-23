package dns

import (
	"context"
	goerrors "errors"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/app/dns/fakedns"
	feature_dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/net"
)

// fakeServer stands in for any name server that is not the system resolver.
type fakeServer struct{}

func (fakeServer) Name() string         { return "fake" }
func (fakeServer) IsDisableCache() bool { return false }
func (fakeServer) QueryIP(context.Context, string, feature_dns.IPOption) ([]net.IP, uint32, error) {
	return nil, 0, nil
}

type countingRemoteServer struct {
	calls atomic.Int32
	ip    net.IP
}

func (s *countingRemoteServer) Name() string         { return "remote-doh" }
func (s *countingRemoteServer) IsDisableCache() bool { return false }
func (s *countingRemoteServer) QueryIP(_ context.Context, _ string, opt feature_dns.IPOption) ([]net.IP, uint32, error) {
	s.calls.Add(1)
	if opt.IPv4Enable && s.ip.To4() != nil {
		return []net.IP{s.ip}, 60, nil
	}
	if opt.IPv6Enable && s.ip.To4() == nil {
		return []net.IP{s.ip}, 60, nil
	}
	return nil, 0, feature_dns.ErrEmptyResponse
}

func TestLeadingFakeDNSShortCircuitsRemoteFallback(t *testing.T) {
	holder, err := fakedns.NewFakeDNSHolderConfigOnly(&fakedns.FakeDnsPool{
		IpPool:  "198.18.0.0/15",
		LruSize: 1024,
	})
	if err != nil {
		t.Fatalf("NewFakeDNSHolderConfigOnly: %v", err)
	}
	if err := holder.Start(); err != nil {
		t.Fatalf("holder.Start: %v", err)
	}

	for _, parallel := range []bool{false, true} {
		mode := "serial"
		if parallel {
			mode = "parallel"
		}
		t.Run(mode, func(t *testing.T) {
			remote := &countingRemoteServer{ip: net.ParseIP("93.184.216.34")}
			hosts, err := NewStaticHosts(nil)
			if err != nil {
				t.Fatalf("NewStaticHosts: %v", err)
			}
			s := &DNS{
				ctx:                 context.Background(),
				hosts:               hosts,
				enableParallelQuery: parallel,
				ipOption:            &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true},
				clients: []*Client{
					{server: NewFakeDNSServer(holder), ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
					{server: remote, ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
				},
			}

			// 1. FakeEnable=true A query returns FakeIP immediately and NEVER hits remote fallback.
			ips, ttl, err := s.LookupIP(context.Background(), "example.com", feature_dns.IPOption{IPv4Enable: true, FakeEnable: true})
			if err != nil {
				t.Fatalf("LookupIP A failed: %v", err)
			}
			if len(ips) != 1 || !holder.IsIPInIPPool(net.IPAddress(ips[0])) {
				t.Fatalf("expected FakeIP in pool, got %v", ips)
			}
			if ttl != 1 {
				t.Fatalf("expected FakeDNS ttl=1, got %d", ttl)
			}
			if got := remote.calls.Load(); got != 0 {
				t.Fatalf("expected 0 remote DNS calls for FakeIP A query, got %d", got)
			}

			// 2. FakeEnable=true AAAA query on IPv4-only FakeDNS returns ErrEmptyResponse immediately and NEVER hits remote fallback.
			ips6, _, err6 := s.LookupIP(context.Background(), "example.com", feature_dns.IPOption{IPv6Enable: true, FakeEnable: true})
			if !goerrors.Is(err6, feature_dns.ErrEmptyResponse) || len(ips6) != 0 {
				t.Fatalf("expected ErrEmptyResponse for AAAA on IPv4-only FakeDNS, got ips=%v err=%v", ips6, err6)
			}
			if got := remote.calls.Load(); got != 0 {
				t.Fatalf("expected 0 remote DNS calls for FakeIP AAAA query, got %d", got)
			}

			// 3. FakeEnable=false (internal Xray lookup) skips FakeDNS and queries remote fallback normally.
			realIPs, _, realErr := s.LookupIP(context.Background(), "example.com", feature_dns.IPOption{IPv4Enable: true, FakeEnable: false})
			if realErr != nil || len(realIPs) != 1 || !realIPs[0].Equal(net.ParseIP("93.184.216.34")) {
				t.Fatalf("expected real fallback IP when FakeEnable=false, got ips=%v err=%v", realIPs, realErr)
			}
			if got := remote.calls.Load(); got != 1 {
				t.Fatalf("expected 1 remote DNS call when FakeEnable=false, got %d", got)
			}
		})
	}
}

func TestParallelQueryGroupByGroupSkipsLowerPriorityGroups(t *testing.T) {
	holder, err := fakedns.NewFakeDNSHolderConfigOnly(&fakedns.FakeDnsPool{
		IpPool:  "198.18.0.0/15",
		LruSize: 1024,
	})
	if err != nil {
		t.Fatalf("NewFakeDNSHolderConfigOnly: %v", err)
	}
	if err := holder.Start(); err != nil {
		t.Fatalf("holder.Start: %v", err)
	}

	hosts, err := NewStaticHosts(nil)
	if err != nil {
		t.Fatalf("NewStaticHosts: %v", err)
	}

	// Case 1: Group 0 (direct DNS) succeeds -> neither FakeDNS (Group 1) nor remote DoH (Group 2) is queried.
	direct1 := &countingRemoteServer{ip: net.ParseIP("110.242.68.66")}
	direct2 := &countingRemoteServer{ip: net.ParseIP("110.242.68.67")}
	remote := &countingRemoteServer{ip: net.ParseIP("93.184.216.34")}
	s := &DNS{
		ctx:                 context.Background(),
		hosts:               hosts,
		enableParallelQuery: true,
		ipOption:            &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true},
		clients: []*Client{
			{server: direct1, policyID: 1, ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
			{server: direct2, policyID: 1, ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
			{server: NewFakeDNSServer(holder), policyID: 2, ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
			{server: remote, policyID: 3, ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
		},
	}

	ips, _, err := s.LookupIP(context.Background(), "baidu.com", feature_dns.IPOption{IPv4Enable: true, FakeEnable: true})
	if err != nil || len(ips) != 1 || (!ips[0].Equal(net.ParseIP("110.242.68.66")) && !ips[0].Equal(net.ParseIP("110.242.68.67"))) {
		t.Fatalf("expected direct DNS IP, got ips=%v err=%v", ips, err)
	}
	if got := remote.calls.Load(); got != 0 {
		t.Fatalf("expected 0 remote DoH calls when direct group succeeds, got %d", got)
	}

	// Case 2: Group 0 returns empty (e.g. AAAA miss / expectedIPs miss) -> Group 1 FakeDNS handles FakeEnable=true
	// without touching Group 2 remote DoH; FakeEnable=false skips Group 1 and queries Group 2.
	emptyDirect := &countingRemoteServer{ip: net.ParseIP("2001:db8::1")} // IPv6-only so IPv4 query returns ErrEmptyResponse
	remote2 := &countingRemoteServer{ip: net.ParseIP("93.184.216.34")}
	s2 := &DNS{
		ctx:                 context.Background(),
		hosts:               hosts,
		enableParallelQuery: true,
		ipOption:            &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true},
		clients: []*Client{
			{server: emptyDirect, policyID: 1, ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
			{server: NewFakeDNSServer(holder), policyID: 2, ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
			{server: remote2, policyID: 3, ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}},
		},
	}

	fakeIPs, _, err := s2.LookupIP(context.Background(), "fallback.example", feature_dns.IPOption{IPv4Enable: true, FakeEnable: true})
	if err != nil || len(fakeIPs) != 1 || !holder.IsIPInIPPool(net.IPAddress(fakeIPs[0])) {
		t.Fatalf("expected FakeIP fallback when Group 0 misses, got ips=%v err=%v", fakeIPs, err)
	}
	if got := remote2.calls.Load(); got != 0 {
		t.Fatalf("expected 0 remote calls when Group 1 FakeDNS handles fallback, got %d", got)
	}

	realIPs, _, err := s2.LookupIP(context.Background(), "fallback.example", feature_dns.IPOption{IPv4Enable: true, FakeEnable: false})
	if err != nil || len(realIPs) != 1 || !realIPs[0].Equal(net.ParseIP("93.184.216.34")) {
		t.Fatalf("expected remote fallback when FakeEnable=false, got ips=%v err=%v", realIPs, err)
	}
	if got := remote2.calls.Load(); got != 1 {
		t.Fatalf("expected 1 remote call when FakeEnable=false, got %d", got)
	}
}

// Callers that are about to redirect the system resolver rely on this to tell
// whether any resolution path could still reach the system resolver, so the
// mixed shape has to be reported as reachable: a domain-specific rule can
// select the system resolver even when an independent upstream also exists.
func TestMayUseSystemResolver(t *testing.T) {
	tests := []struct {
		name    string
		clients []*Client
		want    bool
	}{
		{
			name: "no clients at all",
			want: true,
		},
		{
			name:    "only the system resolver",
			clients: []*Client{{server: NewLocalNameServer()}},
			want:    true,
		},
		{
			name:    "the system resolver alongside an independent name server",
			clients: []*Client{{server: fakeServer{}}, {server: NewLocalNameServer()}},
			want:    true,
		},
		{
			name:    "only independent name servers",
			clients: []*Client{{server: fakeServer{}}},
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := &DNS{clients: tt.clients}
			if got := server.MayUseSystemResolver(); got != tt.want {
				t.Errorf("MayUseSystemResolver() = %v, want %v", got, tt.want)
			}
		})
	}
}
