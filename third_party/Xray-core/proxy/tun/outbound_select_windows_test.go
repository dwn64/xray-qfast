package tun

import (
	"net/netip"
	"testing"
)

func TestSelectWindowsOutboundInterface(t *testing.T) {
	gw4 := netip.MustParseAddr("192.168.1.1")
	gw6 := netip.MustParseAddr("fe80::1")
	unspec4 := netip.IPv4Unspecified()

	t.Run("ignores stale TUN and virtual VPN adapters with metric 0", func(t *testing.T) {
		candidates := []winOutboundRouteCandidate{
			// Old dying xray_tun from a previous restart with different index and metric 0
			{InterfaceIndex: 47, NextHop: unspec4, RouteMetric: 0, IfaceMetric: 0, IfType: winIfTypePropVirtual, MediaConnected: true, Alias: "xray_tun", Description: "Wintun Userspace Tunnel"},
			// Another VPN TUN adapter
			{InterfaceIndex: 50, NextHop: unspec4, RouteMetric: 0, IfaceMetric: 5, IfType: winIfTypePropVirtual, MediaConnected: true, Alias: "singbox_tun", Description: "Wintun Userspace Tunnel"},
			// Real Ethernet NIC
			{InterfaceIndex: 12, NextHop: gw4, RouteMetric: 0, IfaceMetric: 25, IfType: winIfTypeEthernetCSMACD, Hardware: true, MediaConnected: true, Alias: "Ethernet", Description: "Realtek PCIe GbE Family Controller"},
		}
		if got := selectWindowsOutboundInterface(48, candidates); got != 12 {
			t.Fatalf("got interface %d, want Ethernet 12", got)
		}
	})

	t.Run("prefers lowest metric between real Ethernet and Wi-Fi", func(t *testing.T) {
		candidates := []winOutboundRouteCandidate{
			{InterfaceIndex: 12, NextHop: gw4, RouteMetric: 0, IfaceMetric: 25, IfType: winIfTypeEthernetCSMACD, Hardware: true, MediaConnected: true, Alias: "Ethernet", Description: "Intel(R) Ethernet Controller"},
			{InterfaceIndex: 15, NextHop: gw4, RouteMetric: 0, IfaceMetric: 50, IfType: winIfTypeIEEE80211, Hardware: true, MediaConnected: true, Alias: "WLAN", Description: "Intel(R) Wi-Fi 6E AX211"},
		}
		if got := selectWindowsOutboundInterface(48, candidates); got != 12 {
			t.Fatalf("got interface %d, want Ethernet 12 (lower metric than Wi-Fi)", got)
		}
	})

	t.Run("prefers hardware Wi-Fi over Hyper-V/WSL virtual switch with lower metric", func(t *testing.T) {
		candidates := []winOutboundRouteCandidate{
			{InterfaceIndex: 20, NextHop: gw4, RouteMetric: 0, IfaceMetric: 15, IfType: winIfTypeEthernetCSMACD, Hardware: false, MediaConnected: true, Alias: "vEthernet (WSL)", Description: "Hyper-V Virtual Ethernet Adapter"},
			{InterfaceIndex: 15, NextHop: gw4, RouteMetric: 0, IfaceMetric: 35, IfType: winIfTypeIEEE80211, Hardware: true, MediaConnected: true, Alias: "WLAN", Description: "Intel(R) Wi-Fi 6E AX211"},
		}
		if got := selectWindowsOutboundInterface(48, candidates); got != 15 {
			t.Fatalf("got interface %d, want hardware Wi-Fi 15", got)
		}
	})

	t.Run("prefers IPv4 hardware NIC over IPv6-only route and ignores disconnected links", func(t *testing.T) {
		candidates := []winOutboundRouteCandidate{
			{InterfaceIndex: 10, NextHop: gw4, RouteMetric: 0, IfaceMetric: 5, IfType: winIfTypeEthernetCSMACD, Hardware: true, MediaConnected: false, Alias: "Ethernet", Description: "Unplugged NIC"},
			{InterfaceIndex: 11, IsIPv6: true, NextHop: gw6, RouteMetric: 0, IfaceMetric: 10, IfType: winIfTypeEthernetCSMACD, Hardware: true, MediaConnected: true, Alias: "IPv6-Only", Description: "IPv6 Uplink"},
			{InterfaceIndex: 12, NextHop: gw4, RouteMetric: 0, IfaceMetric: 35, IfType: winIfTypeIEEE80211, Hardware: true, MediaConnected: true, Alias: "WLAN", Description: "Wi-Fi"},
		}
		if got := selectWindowsOutboundInterface(48, candidates); got != 12 {
			t.Fatalf("got interface %d, want IPv4 WLAN 12", got)
		}
	})

	t.Run("allows PPPoE dial-up with unspecified next hop", func(t *testing.T) {
		candidates := []winOutboundRouteCandidate{
			{InterfaceIndex: 31, NextHop: unspec4, RouteMetric: 0, IfaceMetric: 20, IfType: winIfTypePPP, Hardware: false, MediaConnected: true, Alias: "Broadband Connection", Description: "WAN Miniport (PPPOE)"},
		}
		if got := selectWindowsOutboundInterface(48, candidates); got != 31 {
			t.Fatalf("got interface %d, want PPPoE 31", got)
		}
	})

	t.Run("handles uint32 metric overflow safely", func(t *testing.T) {
		candidates := []winOutboundRouteCandidate{
			{InterfaceIndex: 11, NextHop: gw4, RouteMetric: ^uint32(0), IfaceMetric: 25, IfType: winIfTypeEthernetCSMACD, Hardware: true, MediaConnected: true, Alias: "BogusMetric", Description: "Realtek"},
			{InterfaceIndex: 12, NextHop: gw4, RouteMetric: 0, IfaceMetric: 40, IfType: winIfTypeEthernetCSMACD, Hardware: true, MediaConnected: true, Alias: "GoodNIC", Description: "Intel"},
		}
		if got := selectWindowsOutboundInterface(48, candidates); got != 12 {
			t.Fatalf("got interface %d, want GoodNIC 12 without uint32 overflow", got)
		}
	})

	t.Run("breaks equal-metric ties by dual-stack then wired Ethernet", func(t *testing.T) {
		candidates := []winOutboundRouteCandidate{
			{InterfaceIndex: 15, NextHop: gw4, RouteMetric: 0, IfaceMetric: 25, IfType: winIfTypeIEEE80211, Hardware: true, MediaConnected: true, Alias: "WLAN", Description: "Wi-Fi"},
			{InterfaceIndex: 17, NextHop: gw4, RouteMetric: 0, IfaceMetric: 25, IfType: winIfTypeEthernetCSMACD, Hardware: true, MediaConnected: true, Alias: "以太网", Description: "Realtek PCIe GbE"},
			{InterfaceIndex: 17, IsIPv6: true, NextHop: gw6, RouteMetric: 256, IfaceMetric: 25, IfType: winIfTypeEthernetCSMACD, Hardware: true, MediaConnected: true, Alias: "以太网", Description: "Realtek PCIe GbE"},
		}
		if got := selectWindowsOutboundInterface(12, candidates); got != 17 {
			t.Fatalf("got interface %d, want dual-stack wired Ethernet 17", got)
		}
	})
}
