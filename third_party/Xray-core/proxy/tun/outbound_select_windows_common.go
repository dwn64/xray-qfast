package tun

import (
	"net/netip"
	"strings"
)

// Windows IANA interface types (ipifcons.h) used for outbound interface selection.
const (
	winIfTypeEthernetCSMACD   = 6
	winIfTypePPP              = 23
	winIfTypeSoftwareLoopback = 24
	winIfTypePropVirtual      = 53
	winIfTypeIEEE80211        = 71
	winIfTypeTunnel           = 131
	winIfTypeWWANPP           = 243
	winIfTypeWWANPP2          = 244
)

type winOutboundRouteCandidate struct {
	InterfaceIndex uint32
	IsIPv6         bool
	NextHop        netip.Addr
	RouteMetric    uint32
	IfaceMetric    uint32
	IfType         uint32
	Hardware       bool
	MediaConnected bool
	Alias          string
	Description    string
}

var windowsTunAdapterKeywords = []string{
	"wintun",
	"xray_tun",
	"singbox_tun",
	"wintunsingbox",
	"mihomo",
	"clash",
	"wireguard",
	"tailscale",
	"zerotier",
	"tap-windows",
	"openvpn",
	"utun",
	"tun2socks",
	"nekobox",
	"flclash",
}

var windowsVirtualSwitchKeywords = []string{
	"vethernet",
	"vmnet",
	"host-only",
	"wsl",
	"docker",
	"bluetooth",
	"km-test",
	"npcap",
	"virtual ethernet",
	"virtual switch",
}

func isWindowsTunAdapter(alias, desc string) bool {
	a := strings.ToLower(alias)
	d := strings.ToLower(desc)
	for _, kw := range windowsTunAdapterKeywords {
		if strings.Contains(a, kw) || strings.Contains(d, kw) {
			return true
		}
	}
	return false
}

func isWindowsVirtualSwitch(c winOutboundRouteCandidate) bool {
	if !c.Hardware && c.IfType != winIfTypePPP && c.IfType != winIfTypeWWANPP && c.IfType != winIfTypeWWANPP2 {
		return true
	}
	a := strings.ToLower(c.Alias)
	d := strings.ToLower(c.Description)
	for _, kw := range windowsVirtualSwitchKeywords {
		if strings.Contains(a, kw) || strings.Contains(d, kw) {
			return true
		}
	}
	return false
}

func isValidWindowsOutboundCandidate(tunIndex uint32, c winOutboundRouteCandidate) bool {
	if c.InterfaceIndex == 0 || c.InterfaceIndex == tunIndex {
		return false
	}
	if !c.MediaConnected {
		return false
	}
	if c.IfType == winIfTypeSoftwareLoopback || c.IfType == winIfTypePropVirtual || c.IfType == winIfTypeTunnel {
		return false
	}
	if isWindowsTunAdapter(c.Alias, c.Description) {
		return false
	}
	// Non-PPP default routes with an unspecified next hop (0.0.0.0 / ::) are on-link
	// virtual/TUN routes rather than real upstream gateways.
	if c.IfType != winIfTypePPP && (!c.NextHop.IsValid() || c.NextHop.IsUnspecified()) {
		return false
	}
	return true
}

// selectWindowsOutboundInterface picks the best Windows escape interface index for
// Xray's own outbound sockets. It strictly rejects the TUN itself, stale/other TUN or
// VPN adapters, loopback interfaces, disconnected links, and on-link default routes
// with an unspecified next hop on non-PPP adapters. Among valid candidates it prefers
// IPv4 over IPv6 and real hardware/PPP/WWAN interfaces over virtual switches, breaking
// ties by lowest combined (route + interface) metric, then dual-stack capability,
// then wired Ethernet over Wi-Fi, then interface index.
func selectWindowsOutboundInterface(tunIndex uint32, candidates []winOutboundRouteCandidate) uint32 {
	hasV4 := make(map[uint32]bool, len(candidates))
	hasV6 := make(map[uint32]bool, len(candidates))
	for _, c := range candidates {
		if !isValidWindowsOutboundCandidate(tunIndex, c) {
			continue
		}
		if c.IsIPv6 {
			hasV6[c.InterfaceIndex] = true
		} else {
			hasV4[c.InterfaceIndex] = true
		}
	}

	bestTier := int(99)
	bestMetric := ^uint64(0)
	bestDualStack := false
	bestWired := false
	var bestIndex uint32

	for _, c := range candidates {
		if !isValidWindowsOutboundCandidate(tunIndex, c) {
			continue
		}

		virtual := isWindowsVirtualSwitch(c)
		tier := 0
		switch {
		case !c.IsIPv6 && !virtual:
			tier = 0
		case !c.IsIPv6 && virtual:
			tier = 1
		case c.IsIPv6 && !virtual:
			tier = 2
		default:
			tier = 3
		}

		metric := uint64(c.RouteMetric) + uint64(c.IfaceMetric)
		dualStack := hasV4[c.InterfaceIndex] && hasV6[c.InterfaceIndex]
		wired := c.IfType == winIfTypeEthernetCSMACD

		better := false
		switch {
		case tier != bestTier:
			better = tier < bestTier
		case metric != bestMetric:
			better = metric < bestMetric
		case dualStack != bestDualStack:
			better = dualStack
		case wired != bestWired:
			better = wired
		default:
			better = bestIndex == 0 || c.InterfaceIndex < bestIndex
		}

		if better {
			bestTier = tier
			bestMetric = metric
			bestDualStack = dualStack
			bestWired = wired
			bestIndex = c.InterfaceIndex
		}
	}

	return bestIndex
}
