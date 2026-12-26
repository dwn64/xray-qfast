package nftforward

const (
	DefaultTableName = "xui_nft_forward"

	ConntrackMarkMask   uint32 = 0xfff00000
	ConntrackMarkPrefix uint32 = 0x58500000
	MaxRuleMarkID       int    = 0x000fffff

	ModeDNAT        = "dnat"
	ModeRedirect    = "redirect"
	ModeLoadBalance = "load_balance"

	ProtoBoth = "both"
	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"

	FamilyAuto = "auto"
	FamilyIPv4 = "ipv4"
	FamilyIPv6 = "ipv6"
	FamilyDual = "dual"

	SNATMasquerade = "masquerade"
	SNATStatic     = "snat"
	SNATNone       = "none"

	LBRoundRobin = "round_robin"
	LBSourceHash = "source_hash"
	LBRandom     = "random"
	LBFailover   = "failover"

	MaxShiftedPortRangeSize = 1024
)

func RuleMark(id int) uint32 {
	if id <= 0 || id > MaxRuleMarkID {
		return 0
	}
	return ConntrackMarkPrefix | uint32(id)
}

func RuleIDFromMark(mark uint32) (int, bool) {
	if (mark & ConntrackMarkMask) != ConntrackMarkPrefix {
		return 0, false
	}
	id := int(mark & ^ConntrackMarkMask)
	return id, id > 0
}

type TargetEndpoint struct {
	Address      string `json:"address" example:"203.0.113.20"`
	Port         int    `json:"port" example:"443"`
	Weight       int    `json:"weight" example:"1"`
	Backup       bool   `json:"backup" example:"false"`
	Enabled      bool   `json:"enabled" example:"true"`
	ResolvedIPv4 string `json:"resolvedIpv4" example:"203.0.113.20"`
	ResolvedIPv6 string `json:"resolvedIpv6" example:""`
	Healthy      *bool  `json:"healthy,omitempty"`
	LatencyMs    int    `json:"latencyMs" example:"14"`
	LastError    string `json:"lastError" example:""`
}

type CompileRule struct {
	ID              int
	Name            string
	Enabled         bool
	PausedReason    string
	Mode            string
	Protocol        string
	AddressFamily   string
	ListenAddr      string
	ListenInterface string
	ListenPort      string
	TargetAddr      string
	TargetPort      int
	TargetPortEnd   int
	ResolvedIPv4    string
	ResolvedIPv6    string
	Targets         []TargetEndpoint
	LBStrategy      string
	SNATMode        string
	SNATAddr        string
	SNATAddrV6      string
	OutInterface    string
	HairpinNAT      bool
	MSSClamp        bool
	DSCP            int
	MaxConn         int
	UpRateKBps      int64
	DownRateKBps    int64
	AllowedSources  []string
	BlockedSources  []string
	SeedUpPackets   uint64
	SeedUpBytes     uint64
	SeedDownPackets uint64
	SeedDownBytes   uint64
}

type EngineSpec struct {
	Enabled          bool
	TableName        string
	GlobalMSSClamp   bool
	AcceptForward    bool
	FlowtableEnabled bool
	FlowtableDevices []string
	GlobalAllowlist  []string
	GlobalBlocklist  []string
}

type CompileResult struct {
	TableName       string
	Script          string
	ActiveRuleCount int
	RuleSnippets    map[int]string
	Warnings        []string
}

type RuleCounterSnapshot struct {
	UpPackets   uint64 `json:"upPackets" example:"120"`
	UpBytes     uint64 `json:"upBytes" example:"65536"`
	DownPackets uint64 `json:"downPackets" example:"240"`
	DownBytes   uint64 `json:"downBytes" example:"524288"`
}

type NftTableSummary struct {
	Family  string `json:"family" example:"inet"`
	Name    string `json:"name" example:"xui_nft_forward"`
	Managed bool   `json:"managed" example:"true"`
}

type ConntrackEntry struct {
	RuleID     int    `json:"ruleId" example:"1"`
	RuleName   string `json:"ruleName" example:"HK-BGP-Relay"`
	Family     string `json:"family" example:"ipv4"`
	Protocol   string `json:"protocol" example:"tcp"`
	State      string `json:"state" example:"ESTABLISHED"`
	TimeoutSec int    `json:"timeoutSec" example:"431995"`
	ClientAddr string `json:"clientAddr" example:"198.51.100.42"`
	ClientPort int    `json:"clientPort" example:"53412"`
	ListenAddr string `json:"listenAddr" example:"192.0.2.10"`
	ListenPort int    `json:"listenPort" example:"10001"`
	TargetAddr string `json:"targetAddr" example:"203.0.113.20"`
	TargetPort int    `json:"targetPort" example:"443"`
	UpPackets  uint64 `json:"upPackets" example:"18"`
	UpBytes    uint64 `json:"upBytes" example:"3240"`
	DownPacket uint64 `json:"downPackets" example:"24"`
	DownBytes  uint64 `json:"downBytes" example:"49152"`
}

type SysctlStatus struct {
	IPv4Forward      bool   `json:"ipv4Forward" example:"true"`
	IPv6Forward      bool   `json:"ipv6Forward" example:"true"`
	ConntrackCount   int64  `json:"conntrackCount" example:"128"`
	ConntrackMax     int64  `json:"conntrackMax" example:"262144"`
	SysctlWritableV4 bool   `json:"sysctlWritableV4" example:"true"`
	SysctlWritableV6 bool   `json:"sysctlWritableV6" example:"true"`
	KernelRelease    string `json:"kernelRelease" example:"6.8.0"`
}

type DiagnosticCheck struct {
	Key        string `json:"key" example:"nft_binary"`
	Status     string `json:"status" example:"ok"`
	Title      string `json:"title" example:"nftables CLI"`
	Detail     string `json:"detail" example:"nftables v1.1.6"`
	Suggestion string `json:"suggestion" example:""`
}

type DiagnosticReport struct {
	Healthy            bool              `json:"healthy" example:"true"`
	NftAvailable       bool              `json:"nftAvailable" example:"true"`
	NftVersion         string            `json:"nftVersion" example:"nftables v1.1.6"`
	NetlinkPermitted   bool              `json:"netlinkPermitted" example:"true"`
	FlowtableSupported bool              `json:"flowtableSupported" example:"false"`
	TableActive        bool              `json:"tableActive" example:"true"`
	OtherTables        []NftTableSummary `json:"otherTables"`
	Sysctl             SysctlStatus      `json:"sysctl"`
	Checks             []DiagnosticCheck `json:"checks"`
}

type TargetProbeResult struct {
	Address      string `json:"address" example:"203.0.113.20"`
	Port         int    `json:"port" example:"443"`
	ResolvedIPv4 string `json:"resolvedIpv4" example:"203.0.113.20"`
	ResolvedIPv6 string `json:"resolvedIpv6" example:""`
	Reachable    bool   `json:"reachable" example:"true"`
	LatencyMs    int    `json:"latencyMs" example:"15"`
	Error        string `json:"error" example:""`
}

type QuickRuleDraft struct {
	Name       string `json:"name" example:"HK-Node-1"`
	Mode       string `json:"mode" example:"dnat"`
	Protocol   string `json:"protocol" example:"both"`
	ListenPort string `json:"listenPort" example:"10001"`
	TargetAddr string `json:"targetAddr" example:"203.0.113.20"`
	TargetPort int    `json:"targetPort" example:"443"`
}
