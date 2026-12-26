package model

type NftForwardConfig struct {
	Id                int    `json:"id" gorm:"primaryKey" example:"1"`
	Enabled           bool   `json:"enabled" gorm:"not null;default:true" example:"true"`
	NftTableName      string `json:"nftTableName" gorm:"column:nft_table_name;size:64;not null;default:xui_nft_forward" example:"xui_nft_forward"`
	AutoApplyOnBoot   bool   `json:"autoApplyOnBoot" gorm:"not null;default:true" example:"true"`
	AutoReconcile     bool   `json:"autoReconcile" gorm:"not null;default:true" example:"true"`
	AutoSysctl        bool   `json:"autoSysctl" gorm:"not null;default:true" example:"true"`
	GlobalMssClamp    bool   `json:"globalMssClamp" gorm:"not null;default:true" example:"true"`
	AcceptForward     bool   `json:"acceptForward" gorm:"not null;default:true" example:"true"`
	AllowPanelPort    bool   `json:"allowPanelPort" gorm:"not null;default:false" example:"false"`
	FlowtableEnabled  bool   `json:"flowtableEnabled" gorm:"not null;default:false" example:"false"`
	FlowtableDevices  string `json:"flowtableDevices" gorm:"type:text;not null;default:''" example:"eth0"`
	DdnsIntervalSec   int    `json:"ddnsIntervalSec" gorm:"not null;default:60" example:"60"`
	HealthIntervalSec int    `json:"healthIntervalSec" gorm:"not null;default:30" example:"30"`
	HealthTimeoutMs   int    `json:"healthTimeoutMs" gorm:"not null;default:3000" example:"3000"`
	GlobalAllowlist   string `json:"globalAllowlist" gorm:"type:text;not null;default:''" example:"198.51.100.1"`
	GlobalBlocklist   string `json:"globalBlocklist" gorm:"type:text;not null;default:''" example:"203.0.113.0/24"`
	UpdatedAt         int64  `json:"updatedAt" gorm:"autoUpdateTime:milli" example:"1700000000000"`
}

func DefaultNftForwardConfig() NftForwardConfig {
	return NftForwardConfig{
		Id:                1,
		Enabled:           true,
		NftTableName:      "xui_nft_forward",
		AutoApplyOnBoot:   true,
		AutoReconcile:     true,
		AutoSysctl:        true,
		GlobalMssClamp:    true,
		AcceptForward:     true,
		AllowPanelPort:    false,
		FlowtableEnabled:  false,
		FlowtableDevices:  "",
		DdnsIntervalSec:   60,
		HealthIntervalSec: 30,
		HealthTimeoutMs:   3000,
		GlobalAllowlist:   "",
		GlobalBlocklist:   "",
	}
}

type NftForwardRule struct {
	Id                 int    `json:"id" gorm:"primaryKey;autoIncrement" example:"1"`
	Name               string `json:"name" gorm:"size:128;not null;index" example:"HK-BGP-Relay-01"`
	GroupName          string `json:"groupName" gorm:"size:64;not null;default:'';index" example:"HK-Relay"`
	Note               string `json:"note" gorm:"type:text;not null;default:''" example:"Primary Hong Kong transit node"`
	Enabled            bool   `json:"enabled" gorm:"not null;default:true;index" example:"true"`
	PausedReason       string `json:"pausedReason" gorm:"size:32;not null;default:''" example:""`
	SortOrder          int    `json:"sortOrder" gorm:"not null;default:1;index" example:"1"`
	Mode               string `json:"mode" gorm:"size:24;not null;default:dnat" example:"dnat"`
	Protocol           string `json:"protocol" gorm:"size:16;not null;default:both" example:"both"`
	AddressFamily      string `json:"addressFamily" gorm:"size:16;not null;default:auto" example:"auto"`
	ListenAddr         string `json:"listenAddr" gorm:"size:128;not null;default:''" example:""`
	ListenInterface    string `json:"listenInterface" gorm:"size:32;not null;default:''" example:"eth0"`
	ListenPort         string `json:"listenPort" gorm:"size:256;not null" example:"10001"`
	TargetAddr         string `json:"targetAddr" gorm:"size:255;not null;default:''" example:"203.0.113.20"`
	TargetPort         int    `json:"targetPort" gorm:"not null;default:0" example:"443"`
	TargetPortEnd      int    `json:"targetPortEnd" gorm:"not null;default:0" example:"0"`
	TargetsJson        string `json:"targetsJson" gorm:"type:text;not null;default:'[]'" example:"[]"`
	LbStrategy         string `json:"lbStrategy" gorm:"size:24;not null;default:round_robin" example:"round_robin"`
	SnatMode           string `json:"snatMode" gorm:"size:24;not null;default:masquerade" example:"masquerade"`
	SnatAddr           string `json:"snatAddr" gorm:"size:128;not null;default:''" example:""`
	SnatAddrV6         string `json:"snatAddrV6" gorm:"size:128;not null;default:''" example:""`
	OutInterface       string `json:"outInterface" gorm:"size:32;not null;default:''" example:""`
	HairpinNat         bool   `json:"hairpinNat" gorm:"not null;default:false" example:"false"`
	MssClamp           bool   `json:"mssClamp" gorm:"not null;default:true" example:"true"`
	Dscp               int    `json:"dscp" gorm:"not null;default:0" example:"0"`
	MaxConn            int    `json:"maxConn" gorm:"not null;default:0" example:"0"`
	UpRateKBps         int64  `json:"upRateKBps" gorm:"not null;default:0" example:"0"`
	DownRateKBps       int64  `json:"downRateKBps" gorm:"not null;default:0" example:"0"`
	AllowedSources     string `json:"allowedSources" gorm:"type:text;not null;default:''" example:""`
	BlockedSources     string `json:"blockedSources" gorm:"type:text;not null;default:''" example:""`
	UpBytes            int64  `json:"upBytes" gorm:"not null;default:0" example:"1048576"`
	DownBytes          int64  `json:"downBytes" gorm:"not null;default:0" example:"10485760"`
	UpPackets          int64  `json:"upPackets" gorm:"not null;default:0" example:"1200"`
	DownPackets        int64  `json:"downPackets" gorm:"not null;default:0" example:"8400"`
	QuotaBytes         int64  `json:"quotaBytes" gorm:"not null;default:0" example:"0"`
	QuotaDirection     string `json:"quotaDirection" gorm:"size:16;not null;default:both" example:"both"`
	ExpiryTime         int64  `json:"expiryTime" gorm:"not null;default:0" example:"0"`
	TrafficReset       string `json:"trafficReset" gorm:"size:16;not null;default:never" example:"never"`
	TrafficResetDay    int    `json:"trafficResetDay" gorm:"not null;default:1" example:"1"`
	LastResetAt        int64  `json:"lastResetAt" gorm:"not null;default:0" example:"0"`
	ResolvedIpv4       string `json:"resolvedIpv4" gorm:"size:64;not null;default:''" example:"203.0.113.20"`
	ResolvedIpv6       string `json:"resolvedIpv6" gorm:"size:128;not null;default:''" example:""`
	LastResolvedAt     int64  `json:"lastResolvedAt" gorm:"not null;default:0" example:"1700000000000"`
	ResolveError       string `json:"resolveError" gorm:"type:text;not null;default:''" example:""`
	HealthCheckEnabled bool   `json:"healthCheckEnabled" gorm:"not null;default:true" example:"true"`
	HealthStatus       string `json:"healthStatus" gorm:"size:24;not null;default:unknown" example:"healthy"`
	LatencyMs          int    `json:"latencyMs" gorm:"not null;default:0" example:"15"`
	LastCheckedAt      int64  `json:"lastCheckedAt" gorm:"not null;default:0" example:"1700000000000"`
	HealthError        string `json:"healthError" gorm:"type:text;not null;default:''" example:""`
	CreatedAt          int64  `json:"createdAt" gorm:"autoCreateTime:milli" example:"1700000000000"`
	UpdatedAt          int64  `json:"updatedAt" gorm:"autoUpdateTime:milli" example:"1700000000000"`
}
