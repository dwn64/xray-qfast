package congestion

import (
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/transport/internet/qfastv2/congestion/bbrv3"
	"github.com/xtls/xray-core/transport/internet/qfastv2/congestion/brutal"
)

func attachCC(conn *quic.Conn, cc congestion.CongestionControl) {
	if initSz := conn.InitialPacketSize(); initSz > 0 {
		cc.SetMaxDatagramSize(initSz)
	}
	conn.SetCongestionControl(cc)
}

// UseBBRv3 installs QFAST V2's BBRv3-QFast congestion controller on conn and couples it
// directly with native In-QUIC FEC and OWD telemetry hooks.
func UseBBRv3(conn *quic.Conn, cfg bbrv3.Config) *bbrv3.Sender {
	s := bbrv3.NewSender(cfg)
	attachCC(conn, s)
	conn.SetQFastCCHooks(s.InCongestionTailDrop, s.InFastProbe, s.OnOWDFeedback)
	return s
}

// UseBrutal installs the fixed-rate Brutal sender directly on conn (FEC repair packets
// are natively counted in QUIC bytes-in-flight and pacing budget).
func UseBrutal(conn *quic.Conn, wireBps uint64, enableLossComp bool) {
	attachCC(conn, brutal.NewBrutalSender(wireBps, !enableLossComp))
	conn.SetQFastCCHooks(nil, nil, nil)
}
