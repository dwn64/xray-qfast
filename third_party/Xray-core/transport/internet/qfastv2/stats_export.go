package qfastv2

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet/qfastv2/congestion/bbrv3"
)

const (
	statsEnvVar       = "QFASTV2_STATS_FILE"
	owdUnavailableVal = uint32(0xFFFFFFFF)
)

type quicTotals struct {
	packetsSent, packetsLost, packetsRecv uint64
	bytesSent, bytesLost, bytesRecv       uint64
	streamFrameRetx, streamByteRetx       uint64
	fecTxSources, fecTxRepairs            uint64
	fecRxRecovered, fecRxDupDropped       uint64
}

func (t *quicTotals) addConnStats(cs quic.ConnectionStats) {
	t.packetsSent += cs.PacketsSent
	t.packetsLost += cs.PacketsLost
	t.packetsRecv += cs.PacketsReceived
	t.bytesSent += cs.BytesSent
	t.bytesLost += cs.BytesLost
	t.bytesRecv += cs.BytesReceived
	t.streamFrameRetx += cs.StreamFramesRetransmitted
	t.streamByteRetx += cs.StreamBytesRetransmitted
}

func (t *quicTotals) addFECStats(fs quic.QFastFECStats) {
	t.fecTxSources += fs.TxSources
	t.fecTxRepairs += fs.TxRepairs
	t.fecRxRecovered += fs.RxRecovered
	t.fecRxDupDropped += fs.RxDupDropped
}

type fecLiveMetrics struct {
	FECStreamRedundancyBps uint16 `json:"fec_stream_red_bps"`
	FECDgramRedundancyBps  uint16 `json:"fec_dgram_red_bps"`
	FECPhysLossBps         uint16 `json:"fec_phys_loss_bps"`
	FECBurstLenX100        uint16 `json:"fec_burst_len_x100"`
	FECPeerOWDDeltaMs      int    `json:"fec_peer_owd_delta_ms"`
	FECLocalOWDDeltaMs     int    `json:"fec_local_owd_delta_ms"`
}

type ccLiveMetrics struct {
	CCState      string  `json:"cc_state,omitempty"`
	CCPacingMbps float64 `json:"cc_pacing_mbps,omitempty"`
	CCMaxBWMbps  float64 `json:"cc_max_bw_mbps,omitempty"`
	CCSafeBWMbps float64 `json:"cc_safe_bw_mbps,omitempty"`
	CCQueueMs    uint32  `json:"cc_queue_ms,omitempty"`
	CCInPolicer  bool    `json:"cc_in_policer,omitempty"`
	CCInCongDrop bool    `json:"cc_in_cong_drop,omitempty"`
}

type statsMetrics struct {
	ActiveConns           int     `json:"active_conns"`
	ActiveQUICPacketsSent uint64  `json:"active_quic_packets_sent"`
	ActiveQUICPacketsLost uint64  `json:"active_quic_packets_lost"`
	QUICPacketsSent       uint64  `json:"quic_packets_sent"`
	QUICPacketsLost       uint64  `json:"quic_packets_lost"`
	QUICPacketsRecv       uint64  `json:"quic_packets_recv"`
	QUICBytesSent         uint64  `json:"quic_bytes_sent"`
	QUICBytesLost         uint64  `json:"quic_bytes_lost"`
	QUICBytesRecv         uint64  `json:"quic_bytes_recv"`
	QUICLostPct           float64 `json:"quic_lost_pct"`
	QUICStreamFramesRetx  uint64  `json:"quic_stream_frames_retx"`
	QUICStreamBytesRetx   uint64  `json:"quic_stream_bytes_retx"`
	QUICStreamRetxPct     float64 `json:"quic_stream_retx_pct"`
	MinRTTMs              float64 `json:"min_rtt_ms"`
	SmoothedRTTMs         float64 `json:"srtt_ms"`
	MeanDeviationMs       float64 `json:"rtt_dev_ms"`
	FECTxSources          uint64  `json:"fec_tx_sources"`
	FECTxRepairs          uint64  `json:"fec_tx_repairs"`
	FECRxRecovered        uint64  `json:"fec_rx_recovered"`
	FECRxDupDropped       uint64  `json:"fec_rx_dup_dropped"`
	fecLiveMetrics
	PathMTU uint16 `json:"path_mtu"`
	ccLiveMetrics
}

func (m *statsMetrics) addCounters(o *statsMetrics) {
	m.ActiveConns += o.ActiveConns
	m.ActiveQUICPacketsSent += o.ActiveQUICPacketsSent
	m.ActiveQUICPacketsLost += o.ActiveQUICPacketsLost
	m.QUICPacketsSent += o.QUICPacketsSent
	m.QUICPacketsLost += o.QUICPacketsLost
	m.QUICPacketsRecv += o.QUICPacketsRecv
	m.QUICBytesSent += o.QUICBytesSent
	m.QUICBytesLost += o.QUICBytesLost
	m.QUICBytesRecv += o.QUICBytesRecv
	m.QUICStreamFramesRetx += o.QUICStreamFramesRetx
	m.QUICStreamBytesRetx += o.QUICStreamBytesRetx
	m.FECTxSources += o.FECTxSources
	m.FECTxRepairs += o.FECTxRepairs
	m.FECRxRecovered += o.FECRxRecovered
	m.FECRxDupDropped += o.FECRxDupDropped
}

func (m *statsMetrics) mergeRTT(minMs, srttMs, devMs float64) {
	if minMs > 0 && (m.MinRTTMs == 0 || minMs < m.MinRTTMs) {
		m.MinRTTMs = minMs
	}
	m.SmoothedRTTMs, m.MeanDeviationMs = max(m.SmoothedRTTMs, srttMs), max(m.MeanDeviationMs, devMs)
}

func (m *statsMetrics) copyLiveFrom(src *statsMetrics, onlyIfEmpty bool) {
	hasFEC := src.FECStreamRedundancyBps > 0 || src.FECDgramRedundancyBps > 0 || src.FECPhysLossBps > 0
	if hasFEC && (!onlyIfEmpty || (m.FECStreamRedundancyBps == 0 && m.FECDgramRedundancyBps == 0)) {
		m.fecLiveMetrics = src.fecLiveMetrics
	}
	if src.PathMTU > 0 && (!onlyIfEmpty || m.PathMTU == 0) {
		m.PathMTU = src.PathMTU
	}
	if src.CCState != "" && (!onlyIfEmpty || m.CCState == "") {
		m.ccLiveMetrics = src.ccLiveMetrics
	}
}

func (m *statsMetrics) finalizeRates() {
	if m.QUICPacketsSent > 0 {
		m.QUICLostPct = float64(m.QUICPacketsLost) * 100.0 / float64(m.QUICPacketsSent)
	}
	if m.QUICBytesSent > 0 {
		m.QUICStreamRetxPct = float64(m.QUICStreamBytesRetx) * 100.0 / float64(m.QUICBytesSent)
	}
}

type instanceStatsSnapshot struct {
	ID   string `json:"id"`
	Role string `json:"role"`
	statsMetrics
}

type runtimeStatsSnapshot struct {
	Role            string `json:"role"`
	TimestampUnixMs int64  `json:"ts_ms"`
	statsMetrics
	Instances map[string]instanceStatsSnapshot `json:"instances,omitempty"`
}

type statsSource struct {
	id, role   string
	snapshotFn func() ([]*quic.Conn, quicTotals)
	ccSnapFn   func() (bbrv3.Stats, bool)
}

func fmtOWD(v uint32) int {
	if v == owdUnavailableVal {
		return -1
	}
	return int(v)
}

func (s *statsSource) collect() instanceStatsSnapshot {
	out := instanceStatsSnapshot{ID: s.id, Role: s.role}
	var cum quicTotals
	var conns []*quic.Conn
	if s.snapshotFn != nil {
		conns, cum = s.snapshotFn()
	}
	for _, c := range conns {
		if c == nil {
			continue
		}
		cs := c.ConnectionStats()
		fs := c.QFastFECStats()
		out.ActiveConns++
		out.ActiveQUICPacketsSent += cs.PacketsSent
		out.ActiveQUICPacketsLost += cs.PacketsLost
		cum.addConnStats(cs)
		cum.addFECStats(fs)
		if cs.HasRTTMeasurement {
			out.mergeRTT(
				float64(cs.MinRTT.Microseconds())/1000.0,
				float64(cs.SmoothedRTT.Microseconds())/1000.0,
				float64(cs.MeanDeviation.Microseconds())/1000.0,
			)
		}
		if mtu := c.PathMTU(); mtu > 0 {
			out.PathMTU = max(out.PathMTU, mtu)
		}
		candFEC := fecLiveMetrics{
			FECStreamRedundancyBps: fs.StreamRedundancyBps,
			FECDgramRedundancyBps:  fs.DgramRedundancyBps,
			FECPhysLossBps:         fs.PhysLossBps,
			FECBurstLenX100:        fs.BurstLenX100,
			FECPeerOWDDeltaMs:      fmtOWD(fs.PeerOWDDeltaMs),
			FECLocalOWDDeltaMs:     fmtOWD(fs.LocalOWDDeltaMs),
		}
		candHasFEC := candFEC.FECStreamRedundancyBps > 0 || candFEC.FECDgramRedundancyBps > 0 || candFEC.FECPhysLossBps > 0
		outHasFEC := out.FECStreamRedundancyBps > 0 || out.FECDgramRedundancyBps > 0 || out.FECPhysLossBps > 0
		if candHasFEC || !outHasFEC {
			out.fecLiveMetrics = candFEC
		}
	}
	if s.ccSnapFn != nil {
		if st, ok := s.ccSnapFn(); ok {
			out.ccLiveMetrics = ccLiveMetrics{
				CCState:      st.State,
				CCPacingMbps: float64(st.PacingBps) * 8 / 1e6,
				CCMaxBWMbps:  float64(st.MaxBWBps) * 8 / 1e6,
				CCSafeBWMbps: float64(st.SafeBps) * 8 / 1e6,
				CCQueueMs:    st.QueueMs,
				CCInPolicer:  st.InPolicer,
				CCInCongDrop: st.InCongDrop,
			}
		}
	}
	out.QUICPacketsSent, out.QUICPacketsLost, out.QUICPacketsRecv = cum.packetsSent, cum.packetsLost, cum.packetsRecv
	out.QUICBytesSent, out.QUICBytesLost, out.QUICBytesRecv = cum.bytesSent, cum.bytesLost, cum.bytesRecv
	out.QUICStreamFramesRetx, out.QUICStreamBytesRetx = cum.streamFrameRetx, cum.streamByteRetx
	out.FECTxSources, out.FECTxRepairs = cum.fecTxSources, cum.fecTxRepairs
	out.FECRxRecovered, out.FECRxDupDropped = cum.fecRxRecovered, cum.fecRxDupDropped
	out.finalizeRates()
	return out
}

type pathStatsAggregator struct {
	mu                sync.Mutex
	path, lastRole    string
	sources           map[string]*statsSource
	retired, lastLive statsMetrics
	running           bool
}

var (
	statsAggMu  sync.Mutex
	statsAggMap = make(map[string]*pathStatsAggregator)
	statsSeq    atomic.Uint64
)

func (a *pathStatsAggregator) flushLocked() {
	snap := runtimeStatsSnapshot{TimestampUnixMs: time.Now().UnixMilli(), statsMetrics: a.retired}
	snap.ActiveConns, snap.ActiveQUICPacketsSent, snap.ActiveQUICPacketsLost = 0, 0, 0
	if len(a.sources) > 0 {
		snap.Instances = make(map[string]instanceStatsSnapshot, len(a.sources))
	}
	seenRole := ""
	for id, src := range a.sources {
		inst := src.collect()
		snap.Instances[id] = inst
		if seenRole == "" {
			seenRole = inst.Role
		} else if seenRole != inst.Role {
			seenRole = "mixed"
		}
		snap.addCounters(&inst.statsMetrics)
		snap.mergeRTT(inst.MinRTTMs, inst.SmoothedRTTMs, inst.MeanDeviationMs)
		snap.copyLiveFrom(&inst.statsMetrics, inst.ActiveConns == 0)
	}
	if snap.ActiveConns > 0 {
		// While connections are active, allow live FEC redundancy to reflect decay to 0%
		// without clobbering across multiple sources during aggregation.
		a.lastLive.fecLiveMetrics = snap.fecLiveMetrics
	}
	a.lastLive.copyLiveFrom(&snap.statsMetrics, false)
	snap.copyLiveFrom(&a.lastLive, true)
	if seenRole != "" {
		a.lastRole = seenRole
	}
	snap.Role = a.lastRole
	snap.finalizeRates()
	if data, err := json.Marshal(snap); err == nil {
		if tmp := a.path + ".tmp"; os.WriteFile(tmp, data, 0644) == nil {
			_ = os.Rename(tmp, a.path)
		}
	}
}

func (a *pathStatsAggregator) runLoop() {
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		a.mu.Lock()
		if len(a.sources) == 0 {
			a.running = false
			a.mu.Unlock()
			return
		}
		a.flushLocked()
		a.mu.Unlock()
	}
}

func startStatsExporter(
	role, keyPrefix string, stop <-chan struct{},
	snapshotFn func() ([]*quic.Conn, quicTotals),
	ccSnapFn ...func() (bbrv3.Stats, bool),
) <-chan struct{} {
	path := os.Getenv(statsEnvVar)
	if path == "" {
		return nil
	}
	var ccf func() (bbrv3.Stats, bool)
	if len(ccSnapFn) > 0 {
		ccf = ccSnapFn[0]
	}
	id := fmt.Sprintf("%s#%d", keyPrefix, statsSeq.Add(1))
	src := &statsSource{id: id, role: role, snapshotFn: snapshotFn, ccSnapFn: ccf}

	statsAggMu.Lock()
	agg := statsAggMap[path]
	if agg == nil {
		agg = &pathStatsAggregator{path: path, sources: make(map[string]*statsSource)}
		statsAggMap[path] = agg
	}
	statsAggMu.Unlock()

	agg.mu.Lock()
	agg.sources[id], agg.lastRole = src, src.role
	if !agg.running {
		agg.running = true
		go agg.runLoop()
	}
	agg.flushLocked()
	agg.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-stop
		agg.mu.Lock()
		if cur, ok := agg.sources[id]; ok {
			final := cur.collect()
			agg.retired.addCounters(&final.statsMetrics)
			agg.lastLive.copyLiveFrom(&final.statsMetrics, false)
			delete(agg.sources, id)
			agg.flushLocked()
		}
		agg.mu.Unlock()
	}()
	return done
}
