package clashapi

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/stretchr/testify/require"
)

type testQUICOutbound struct {
	adapter.Outbound
	stats  adapter.QUICStats
	active bool
}

func (o *testQUICOutbound) QUICStats() (adapter.QUICStats, bool) {
	return o.stats, o.active
}

type testPlainOutbound struct {
	adapter.Outbound
}

func TestQUICInfo(t *testing.T) {
	t.Parallel()
	require.Nil(t, quicInfo(&testPlainOutbound{}))
	outbound := &testQUICOutbound{stats: adapter.QUICStats{
		Connection: 2, PeerPacketsReceived: 1000, PeerPacketsMissing: 7, SmoothedRTT: 51500 * time.Microsecond, PacketsDropped: 5, DatagramsDropped: 3,
	}}
	require.Nil(t, quicInfo(outbound))
	outbound.active = true
	require.Equal(t, map[string]any{
		"connection": uint64(2), "received": uint64(1000), "missing": uint64(7), "dropped": uint64(5), "datagramsDropped": uint64(3), "rtt": int64(51),
	}, quicInfo(outbound))
}
