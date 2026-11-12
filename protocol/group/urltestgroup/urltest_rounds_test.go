package urltestgroup

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// roundMember is a server that answers a URL test after a while, in memory, and keeps when it was asked.
type roundMember struct {
	*testMember
	access sync.Mutex
	asked  []time.Duration
}

func newRoundMember(tag string, began time.Time, after time.Duration) *roundMember {
	member := &roundMember{}
	member.testMember = newTestMember(C.TypeVLESS, tag, func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		member.access.Lock()
		member.asked = append(member.asked, time.Since(began))
		member.access.Unlock()
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			request, err := http.ReadRequest(bufio.NewReader(far))
			if err != nil {
				return
			}
			request.Body.Close()
			time.Sleep(after)
			io.WriteString(far, "HTTP/1.1 204 No Content\r\n\r\n")
		}()
		return near, nil
	})
	return member
}

// newRoundGroup is a group in use that tests its members with one URL every interval.
func newRoundGroup(t *testing.T, history *urltest.HistoryStorage, interval time.Duration, members ...adapter.Outbound) *URLTestGroup {
	t.Helper()
	ctx := pause.WithDefaultManager(service.ContextWithPtr(service.ContextWithDefaultRegistry(context.Background()), history))
	group, err := NewURLTestGroup(ctx, nil, log.NewNOPFactory().Logger(), members, nil, "http://test.example/", "", interval, 50, 24*time.Hour, false)
	require.NoError(t, err)
	return group
}

// A group in use tests every member once an interval: no scheduled round passes over a member
// because its result is of the round before, however long its test took, and no member is tested
// twice in an interval, also when two groups have it. sing-box until 1.14.11 left out every other
// round, because the result of a round is younger than the interval by the time the test took when
// the next one comes; since 1.14.12 it begins the interval anew at the end of a round. This group
// keeps the beat of its rounds, by which they are numbered (roundPlan), and takes a result for fresh
// only for the interval less the limit of a test.
func TestRoundsNeitherSkippedNorDoubled(t *testing.T) {
	const (
		interval = time.Minute
		rounds   = 20
	)
	for _, testCase := range []struct {
		name   string
		groups int
	}{{"one group", 1}, {"two groups with the same members", 2}} {
		t.Run(testCase.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// what these variables hold was made outside of this test's clock
				savedSlots, savedProbes := probeSlots, probes
				probeSlots, probes = make(chan struct{}, cap(savedSlots)), newProber(savedProbes.spacing)
				defer func() { probeSlots, probes = savedSlots, savedProbes }()

				began := time.Now()
				var (
					members   []*roundMember
					outbounds []adapter.Outbound
				)
				for _, after := range []time.Duration{0, 300 * time.Millisecond, 5 * time.Second, C.TCPTimeout - time.Second} {
					member := newRoundMember(fmt.Sprint("after ", after), began, after)
					members, outbounds = append(members, member), append(outbounds, member)
				}
				history := urltest.NewHistoryStorage()
				for range testCase.groups {
					group := newRoundGroup(t, history, interval, outbounds...)
					defer group.Close()
					group.PostStart()
					group.Touch()
					time.Sleep(20 * time.Second) // the second group beats 20 s after the first
				}
				time.Sleep(rounds*interval + interval/2 - time.Since(began))
				for _, member := range members {
					member.access.Lock()
					asked := member.asked
					member.access.Unlock()
					// the round at the start and one an interval
					require.Len(t, asked, rounds+1, "%s was asked at %v", member.Tag(), asked)
					for i := 1; i < len(asked); i++ {
						require.InDelta(t, interval.Seconds(), (asked[i] - asked[i-1]).Seconds(), C.TCPTimeout.Seconds(), "%s was asked at %v", member.Tag(), asked)
					}
				}
			})
		})
	}
}
