package urltestgroup

import (
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func taggedMembers(tags ...string) []adapter.Outbound {
	var members []adapter.Outbound
	for _, tag := range tags {
		members = append(members, newTestMember(C.TypeSOCKS, tag, dialWorking))
	}
	return members
}

func numberedTags(format string, count int) []string {
	var tags []string
	for i := 1; i <= count; i++ {
		tags = append(tags, fmt.Sprintf(format, i))
	}
	return tags
}

// The devices of a home network are spread evenly over servers whose names differ in the last
// character only: each server gets its share of the 253 addresses, give or take three standard deviations
// of a fair draw. When a server goes, its devices and no others move, and the rest shares them.
func TestRendezvousSpreadsNumberedNames(t *testing.T) {
	const devices = 253
	for _, tags := range [][]string{
		numberedTags("NL-%d", 3),
		numberedTags("Germany %d", 3),
		numberedTags("NL-%d", maxBalanceSize),
		numberedTags("DE-%02d", maxBalanceSize),
	} {
		t.Run(fmt.Sprint(tags[0], " to ", len(tags)), func(t *testing.T) {
			spread := func(members []adapter.Outbound) (map[string]string, map[string]int) {
				given, counts := make(map[string]string), make(map[string]int)
				for i := 2; i < 2+devices; i++ {
					source := fmt.Sprint("192.168.1.", i)
					given[source] = rendezvous(source, members).Tag()
					counts[given[source]]++
				}
				share := 1 / float64(len(members))
				allowed := 3 * math.Sqrt(devices*share*(1-share))
				for _, member := range members {
					require.InDelta(t, devices*share, counts[member.Tag()], allowed, "%s of %v", member.Tag(), counts)
				}
				return given, counts
			}
			members := taggedMembers(tags...)
			given, _ := spread(members)
			for i, gone := range members {
				left, _ := spread(slices.Delete(slices.Clone(members), i, i+1))
				for source, member := range given {
					if member != gone.Tag() {
						require.Equal(t, member, left[source], "%s moved when %s went", source, gone.Tag())
					}
				}
			}
		})
	}
}

// The member an address falls on stays the same from one release to the next: another formula gives the
// devices of every house another server, and the sites they are logged in to see another address. The
// values are computed outside of Go; the order of the members does not matter.
func TestRendezvousStays(t *testing.T) {
	members := taggedMembers("NL-1", "NL-2", "NL-3")
	for source, member := range map[string]string{
		"192.168.1.2": "NL-2", "192.168.1.3": "NL-1", "192.168.1.4": "NL-1", "192.168.1.5": "NL-3",
		"192.168.1.6": "NL-2", "192.168.1.7": "NL-2", "192.168.1.8": "NL-2", "192.168.1.9": "NL-2",
		"192.168.1.10": "NL-2", "192.168.1.11": "NL-1", "192.168.1.12": "NL-2", "192.168.1.13": "NL-2",
		"fd00::2": "NL-2",
	} {
		require.Equal(t, member, rendezvous(source, members).Tag(), source)
		require.Equal(t, member, rendezvous(source, []adapter.Outbound{members[2], members[0], members[1]}).Tag(), source)
	}
}

// A device keeps its member while it is busy, and its UDP goes by another while that of its member
// does not get through. Before, the member was kept for UDP too: the devices on a server that passes
// TCP only had no UDP for as long as they were in use.
func TestBalanceUDPOfAMemberThatIsDown(t *testing.T) {
	_, group := newModeGroup(t, modeBalance, taggedMembers("a", "b", "c"), map[string]uint16{"a": 100, "b": 110, "c": 120}, func(group *URLTestGroup) {
		group.udpServers = []M.Socksaddr{M.ParseSocksaddr("192.0.2.53:53")}
	})
	group.loss.balanceIdle = time.Hour
	goes := func(network string, source string) string {
		member, _, _ := group.balanceChoose(sourceContext(source), network)
		require.NotNil(t, member)
		return member.Tag()
	}
	own := make(map[string]string)
	for i := range 30 {
		source := fmt.Sprint("10.2.0.", i+1)
		own[source] = goes(N.NetworkTCP, source)
	}
	verdict := func(passed bool, tags ...string) {
		for _, tag := range tags {
			group.history.StoreUDPResult(tag, urltest.UDPResult{At: time.Now(), Passed: passed})
		}
		settle(t, group)
	}
	verdict(false, "c")
	for source, member := range own {
		require.Equal(t, member, goes(N.NetworkTCP, source), "TCP of %s", source)
		udp := goes(N.NetworkUDP, source)
		if member == "c" {
			require.NotEqual(t, "c", udp, "UDP of %s", source)
			require.Equal(t, udp, goes(N.NetworkUDP, source), "the next UDP of %s", source)
		} else {
			require.Equal(t, member, udp, "UDP of %s", source)
		}
		require.Equal(t, member, goes(N.NetworkTCP, source), "TCP of %s after its UDP", source)
	}
	// the UDP of none gets through: it goes with TCP, as in a group that does not balance
	verdict(false, "a", "b")
	for source, member := range own {
		require.Equal(t, member, goes(N.NetworkUDP, source), "UDP of %s with no member left", source)
	}
	// it is back: so is the UDP of the devices
	verdict(true, "a", "b", "c")
	for source, member := range own {
		require.Equal(t, member, goes(N.NetworkUDP, source), "UDP of %s when it is back", source)
	}
}
